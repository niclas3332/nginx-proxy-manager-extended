package segments

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
)

// EvalEvery is the interval of the alert evaluation.
const EvalEvery = 5 * time.Minute

// Run evaluates the alerts every EvalEvery until ctx ends. It publishes events, so it stops before the notify
// service.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(EvalEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Evaluate(ctx)
		}
	}
}

// Filter returns the analytics filter of seg for [from, to) on this instance. host replaces seg.Host (the host part of
// a scoped fleet host). Errors are *hosts.ValidationError (a stored segment always passes).
func Filter(seg Segment, host string, from, to time.Time, set analytics.Settings) (analytics.Filter, error) {
	conds, err := analytics.ParseConds(seg.Filters)
	if err != nil {
		return analytics.Filter{}, err
	}
	f := analytics.Filter{From: from, To: to, Host: host, Bots: seg.Bots, Conds: conds}
	if f.Traffic, _, err = analytics.TrafficFilter(seg.Traffic, set); err != nil {
		return analytics.Filter{}, err
	}
	return f, nil
}

// Query returns the query parameters of seg for [from, to) for get-analytics-split on another instance.
func Query(seg Segment, host string, from, to time.Time) url.Values {
	q := url.Values{}
	q.Set("from", strconv.FormatInt(from.UnixMilli(), 10))
	q.Set("to", strconv.FormatInt(to.UnixMilli(), 10))
	for _, f := range seg.Filters {
		q.Add("filter", f)
	}
	for k, v := range map[string]string{"host": host, "bots": seg.Bots, "traffic": seg.Traffic} {
		if v != "" {
			q.Set(k, v)
		}
	}
	return q
}

// measure is what an alert reads: the requests and status counts of the window (403 and 404 nil when unknown) and
// the instances that were not counted.
type measure struct {
	requests, s2xx, s4xx, s5xx int64
	s403, s404                 *int64
	skipped                    []string
}

func (m *measure) add(requests, s2, s4, s5 int64, s403, s404 *int64, first bool) {
	m.requests, m.s2xx, m.s4xx, m.s5xx = m.requests+requests, m.s2xx+s2, m.s4xx+s4, m.s5xx+s5
	sum := func(acc, v *int64) *int64 {
		if v == nil || (acc == nil && !first) {
			return nil
		}
		n := *v
		if acc != nil {
			n += *acc
		}
		return &n
	}
	m.s403, m.s404 = sum(m.s403, s403), sum(m.s404, s404)
}

// splitAnswer is the part of the get-analytics-split answer an alert reads.
type splitAnswer struct {
	Requests *int64 `json:"requests"`
	Status   struct {
		S2xx int64  `json:"s2xx"`
		S4xx int64  `json:"s4xx"`
		S403 *int64 `json:"s403"`
		S404 *int64 `json:"s404"`
		S5xx int64  `json:"s5xx"`
	} `json:"status"`
}

// ErrNoAnalytics is what Options.Split returns while this instance stores no analytics: the segment is not evaluated
// (no log line).
var ErrNoAnalytics = errors.New("analytics are not available")

func (s *Service) localName(ctx context.Context) string {
	if s.o.Name != nil {
		if n := s.o.Name(ctx); n != "" {
			return n
		}
	}
	return "this instance"
}

// measureOf reads the alert window of seg: a local segment on this instance, a fleet segment on this instance and
// every instance of the fleet (summed; offline instances, instances of another version and failed answers are
// skipped and named). A local segment without analytics is an error (not evaluated).
func (s *Service) measureOf(ctx context.Context, seg Segment) (measure, error) {
	to := s.o.Now()
	from := to.Add(-time.Duration(seg.Alert.WindowMinutes) * time.Minute)
	var m measure
	n := 0 // parts counted
	local := func(host string) error {
		if s.o.Split == nil {
			return ErrNoAnalytics
		}
		f, err := Filter(seg, host, from, to, s.o.Settings())
		if err != nil {
			return err
		}
		sp, err := s.o.Split(ctx, f)
		if err != nil {
			return err
		}
		st := sp.Status
		m.add(sp.Requests, st.S2xx, st.S4xx, st.S5xx, st.S403, st.S404, n == 0)
		n++
		return nil
	}
	if !seg.Fleet {
		return m, local(seg.Host)
	}
	host, sel, askLocal := seg.Host, "all", true
	if inst, id, scoped := strings.Cut(seg.Host, ":"); scoped {
		host = id
		if inst == "local" {
			sel = ""
		} else {
			sel, askLocal = inst, false
		}
	}
	if askLocal {
		if err := local(host); err != nil {
			if !errors.Is(err, ErrNoAnalytics) {
				s.o.Log.Warn("saved filter alert: local measurement failed", "segment", seg.ID, "error", err)
			}
			m.skipped = append(m.skipped, s.localName(ctx))
		}
	}
	if sel != "" && s.o.Fleet != nil {
		for _, e := range s.o.Fleet(ctx, sel, Query(seg, host, from, to)) {
			var a splitAnswer
			if e.State != fleet.ListOnline || e.Error != "" || json.Unmarshal(e.Body, &a) != nil || a.Requests == nil {
				m.skipped = append(m.skipped, e.Name)
				continue
			}
			m.add(*a.Requests, a.Status.S2xx, a.Status.S4xx, a.Status.S5xx, a.Status.S403, a.Status.S404, n == 0)
			n++
		}
	}
	if n == 0 {
		return m, errors.New("no instance answered")
	}
	return m, nil
}

// alertValue returns the value of the alert's metric; false when it is not evaluated: a share below MinRequests
// requests, or a 403/404 share that is not known.
func alertValue(a SegmentAlert, m measure) (float64, bool) {
	if a.Metric == "requests" {
		return float64(m.requests), true
	}
	if m.requests == 0 || m.requests < int64(a.MinRequests) {
		return 0, false
	}
	var c int64
	switch a.Metric {
	case "share_2xx":
		c = m.s2xx
	case "share_4xx":
		c = m.s4xx
	case "share_5xx":
		c = m.s5xx
	case "share_403", "share_404":
		p := m.s403
		if a.Metric == "share_404" {
			p = m.s404
		}
		if p == nil {
			return 0, false
		}
		c = *p
	default:
		return 0, false
	}
	return 100 * float64(c) / float64(m.requests), true
}

// metricLabels are the texts of the metrics in event titles.
var metricLabels = map[string]string{"share_2xx": "2xx share", "share_4xx": "4xx share", "share_403": "403 share",
	"share_404": "404 share", "share_5xx": "5xx share"}

func num(v float64) string {
	return strconv.FormatFloat(math.Round(v*10)/10, 'f', -1, 64)
}

// alertTitle is the event text: Saved filter "name": 403 share 34 % (above 20 %) in the last 60 min.
func alertTitle(seg Segment, v float64) string {
	a := seg.Alert
	what := num(v) + " requests (" + a.Op + " " + num(a.Threshold) + ")"
	if a.Metric != "requests" {
		what = metricLabels[a.Metric] + " " + num(v) + " % (" + a.Op + " " + num(a.Threshold) + " %)"
	}
	return "Saved filter \"" + seg.Name + "\": " + what + " in the last " + strconv.Itoa(a.WindowMinutes) + " min"
}

// Evaluate runs one pass over the alerts: a condition that holds publishes analytics.segment_alert once (key = the
// segment ID); one pass in which it does not hold resolves it. A pass that cannot measure a segment, and a share below
// its minimum requests, change nothing. Alerts of segments that are gone or turned off, and of fleet segments on an
// instance that is no longer a controller, are resolved.
func (s *Service) Evaluate(ctx context.Context) {
	list, err := s.load(ctx)
	if err != nil {
		s.o.Log.Error("saved filter alerts: reading the saved filters failed", "error", err)
		return
	}
	ctrl, err := s.controller(ctx)
	if err != nil {
		s.o.Log.Error("saved filter alerts: reading the fleet role failed", "error", err)
		return
	}
	active := map[string]bool{}
	for _, seg := range list {
		if ctx.Err() != nil {
			return
		}
		if seg.Alert == nil || !seg.Alert.Enabled || seg.Fleet && !ctrl {
			continue
		}
		active[seg.ID] = true
		m, err := s.measureOf(ctx, seg)
		if err != nil {
			if !errors.Is(err, ErrNoAnalytics) {
				s.o.Log.Warn("saved filter alert: measurement failed", "segment", seg.ID, "error", err)
			}
			continue
		}
		v, ok := alertValue(*seg.Alert, m)
		if !ok {
			continue
		}
		hit := v > seg.Alert.Threshold
		if seg.Alert.Op == "below" {
			hit = v < seg.Alert.Threshold
		}
		s.alertMu.Lock()
		open := s.open[seg.ID]
		switch {
		case hit && !open:
			s.open[seg.ID] = true
		case !hit && open:
			delete(s.open, seg.ID)
		}
		s.alertMu.Unlock()
		switch {
		case hit && !open:
			s.publish(seg, v, m.skipped)
		case !hit && open:
			s.o.Events.Resolve(events.SegmentAlert, seg.ID)
		}
	}
	s.alertMu.Lock()
	var gone []string
	for id := range s.open {
		if !active[id] {
			gone = append(gone, id)
			delete(s.open, id)
		}
	}
	s.alertMu.Unlock()
	for _, id := range gone {
		s.o.Events.Resolve(events.SegmentAlert, id)
	}
}

func (s *Service) publish(seg Segment, v float64, skipped []string) {
	e := events.Event{
		Type: events.SegmentAlert, Key: seg.ID, Severity: events.Warning, Title: alertTitle(seg, v), Path: "/analytics",
		Fields: map[string]string{"segment": seg.Name, "metric": seg.Alert.Metric, "value": num(v), "threshold": num(seg.Alert.Threshold)},
	}
	e.Message = e.Title + "."
	if len(skipped) > 0 {
		e.Fields["skipped"] = strings.Join(skipped, ", ")
		e.Message += " Not counted (offline, another version or no answer): " + e.Fields["skipped"] + "."
	}
	s.o.Events.Publish(e)
}

// resolve resolves the open alert of a segment (deleted).
func (s *Service) resolve(id string) {
	s.alertMu.Lock()
	open := s.open[id]
	delete(s.open, id)
	s.alertMu.Unlock()
	if open {
		s.o.Events.Resolve(events.SegmentAlert, id)
	}
}
