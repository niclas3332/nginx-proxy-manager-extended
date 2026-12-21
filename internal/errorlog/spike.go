package errorlog

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// Spike detection (Ruling 8).
const (
	seriesMinutes       = 1440 // one-minute buckets per host: 24 h
	minuteMS            = int64(60000)
	evalOffset          = 5 * time.Second // evaluations run 5 s after the minute boundary
	warmUp              = 30 * time.Minute
	closeAfter          = 10  // evaluations in a row without the spike condition close an incident
	baselineMinRequests = 100 // a smaller baseline counts as rate 0
	pruneEvery          = time.Hour
	keepIncidents       = 400 * 24 * time.Hour
	incidentsPath       = "/errors/incidents"
)

type bucket struct {
	minute           int64 // unix minute the counts belong to
	requests, errors uint32
	incident         bool // the minute belongs to an incident and is left out of every baseline
}

// hostSeries is the spike state of one host.
type hostSeries struct {
	buckets [seriesMinutes]bucket
	// causes counts the causes of the finalized rows since the last evaluation that ended without an open incident,
	// so it holds the rows that led to an incident and the rows during it.
	causes   map[string]int64
	incident *Incident // the open incident, nil = none
	quiet    int       // evaluations in a row without the spike condition while the incident is open
	counted  int64     // the last minute added to the incident totals
	name     string    // the last known host name: the events of a deleted host's open incident use it
}

type evaluation struct {
	Open               bool // the spike condition holds
	RateBP, BaselineBP int
	Errors, Requests   int64 // in the window
}

// evaluate is Ruling 8 for one host at minute now (unix minutes); pure. The window is the last
// set.WindowMinutes complete minutes, the baseline the complete minutes of the last 24 h before the window that
// do not belong to an incident.
func evaluate(h *hostSeries, set Settings, now int64) evaluation {
	w := int64(set.WindowMinutes)
	var ew, rw, eb, rb int64
	for m := now - seriesMinutes + 1; m < now; m++ {
		b := &h.buckets[m%seriesMinutes]
		switch {
		case b.minute != m:
		case m >= now-w:
			ew += int64(b.errors)
			rw += int64(b.requests)
		case !b.incident:
			eb += int64(b.errors)
			rb += int64(b.requests)
		}
	}
	ev := evaluation{Errors: ew, Requests: rw}
	if rw > 0 {
		ev.RateBP = int(ew * 10000 / rw)
	}
	if rb < baselineMinRequests {
		eb, rb = 0, 0
	} else {
		ev.BaselineBP = int(eb * 10000 / rb)
	}
	// rate_w ≥ min_rate ∧ rate_w ≥ factor × rate_b, multiplied out (rate_b = 0 without a baseline).
	ev.Open = ew >= int64(set.MinErrors) && ew*100 >= int64(set.MinRatePercent)*rw &&
		(rb == 0 || float64(ew)*float64(rb) >= set.Factor*float64(eb)*float64(rw))
	return ev
}

// count adds r to the minute bucket of its host (non-stream hosts with an ID only). A request from a later minute
// counts in the current one; requests older than 24 h are ignored. s.mu is held (SetHosts swaps the host index
// under it, so a dropped series is not created again).
func (s *Service) count(r *analytics.Request, nowMS int64) {
	// 444 or the block response = a blocked address (scanner, CrowdSec, user agent): no traffic of the host, it would
	// dilute the error rate (or raise it: a block response can have a 5xx status)
	if r.HostID == "" || r.Status == 444 || analytics.RefusedByBlock(r.Blocked) || !s.hosts.Load().spike[r.HostID] {
		return
	}
	cur := nowMS / minuteMS
	minute := min(r.TS/minuteMS, cur)
	if minute <= cur-seriesMinutes || minute < 0 {
		return
	}
	h := s.seriesFor(r.HostID)
	b := &h.buckets[minute%seriesMinutes]
	if b.minute != minute {
		*b = bucket{minute: minute, incident: h.incident != nil}
	}
	b.requests++
	if r.Status >= 500 {
		b.errors++
	}
}

// hostName returns the current name of a host and remembers it in its series; for a deleted host the last known
// name, else its ID.
func (s *Service) hostName(id string) string {
	n := s.hosts.Load().names[id]
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.seriesFor(id)
	if n != "" {
		h.name = n
	}
	return cmp.Or(h.name, id)
}

// countCause adds the cause of a finalized request row to its host's cause counts. s.mu is held.
func (s *Service) countCause(r analytics.ErrorRow) {
	h := s.series[r.HostID]
	if h == nil || r.HostID == "" {
		return
	}
	if h.causes == nil {
		h.causes = map[string]int64{}
	}
	h.causes[r.Cause]++
}

// seriesFor returns the series of a host and creates it when missing. s.mu is held.
func (s *Service) seriesFor(id string) *hostSeries {
	h := s.series[id]
	if h == nil {
		h = &hostSeries{}
		s.series[id] = h
	}
	return h
}

// mark sets the incident flag of the minutes from..to of h (an empty bucket for a minute without requests).
// s.mu is held.
func mark(h *hostSeries, from, to int64) {
	for m := max(from, to-seriesMinutes+1); m <= to; m++ {
		b := &h.buckets[m%seriesMinutes]
		if b.minute != m {
			*b = bucket{minute: m}
		}
		b.incident = true
	}
}

// topCause returns the most common cause (ties: the first in the cause table), "" without rows.
func topCause(c map[string]int64) string {
	best, n := "", int64(0)
	for _, cs := range causes {
		if v := c[cs.Code]; v > n {
			best, n = cs.Code, v
		}
	}
	return best
}

// spikeStep is what one evaluation decided for one host.
type spikeStep struct {
	host  string
	ev    evaluation
	inc   Incident
	open  bool // inc is a new incident
	close bool // inc is closed (EndedAt set)
	quiet int
}

// Run evaluates every host every minute 5 s after the minute boundary, prunes closed incidents older than 400 days
// every hour and runs the broken endpoint check (runBroken), until ctx ends.
func (s *Service) Run(ctx context.Context) {
	if s.repo == nil {
		<-ctx.Done()
		return
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { s.runBroken(ctx) })
	var lastPrune time.Time
	for {
		now := s.now()
		if now.Sub(lastPrune) >= pruneEvery {
			lastPrune = now
			if _, err := s.repo.Prune(ctx, now.Add(-keepIncidents)); err != nil && ctx.Err() == nil {
				s.log.Error("errorlog: pruning old error incidents failed", "error", err)
			}
		}
		next := now.Truncate(time.Minute).Add(evalOffset)
		if !next.After(now) {
			next = next.Add(time.Minute)
		}
		t := time.NewTimer(next.Sub(now))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		s.evaluateAll(ctx)
	}
}

// evaluateAll runs one evaluation of every host (Ruling 8): it opens incidents (not in the first 30 minutes after
// New unless Load seeded the series from analytics), updates open ones and closes them after 10 evaluations without the spike condition. The decisions are made
// under s.mu; the database writes and events follow without it. With spike detection off nothing happens and open
// incidents stay as they are. While the open incidents are not loaded (Load failed) it loads them first and does
// nothing when that fails.
func (s *Service) evaluateAll(ctx context.Context) {
	set, _ := s.Settings()
	if !set.SpikeDetection || s.repo == nil {
		return
	}
	if !s.openLoaded.Load() {
		if err := s.loadOpen(ctx); err != nil {
			s.logError("errorlog: loading open error incidents failed; no incident opens until it works", err)
			return
		}
	}
	now := s.now()
	minute := now.UnixMilli() / minuteMS
	canOpen := s.seeded.Load() || now.Sub(s.started) >= warmUp
	var steps []spikeStep

	s.mu.Lock()
	for id, h := range s.series {
		ev := evaluate(h, set, minute)
		if h.incident == nil {
			if !ev.Open || !canOpen {
				clear(h.causes)
				continue
			}
			steps = append(steps, spikeStep{host: id, ev: ev, open: true, inc: Incident{
				HostID: id, StartedAt: time.UnixMilli((minute - int64(set.WindowMinutes)) * minuteMS).UTC(),
				PeakBP: ev.RateBP, PeakAt: time.UnixMilli(minute * minuteMS).UTC(), BaselineBP: ev.BaselineBP,
				Errors: ev.Errors, Requests: ev.Requests, TopCause: topCause(h.causes),
			}})
			continue
		}
		st := spikeStep{host: id, ev: ev, inc: *h.incident, quiet: h.quiet + 1}
		for m := max(h.counted+1, minute-seriesMinutes+1); m < minute; m++ {
			if b := &h.buckets[m%seriesMinutes]; b.minute == m {
				st.inc.Errors += int64(b.errors)
				st.inc.Requests += int64(b.requests)
			}
		}
		if ev.RateBP > st.inc.PeakBP {
			st.inc.PeakBP, st.inc.PeakAt = ev.RateBP, time.UnixMilli(minute*minuteMS).UTC()
		}
		if c := topCause(h.causes); c != "" {
			st.inc.TopCause = c
		}
		if ev.Open {
			st.quiet = 0
		}
		if st.quiet >= closeAfter {
			st.close = true
			st.inc.EndedAt = time.UnixMilli(minute * minuteMS).UTC()
		}
		steps = append(steps, st)
	}
	s.mu.Unlock()

	for _, st := range steps {
		s.apply(ctx, st, set, minute, now)
	}
}

// apply stores the decision of one host, updates its series and publishes the events after the row is stored.
func (s *Service) apply(ctx context.Context, st spikeStep, set Settings, minute int64, now time.Time) {
	db := s.o.Store.DB
	name := s.hostName(st.host)
	switch {
	case st.open:
		if err := s.repo.Insert(ctx, db, &st.inc); err != nil {
			s.log.Error("errorlog: storing an error incident failed", "host_id", st.host, "error", err)
			return
		}
		s.mu.Lock()
		h := s.seriesFor(st.host)
		inc := st.inc
		h.incident, h.quiet, h.counted = &inc, 0, minute-1
		mark(h, minute-int64(set.WindowMinutes), minute)
		s.mu.Unlock()
		s.changed()
		s.o.Events.Resolve(events.SpikeEnded, st.host)
		s.o.Events.Publish(spikeEvent(st.inc, st.ev, set.WindowMinutes, name, now))

	case st.close:
		err := s.repo.Update(ctx, db, st.inc)
		if err != nil && !errors.Is(err, hosts.ErrNotFound) {
			// Keep the incident open in memory; the next evaluation closes it again.
			s.log.Error("errorlog: closing an error incident failed", "host_id", st.host, "error", err)
			st.inc.EndedAt = time.Time{}
			s.keepOpen(st, minute)
			return
		}
		s.mu.Lock()
		h := s.seriesFor(st.host)
		mark(h, h.counted+1, minute-1)
		h.incident, h.quiet, h.counted = nil, 0, 0
		clear(h.causes)
		s.mu.Unlock()
		s.changed()
		s.o.Events.Resolve(events.SpikeStarted, st.host)
		s.o.Events.Publish(spikeEndedEvent(st.inc, name, now))

	default:
		if err := s.repo.Update(ctx, db, st.inc); err != nil {
			s.log.Error("errorlog: updating an error incident failed", "host_id", st.host, "error", err)
		}
		s.keepOpen(st, minute)
	}
}

// keepOpen stores the updated open incident of st in its series and marks the minutes up to the current one.
func (s *Service) keepOpen(st spikeStep, minute int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.seriesFor(st.host)
	inc := st.inc
	mark(h, h.counted+1, minute)
	h.incident, h.quiet, h.counted = &inc, st.quiet, minute-1
}

// percent formats basis points as percent with one decimal.
func percent(bp int) string { return fmt.Sprintf("%.1f", float64(bp)/100) }

// spikeEvent builds errors.spike (Ruling 11). Addresses and paths are never part of it.
func spikeEvent(inc Incident, ev evaluation, window int, name string, at time.Time) events.Event {
	rate, base := percent(ev.RateBP), percent(ev.BaselineBP)
	cause := cmp.Or(CauseName(inc.TopCause), "unknown")
	return events.Event{
		Type: events.SpikeStarted, Key: inc.HostID,
		Title: "Error spike: " + name,
		Message: fmt.Sprintf("%s %% of the requests to %s failed in the last %d minutes (%d of %d), usually %s %%. Most common cause: %s.",
			rate, name, window, ev.Errors, ev.Requests, base, cause),
		HostIDs: []string{inc.HostID},
		Fields: map[string]string{
			"host_id": inc.HostID, "host_name": name, "error_rate": rate, "baseline_rate": base,
			"errors": strconv.FormatInt(ev.Errors, 10), "requests": strconv.FormatInt(ev.Requests, 10),
			"top_cause": inc.TopCause, "started_at": inc.StartedAt.UTC().Format(time.RFC3339),
		},
		Path: incidentsPath,
		Time: at,
	}
}

// spikeEndedEvent builds errors.spike_ended for a closed incident.
func spikeEndedEvent(inc Incident, name string, at time.Time) events.Event {
	d := inc.EndedAt.Sub(inc.StartedAt).Round(time.Second).String()
	peak := percent(inc.PeakBP)
	peakAt, peakText := "", ""
	if !inc.PeakAt.IsZero() {
		peakAt = inc.PeakAt.UTC().Format(time.RFC3339)
		peakText = " at " + inc.PeakAt.UTC().Format("15:04") + " UTC"
	}
	return events.Event{
		Type: events.SpikeEnded, Key: inc.HostID,
		Title: "Error spike ended: " + name,
		Message: fmt.Sprintf("The error rate of %s is back to its usual level after %s. Peak: %s %% of the requests failed%s.",
			name, d, peak, peakText),
		HostIDs: []string{inc.HostID},
		Fields: map[string]string{
			"host_id": inc.HostID, "host_name": name,
			"started_at": inc.StartedAt.UTC().Format(time.RFC3339), "ended_at": inc.EndedAt.UTC().Format(time.RFC3339),
			"duration": d, "peak_rate": peak, "peak_at": peakAt,
		},
		Path: incidentsPath,
		Time: at,
	}
}

// IncidentView is an incident with the name of its host ("" for a deleted host).
type IncidentView struct {
	Incident
	HostName string
}

// Incidents lists incidents (started_at DESC, id DESC) with their host names.
func (s *Service) Incidents(ctx context.Context, f IncidentFilter) ([]IncidentView, error) {
	if s.repo == nil {
		return nil, errors.New("errorlog: no config store")
	}
	l, err := s.repo.List(ctx, s.o.Store.DB, f)
	if err != nil {
		return nil, err
	}
	names := s.hosts.Load().names
	out := make([]IncidentView, len(l))
	for i, inc := range l {
		out[i] = IncidentView{Incident: inc, HostName: names[inc.HostID]}
	}
	return out, nil
}

// OpenSpikes returns the number of open incidents.
func (s *Service) OpenSpikes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, h := range s.series {
		if h.incident != nil {
			n++
		}
	}
	return n
}
