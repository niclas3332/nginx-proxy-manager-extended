package errorlog

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// Broken endpoints (F6 Task 25, Ruling R47): a path that answered 2xx/3xx for real visitors over the last days and
// now fails (404, 410, 5xx) for several of them without a single success.
const (
	brokenStateKey = "errors.broken"
	brokenEvery    = 10 * time.Minute
	brokenFirst    = time.Minute    // the first check after the start
	knownGoodEvery = time.Hour      // the known-good set is rebuilt once an hour
	brokenHour     = time.Hour      // the check reads the last hour; the known-good range ends one hour ago
	brokenLookback = 3 * time.Hour  // the last success of a new broken path may be newer than the known-good set
	brokenIdle     = 24 * time.Hour // an open entry without requests for so long is resolved
	maxBrokenOpen  = 500
	brokenUIPath   = "/errors/broken"
	// BrokenUnavailable is the reason the check is off without analytics storage.
	BrokenUnavailable = "needs analytics storage"
	// kindHoneypot is the host kind of a honeypot (fleet F6 Task 7).
	kindHoneypot hosts.Kind = "honeypot"
)

// BrokenSettings are the broken endpoint settings (part of errors.settings).
type BrokenSettings struct {
	Enabled     bool `json:"enabled"`
	MinSuccess  int  `json:"min_success"`
	WindowDays  int  `json:"window_days"`
	MinFailures int  `json:"min_failures"`
	MinVisitors int  `json:"min_visitors"`
	Include5xx  bool `json:"include_5xx"`
}

// DefaultBrokenSettings returns the broken endpoint settings used until an admin saves others.
func DefaultBrokenSettings() BrokenSettings {
	return BrokenSettings{Enabled: true, MinSuccess: 20, WindowDays: 7, MinFailures: 5, MinVisitors: 3, Include5xx: true}
}

// Validate checks all fields. Errors are *hosts.ValidationError with field broken.<json key>.
func (b BrokenSettings) Validate() error {
	for _, c := range []struct {
		field     string
		v, lo, hi int
	}{
		{"min_success", b.MinSuccess, 5, 10000},
		{"window_days", b.WindowDays, 1, 30},
		{"min_failures", b.MinFailures, 2, 1000},
		{"min_visitors", b.MinVisitors, 1, 100},
	} {
		if c.v < c.lo || c.v > c.hi {
			return &hosts.ValidationError{Field: "broken." + c.field, Reason: fmt.Sprintf("must be between %d and %d", c.lo, c.hi)}
		}
	}
	return nil
}

// BrokenQuery reads the analytics rows of the check; *analytics.Query implements it.
type BrokenQuery interface {
	KnownGood(ctx context.Context, since, until time.Time, minSuccess int) ([]analytics.HostPath, error)
	FailingPaths(ctx context.Context, since time.Time, include5xx bool) ([]analytics.FailingPath, error)
	PathActivity(ctx context.Context, since time.Time, refs []analytics.PathRef) ([]analytics.PathActivity, error)
}

// BrokenEntry is one open broken endpoint (kv errors.broken). Times are unix ms. Failures, Visitors and Statuses are
// the counts of the last hour in which the path failed.
type BrokenEntry struct {
	HostID     string           `json:"host_id"`
	Domain     string           `json:"domain"`
	Path       string           `json:"path"`
	Since      int64            `json:"since"`
	Failures   int64            `json:"failures"`
	Visitors   int64            `json:"visitors"`
	LastGoodAt int64            `json:"last_good_at"`
	Statuses   map[string]int64 `json:"statuses"`
	LastSeen   int64            `json:"last_seen"` // the last counted request: no request for 24 h resolves the entry
}

func (e BrokenEntry) ref() analytics.PathRef {
	return analytics.PathRef{HostID: e.HostID, Path: e.Path}
}

// key is the event key: <host id>:<the first 16 hex digits of sha256(path)>.
func (e BrokenEntry) key() string {
	sum := sha256.Sum256([]byte(e.Path))
	return e.HostID + ":" + hex.EncodeToString(sum[:])[:16]
}

type goodKey struct {
	host string
	path int64
}

// brokenRun is the state of the check loop; only the loop (checkBroken) uses it.
type brokenRun struct {
	good   map[goodKey]int64 // known-good paths → unix ms of their last success
	goodAt time.Time         // when good was built
	goodOf [2]int            // window_days and min_success good was built with
}

// BrokenAvailable reports why the check cannot run ("" when it can): without analytics storage BrokenUnavailable.
func (s *Service) BrokenAvailable() string {
	if s.o.Broken == nil {
		return BrokenUnavailable
	}
	return ""
}

// BrokenEndpoints returns the open broken endpoints, the oldest first: of every host when hostIDs is nil, else only
// of those hosts; host "" = any host.
func (s *Service) BrokenEndpoints(hostIDs []string, host string) []BrokenEntry {
	s.brokenMu.Lock()
	defer s.brokenMu.Unlock()
	out := []BrokenEntry{}
	for _, e := range s.brokenOpen {
		if (hostIDs != nil && !slices.Contains(hostIDs, e.HostID)) || (host != "" && e.HostID != host) {
			continue
		}
		e.Statuses = cloneStatuses(e.Statuses)
		out = append(out, e)
	}
	return out
}

func cloneStatuses(m map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// loadBroken reads the open entries of kv errors.broken; unreadable state is logged and starts empty.
func (s *Service) loadBroken(ctx context.Context) {
	v, ok, err := s.o.Store.KVGet(ctx, brokenStateKey)
	if err != nil {
		s.log.Error("errorlog: reading the open broken endpoints failed", "error", err)
		return
	}
	var list []BrokenEntry
	if ok {
		if err := json.Unmarshal([]byte(v), &list); err != nil {
			s.log.Error("errorlog: the stored open broken endpoints are invalid; they are dropped", "error", err)
			list = nil
		}
	}
	if len(list) > maxBrokenOpen {
		list = list[:maxBrokenOpen]
	}
	s.brokenMu.Lock()
	s.brokenOpen = list
	s.brokenMu.Unlock()
}

// saveBroken stores the open entries in kv errors.broken.
func (s *Service) saveBroken(ctx context.Context, list []BrokenEntry) {
	if list == nil {
		list = []BrokenEntry{}
	}
	b, err := json.Marshal(list)
	if err == nil {
		err = s.o.Store.KVSet(ctx, brokenStateKey, string(b))
	}
	if err != nil && ctx.Err() == nil {
		s.log.Error("errorlog: storing the open broken endpoints failed", "error", err)
	}
}

// kickBroken asks the check loop to run now (after a settings change); it never blocks.
func (s *Service) kickBroken() {
	select {
	case s.brokenKick <- struct{}{}:
	default:
	}
}

// runBroken runs the check one minute after the start, then every 10 minutes and after a settings change, until ctx
// ends. Without analytics storage it does nothing.
func (s *Service) runBroken(ctx context.Context) {
	if s.o.Broken == nil || s.o.Store == nil {
		return
	}
	var run brokenRun
	t := time.NewTimer(brokenFirst)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.brokenKick:
		}
		s.checkBroken(ctx, &run)
		t.Reset(brokenEvery)
	}
}

// checkBroken is one check: it rebuilds the known-good set when it is an hour old (or the settings changed), reads
// the failures of the last hour, resolves open entries whose path answers 2xx/3xx again or that had no request for
// 24 h, and opens entries (at most 500 open) for known-good paths with at least min_failures failures from at least
// min_visitors visitors and no success in the hour. Events follow the stored state. Turned off, it resolves every open
// entry.
func (s *Service) checkBroken(ctx context.Context, run *brokenRun) {
	set, _ := s.Settings()
	b := set.Broken
	q := s.o.Broken
	now := s.now()
	if !b.Enabled {
		run.good = nil
		s.closeAllBroken(ctx)
		return
	}
	if of := [2]int{b.WindowDays, b.MinSuccess}; run.good == nil || now.Sub(run.goodAt) >= knownGoodEvery || run.goodOf != of {
		until := now.Add(-brokenHour)
		list, err := q.KnownGood(ctx, until.Add(-time.Duration(b.WindowDays)*24*time.Hour), until, b.MinSuccess)
		switch {
		case err != nil && ctx.Err() == nil:
			s.log.Warn("errorlog: reading the known-good paths failed; the broken endpoint check uses the last set", "error", err)
		case err == nil:
			good := make(map[goodKey]int64, len(list))
			for _, h := range list {
				good[goodKey{h.HostID, h.PathID}] = h.LastSuccess
			}
			run.good, run.goodAt, run.goodOf = good, now, [2]int{b.WindowDays, b.MinSuccess}
		}
		if run.good == nil {
			return
		}
	}
	fails, err := q.FailingPaths(ctx, now.Add(-brokenHour), b.Include5xx)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("errorlog: reading the failed paths of the last hour failed", "error", err)
		}
		return
	}
	failBy := make(map[analytics.PathRef]analytics.FailingPath, len(fails))
	for _, f := range fails {
		failBy[analytics.PathRef{HostID: f.HostID, Path: f.Path}] = f
	}

	s.brokenMu.Lock()
	open := slices.Clone(s.brokenOpen)
	s.brokenMu.Unlock()
	changed := false
	var keep, resolved []BrokenEntry
	var quiet []analytics.PathRef
	for _, e := range open {
		if f, ok := failBy[e.ref()]; ok && f.Successes > 0 {
			resolved = append(resolved, e)
			continue
		} else if !ok {
			quiet = append(quiet, e.ref())
		}
		keep = append(keep, e)
	}
	activity := map[analytics.PathRef]analytics.PathActivity{}
	activityOK := true
	if len(quiet) > 0 {
		act, err := q.PathActivity(ctx, now.Add(-brokenHour), quiet)
		if err != nil {
			if ctx.Err() == nil {
				s.log.Warn("errorlog: reading the requests of open broken endpoints failed", "error", err)
			}
			activityOK = false
		}
		for _, a := range act {
			activity[analytics.PathRef{HostID: a.HostID, Path: a.Path}] = a
		}
	}
	open, keep = keep, nil
	for _, e := range open {
		if f, ok := failBy[e.ref()]; ok {
			e.Failures, e.Visitors, e.Statuses = f.Failures, f.Visitors, statusMap(f.Statuses)
			e.LastSeen = max(e.LastSeen, f.LastFailure)
			e.Domain = cmp.Or(e.Domain, f.Domain)
			changed = true
		} else if a, ok := activity[e.ref()]; ok {
			if a.Successes > 0 {
				resolved = append(resolved, e)
				continue
			}
			if a.LastSeen > e.LastSeen {
				e.LastSeen, changed = a.LastSeen, true
			}
		}
		if activityOK && now.UnixMilli()-e.LastSeen >= brokenIdle.Milliseconds() {
			resolved = append(resolved, e)
			continue
		}
		keep = append(keep, e)
	}

	// new entries: known good, enough failures from enough visitors, no success in the hour
	idx := s.hosts.Load()
	isOpen := map[analytics.PathRef]bool{}
	for _, e := range keep {
		isOpen[e.ref()] = true
	}
	var cand []analytics.FailingPath
	for _, f := range fails {
		ref := analytics.PathRef{HostID: f.HostID, Path: f.Path}
		if isOpen[ref] || f.Successes > 0 || f.Failures < int64(b.MinFailures) || f.Visitors < int64(b.MinVisitors) {
			continue
		}
		if _, known := idx.names[f.HostID]; !known || idx.honeypot[f.HostID] {
			continue
		}
		if _, ok := run.good[goodKey{f.HostID, f.PathID}]; ok {
			cand = append(cand, f)
		}
	}
	slices.SortFunc(cand, func(a, b analytics.FailingPath) int {
		return cmp.Or(cmp.Compare(b.Visitors, a.Visitors), cmp.Compare(b.Failures, a.Failures), cmp.Compare(a.Path, b.Path))
	})
	cand = cand[:min(len(cand), max(maxBrokenOpen-len(keep), 0))]
	lastGood := map[analytics.PathRef]int64{}
	if len(cand) > 0 {
		refs := make([]analytics.PathRef, len(cand))
		for i, f := range cand {
			refs[i] = analytics.PathRef{HostID: f.HostID, Path: f.Path}
		}
		// successes between the end of the known-good range and the last hour are not in the set yet
		act, err := q.PathActivity(ctx, now.Add(-brokenLookback), refs)
		if err != nil && ctx.Err() == nil {
			s.log.Warn("errorlog: reading the last success of broken endpoints failed", "error", err)
		}
		for _, a := range act {
			lastGood[analytics.PathRef{HostID: a.HostID, Path: a.Path}] = a.LastSuccess
		}
	}
	var opened []BrokenEntry
	for _, f := range cand {
		ref := analytics.PathRef{HostID: f.HostID, Path: f.Path}
		e := BrokenEntry{
			HostID: f.HostID, Domain: cmp.Or(f.Domain, idx.domains[f.HostID]), Path: f.Path, Since: f.FirstFailure,
			Failures: f.Failures, Visitors: f.Visitors, Statuses: statusMap(f.Statuses), LastSeen: f.LastFailure,
			LastGoodAt: max(run.good[goodKey{f.HostID, f.PathID}], lastGood[ref]),
		}
		opened = append(opened, e)
		keep = append(keep, e)
	}
	if !changed && len(opened) == 0 && len(resolved) == 0 {
		return
	}
	s.brokenMu.Lock()
	s.brokenOpen = keep
	s.brokenMu.Unlock()
	s.saveBroken(ctx, keep)
	for _, e := range resolved {
		s.o.Events.Resolve(events.EndpointBroken, e.key())
	}
	for _, e := range opened {
		s.o.Events.Publish(brokenEvent(e, now))
	}
}

// closeAllBroken resolves and drops every open entry (the check is turned off).
func (s *Service) closeAllBroken(ctx context.Context) {
	s.brokenMu.Lock()
	open := s.brokenOpen
	s.brokenOpen = nil
	s.brokenMu.Unlock()
	if len(open) == 0 {
		return
	}
	s.saveBroken(ctx, nil)
	for _, e := range open {
		s.o.Events.Resolve(events.EndpointBroken, e.key())
	}
}

// statusMap turns the counts per status into the stored form (status code text → count).
func statusMap(m map[int]int64) map[string]int64 {
	out := make(map[string]int64, len(m))
	for k, v := range m {
		out[strconv.Itoa(k)] = v
	}
	return out
}

// topStatus returns the most common status of e (ties: the lowest code).
func topStatus(e BrokenEntry) string {
	best, n := "", int64(0)
	for k, v := range e.Statuses {
		if v > n || (v == n && k < best) {
			best, n = k, v
		}
	}
	return best
}

// brokenEvent builds host.endpoint_broken. It never holds an address.
func brokenEvent(e BrokenEntry, at time.Time) events.Event {
	status := topStatus(e)
	good := time.UnixMilli(e.LastGoodAt).UTC()
	return events.Event{
		Type: events.EndpointBroken, Key: e.key(),
		Title:   "Broken endpoint: " + e.Domain + e.Path,
		Message: fmt.Sprintf("Was working until %s, now %s for %d visitors: %s%s", good.Format("2006-01-02 15:04 UTC"), status, e.Visitors, e.Domain, e.Path),
		HostIDs: []string{e.HostID},
		Fields: map[string]string{
			"path": e.Path, "status": status, "visitors": strconv.FormatInt(e.Visitors, 10),
			"since": time.UnixMilli(e.Since).UTC().Format(time.RFC3339), "last_good_at": good.Format(time.RFC3339),
		},
		Path: brokenUIPath,
		Time: at,
	}
}
