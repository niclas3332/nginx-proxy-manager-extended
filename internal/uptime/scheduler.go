package uptime

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
)

const (
	retryAfter    = 30 * time.Second // next check while 0 < failures < threshold (at most the interval)
	firstRunMax   = 60 * time.Second // first check after start or resume within min(interval, 60 s)
	flapTickEvery = 30 * time.Second
	reminderEvery = 15 * time.Minute // the smallest repeat_minutes of a rule; the rule decides the real cadence
	maxWait       = time.Minute      // the loop wakes up at least this often
)

type entry struct {
	m                Monitor // definition plus the current state columns
	st               monitorState
	cause            string // cause of the open incident
	next             time.Time
	grid             time.Time // while a retry is planned: the grid time it replaced (zero otherwise)
	running          bool
	idle             chan struct{} // closed when the running check ends
	lastDownNotified time.Time     // memory only (Ruling 15)
	lastReminder     time.Time     // memory only: last down event or reminder of the open incident, or the load
	hostDisabled     bool
	applied          uint64  // outcomes applied so far
	lastRes          Result  // of the last applied outcome
	lastOut          Outcome // the last applied outcome

	// Monitors that check from several locations (memory only): the state per location ID and the order of the
	// locations. nil for a monitor that checks from this instance only.
	locs      map[string]*locState
	locOrder  []string
	locsSince time.Time // when the location table was (re)built: load, first sync, pause, resume

	incStart time.Time // start of the open incident (down and up events, reminders); zero without one
}

// outageStart is the start of the open incident of e, or the state's Since when it is not known.
func (e *entry) outageStart() time.Time {
	if !e.incStart.IsZero() {
		return e.incStart
	}
	return e.st.Since
}

func (e *entry) paused() bool { return !e.m.Enabled || e.hostDisabled }

// schedulable reports whether e may get a scheduled check. runDue and nextDue both use it, so a monitor that is
// not checked never makes the loop wait for a time in the past. A monitor still in state paused waits for
// applyPause (upsert or setHostDisabled) to resume it.
func (e *entry) schedulable() bool { return !e.running && !e.paused() && e.st.State != StatePaused }

// syncState copies st into the state columns of m.
func (e *entry) syncState() {
	e.m.State, e.m.StateSince, e.m.Failures = e.st.State, e.st.Since, e.st.Failures
}

// scheduler keeps the state of every monitor in memory under one mutex (Ruling 5), runs the due checks on at most
// maxWorkers goroutines and hands every change to the writer as a record. Records are collected in pending under
// the mutex and handed to the writer by drain after the mutex is released (a full writer queue never blocks the
// mutex); drain keeps their order, so the records of one monitor reach the writer in the order of the changes.
// The writer must run while the scheduler runs, and stop after it.
type scheduler struct {
	// probe runs one check; tests replace it.
	probe   func(ctx context.Context, m Monitor) Outcome
	jitter  func(d time.Duration) time.Duration // [0, d)
	passive *Tracker
	w       *writer
	metrics *metrics.Metrics
	now     func() time.Time
	log     *slog.Logger

	slots   chan struct{}
	workers sync.WaitGroup
	wake    chan struct{}

	mu      sync.Mutex
	states  map[string]*entry
	pending []record // records not yet handed to the writer; under mu

	drainMu sync.Mutex // one drain at a time, so records reach the writer in order

	// Locations (checks from several instances). locFn lists the instances; it is read without s.mu by
	// refreshLocations. The cache below is under mu.
	refreshMu sync.Mutex // serialises refreshLocations; taken before mu, never under it
	locFn     atomic.Pointer[func() []LocationInstance]
	onProbes  atomic.Pointer[func()]
	locList   []LocationInstance // remote instances in list order
	locByID   map[string]LocationInstance
	locKey    string // the list as read last time
	locReady  string // the ready instance IDs as read last time
	localName string // name of the local location
}

func newScheduler(p *Prober, w *writer, met *metrics.Metrics, now func() time.Time, log *slog.Logger) *scheduler {
	return &scheduler{
		probe: p.Check, passive: p.Passive, w: w, metrics: met, now: now, log: log,
		jitter: func(d time.Duration) time.Duration { return rand.N(d) },
		slots:  make(chan struct{}, maxWorkers), wake: make(chan struct{}, 1), states: map[string]*entry{},
		locByID: map[string]LocationInstance{}, localName: localFallback,
	}
}

func (s *scheduler) stamp() time.Time { return time.UnixMilli(s.now().UnixMilli()).UTC() }

// queue adds r to the records for the writer. s.mu is held; call drain after releasing it.
func (s *scheduler) queue(r record) { s.pending = append(s.pending, r) }

// drain hands the pending records to the writer, in order; it blocks while the writer queue is full. s.mu must not
// be held.
func (s *scheduler) drain() {
	s.drainMu.Lock()
	defer s.drainMu.Unlock()
	for {
		s.mu.Lock()
		recs := s.pending
		s.pending = nil
		s.mu.Unlock()
		if len(recs) == 0 {
			return
		}
		for _, r := range recs {
			s.w.enqueue(r)
		}
	}
}

func (s *scheduler) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *scheduler) firstRun(now time.Time, interval time.Duration) time.Time {
	return now.Add(s.jitter(min(interval, firstRunMax)))
}

// load adds every stored monitor with its stored state and open incident. Monitors added by upsert before load
// are kept and their incidents are left alone (a retried load runs while the writer stores their records). Open
// incidents left by failed or interrupted writes are closed here: all of a monitor that is not down, and all but
// the newest of a monitor that is down. A row with an interval of 0 or less is skipped (logged).
func (s *scheduler) load(ctx context.Context) error {
	db := s.w.s.DB
	list, err := s.w.repo.ListMonitors(ctx, db)
	if err != nil {
		return err
	}
	s.mu.Lock()
	list = slices.DeleteFunc(list, func(m Monitor) bool {
		if m.Interval <= 0 {
			s.log.Error("uptime monitor skipped: its stored interval is not valid", "monitor", m.ID, "interval", m.Interval)
			return true
		}
		return s.states[m.ID] != nil
	})
	s.mu.Unlock()
	open := map[string][]Incident{} // newest first
	f := IncidentFilter{OpenOnly: true, Limit: maxListLimit}
	for {
		page, err := s.w.repo.ListIncidents(ctx, db, f)
		if err != nil {
			return err
		}
		for _, i := range page {
			open[i.MonitorID] = append(open[i.MonitorID], i)
		}
		if len(page) < maxListLimit {
			break
		}
		c := page[len(page)-1].Cursor()
		f.Cursor = &c
	}

	now := s.stamp()
	attached := map[string]Incident{}
	for _, m := range list {
		incs := open[m.ID]
		// an unknown monitor keeps its incident open (all locations unknown; also after an edit back to local before
		// the restart, so the next known result closes it with an up event)
		if (m.State == StateDown || m.State == StateUnknown) && len(incs) > 0 {
			attached[m.ID], incs = incs[0], incs[1:]
		}
		for _, inc := range incs {
			// It ended when the monitor left down, or when the newer incident started; else now.
			at := m.StateSince
			if newer, ok := attached[m.ID]; ok {
				at = newer.StartedAt
			}
			if at.Before(inc.StartedAt) {
				at = now
			}
			if err := s.w.repo.CloseIncident(ctx, db, inc.ID, at); err != nil && !errors.Is(err, hosts.ErrNotFound) {
				return err
			}
			s.w.pub.Resolve(downType(m), m.ID)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range list {
		if s.states[m.ID] != nil { // added by upsert meanwhile
			continue
		}
		e := &entry{m: m, st: monitorState{State: m.State, Since: m.StateSince, Failures: m.Failures}, next: s.firstRun(now, m.Interval), lastReminder: now}
		if inc, ok := attached[m.ID]; ok {
			e.st.IncidentID, e.st.Notified, e.cause, e.incStart = inc.ID, inc.Notified, inc.Cause, inc.StartedAt
		}
		s.syncLocs(e, StateUnknown, now) // memory only: unknown until results arrive (a stored down stays down)
		s.states[m.ID] = e
	}
	s.signal()
	return nil
}

// upsert adds m or replaces the definition of a known monitor; the state in memory is kept. Disabling pauses the
// monitor, enabling resumes it.
func (s *scheduler) upsert(m Monitor) {
	now := s.stamp()
	defer s.drain()
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.states[m.ID]
	if e == nil {
		e = &entry{m: m, st: monitorState{State: m.State, Since: m.StateSince, Failures: m.Failures}, next: s.firstRun(now, m.Interval)}
		if e.st.State == "" {
			e.st = monitorState{State: StatePending, Since: now}
			e.syncState()
		}
		s.states[m.ID] = e
	} else {
		old := e.m
		e.m = m
		e.syncState()
		e.m.LastCheckAt, e.m.LastMS, e.m.LastError, e.m.CertNotAfter = old.LastCheckAt, old.LastMS, old.LastError, old.CertNotAfter
		if soon := now.Add(m.Interval); m.Interval < old.Interval && soon.Before(e.next) {
			e.next, e.grid = soon, time.Time{}
		}
	}
	lost := s.syncLocs(e, StatePending, now)
	s.applyPause(e, now)
	s.evalIfFlip(e, now, lost)
	s.signal()
}

// remove forgets the deleted monitor; a running check of it is dropped and queued records find no row. Its down
// key is resolved, so the deduplication row of an open outage does not stay behind.
func (s *scheduler) remove(id string) {
	s.mu.Lock()
	delete(s.states, id)
	s.mu.Unlock()
	s.w.pub.Resolve(events.MonitorDown, id)
	s.w.pub.Resolve(events.TrafficLow, id)
}

// setHostDisabled pauses the managed monitors of the hosts in ids and resumes the others.
func (s *scheduler) setHostDisabled(ids map[string]bool) {
	now := s.stamp()
	defer s.drain()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.states {
		e.hostDisabled = e.m.Managed != "" && ids[e.m.HostID]
		s.applyPause(e, now)
	}
	s.signal()
}

// applyPause moves e into or out of paused (Ruling 4). Pausing closes the open incident without an up event.
// s.mu is held.
func (s *scheduler) applyPause(e *entry, now time.Time) {
	switch {
	case e.paused() && e.st.State != StatePaused:
		r := record{Paused: true}
		if e.st.IncidentID != "" {
			r.CloseID = e.st.IncidentID
			r.Resolve = [][2]string{{downType(e.m), e.m.ID}}
		}
		e.st, e.cause, e.incStart = monitorState{State: StatePaused, Since: now}, "", time.Time{}
		e.syncState()
		s.resetLocs(e, now)
		r.Monitor = e.m
		s.queue(r)
	case !e.paused() && e.st.State == StatePaused:
		e.st = monitorState{State: StatePending, Since: now}
		e.next, e.grid = s.firstRun(now, e.m.Interval), time.Time{}
		e.syncState()
		s.resetLocs(e, now) // nothing from before the pause is evaluated: pending until fresh results arrive
		s.queue(record{Monitor: e.m, Paused: true})
	}
}

// run starts the due checks and the flap guard until ctx ends, then waits for the running checks (their outcomes
// are dropped).
func (s *scheduler) run(ctx context.Context) {
	defer s.workers.Wait()
	flap := time.NewTicker(flapTickEvery)
	defer flap.Stop()
	locTick := time.NewTicker(locationRefresh)
	defer locTick.Stop()
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	for {
		s.refreshLocations()
		s.runDue(ctx)
		wait := maxWait
		if next, ok := s.nextDue(); ok {
			wait = min(max(next.Sub(s.now()), 0), maxWait)
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-s.wake:
		case <-flap.C:
			s.flapTick(ctx)
		case <-locTick.C:
			s.sweepStale()
		}
	}
}

// nextDue returns the earliest planned check of the monitors that are neither running nor paused.
func (s *scheduler) nextDue() (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var next time.Time
	for _, e := range s.states {
		if !e.schedulable() {
			continue
		}
		if next.IsZero() || e.next.Before(next) {
			next = e.next
		}
	}
	return next, !next.IsZero()
}

// runDue starts every due check, oldest first; it waits for free workers but not for the checks. A monitor that
// checks from several locations without this instance is evaluated at once (no probe).
func (s *scheduler) runDue(ctx context.Context) {
	now := s.stamp()
	defer s.drain()
	s.mu.Lock()
	var due []*entry
	for _, e := range s.states {
		if e.schedulable() && !e.next.After(now) {
			due = append(due, e)
		}
	}
	slices.SortFunc(due, func(a, b *entry) int { return a.next.Compare(b.next) })
	defs := make([]Monitor, 0, len(due))
	probe := make([]*entry, 0, len(due))
	for _, e := range due {
		// every interval from the planned time; missed slots are skipped. A retry keeps the grid: the next check
		// is the grid time it replaced.
		if !e.grid.IsZero() {
			e.next, e.grid = e.grid, time.Time{}
		} else {
			e.next = e.next.Add(e.m.Interval)
		}
		if !e.next.After(now) {
			e.next = e.next.Add((now.Sub(e.next)/e.m.Interval + 1) * e.m.Interval)
		}
		if e.multi() && !e.hasLocal() {
			s.tickRemote(e, now)
			continue
		}
		defs = append(defs, e.m)
		probe = append(probe, e)
		e.running, e.idle = true, make(chan struct{})
	}
	s.mu.Unlock()
	due = probe

	for i, e := range due {
		select {
		case s.slots <- struct{}{}:
		case <-ctx.Done():
			s.mu.Lock()
			for _, e := range due[i:] {
				s.endRun(e)
			}
			s.mu.Unlock()
			return
		}
		s.workers.Add(1)
		go s.check(ctx, e, defs[i])
	}
}

func (s *scheduler) check(ctx context.Context, e *entry, m Monitor) {
	defer s.workers.Done()
	defer func() { <-s.slots }()
	start := s.stamp()
	cctx, cancel := context.WithTimeout(ctx, m.Timeout)
	o := s.probe(cctx, m)
	cancel()

	defer s.drain()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endRun(e)
	if ctx.Err() != nil || s.states[m.ID] != e || e.paused() {
		return // shutdown, removed or paused meanwhile: dropped
	}
	if e.multi() {
		s.applyLocal(e, o, start)
	} else {
		s.apply(e, o, start)
	}
	s.signal()
}

// tickRemote is the interval tick of a monitor that checks from other instances only: one evaluation of the
// location states. While no location has a result yet (after a start, a change or a resume), the state stays for
// the stale window (2 × interval + timeout + 30 s); after it the monitor is unknown (also a down monitor; its incident stays open).
// s.mu is held.
func (s *scheduler) tickRemote(e *entry, now time.Time) {
	o := s.evaluate(e)
	if e.unknownHeld(o, now) {
		return
	}
	s.apply(e, o, now)
}

// applyLocal steps the local location of e with the outcome of a probe that started at at (when this instance is a
// location) and applies the combined outcome. s.mu is held.
func (s *scheduler) applyLocal(e *entry, o Outcome, at time.Time) Result {
	if l := e.locs[LocalLocation]; l != nil {
		s.stepLoc(e, l, o, at, at)
	}
	c := s.evaluate(e)
	if e.unknownHeld(c, at) { // no location result yet: the state stays (a stored down stays down)
		res := heldResult(e, c, at)
		e.applied, e.lastRes, e.lastOut = e.applied+1, res, c
		return res
	}
	res := s.apply(e, c, at)
	if c.Unknown {
		res.State = e.st.State
	}
	return res
}

// endRun marks the end of a check of e. s.mu is held.
func (s *scheduler) endRun(e *entry) {
	if e.running {
		e.running = false
		close(e.idle)
		e.idle = nil
	}
}

// checkNow runs a check of id in the calling goroutine. While a check of the same monitor runs, it waits for that
// check and returns its result (so it takes at most about the monitor timeout); only when that check was dropped
// does it run its own. The record goes into the writer queue like a scheduled one; the returned Result is the
// in-memory one. A paused monitor is probed but nothing changes and nothing is stored (Result.State paused).
func (s *scheduler) checkNow(ctx context.Context, id string) (Result, Outcome, error) {
	s.mu.Lock()
	var (
		e       *entry
		waited  *entry
		applied uint64
	)
	for {
		if e = s.states[id]; e == nil {
			s.mu.Unlock()
			return Result{}, Outcome{}, hosts.ErrNotFound
		}
		if e.multi() && !e.hasLocal() {
			// checks from other instances only: no probe here, the combined state is evaluated now
			defer s.drain()
			defer s.mu.Unlock()
			now := s.stamp()
			o := s.evaluate(e)
			if e.paused() {
				return Result{MonitorID: id, Time: now, OK: o.OK, State: StatePaused, MS: o.MS, StatusCode: o.StatusCode, Error: o.Error}, o, nil
			}
			if e.unknownHeld(o, now) { // no location result yet: like the tick, the state stays
				return heldResult(e, o, now), o, nil
			}
			res := s.apply(e, o, now)
			if o.Unknown {
				res.State = e.st.State
			}
			s.signal()
			return res, o, nil
		}
		if e == waited && e.applied != applied { // the awaited check ended with an outcome
			res, o := e.lastRes, e.lastOut
			s.mu.Unlock()
			return res, o, nil
		}
		if !e.running {
			break
		}
		idle := e.idle
		waited, applied = e, e.applied
		s.mu.Unlock()
		select {
		case <-idle:
		case <-ctx.Done():
			return Result{}, Outcome{}, ctx.Err()
		}
		s.mu.Lock()
	}
	e.running, e.idle = true, make(chan struct{})
	m := e.m
	s.mu.Unlock()

	start := s.stamp()
	cctx, cancel := context.WithTimeout(ctx, m.Timeout)
	o := s.probe(cctx, m)
	cancel()

	defer s.drain()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endRun(e)
	switch {
	case s.states[id] != e:
		return Result{}, Outcome{}, hosts.ErrNotFound
	case ctx.Err() != nil:
		return Result{}, Outcome{}, ctx.Err()
	case e.paused():
		return Result{MonitorID: id, Time: start, OK: o.OK, State: StatePaused, MS: o.MS, StatusCode: o.StatusCode, Error: o.Error}, o, nil
	}
	var res Result
	if e.multi() {
		res = s.applyLocal(e, o, start)
		o = e.lastOut
	} else {
		res = s.apply(e, o, start)
	}
	s.signal()
	return res, o, nil
}

// apply runs the state machine for one outcome of a check that started at at, updates e and queues the record.
// s.mu is held.
func (s *scheduler) apply(e *entry, o Outcome, at time.Time) Result {
	old := e.st
	st, tr := step(old, o, e.m.FailureThreshold, at)
	// multi-location monitors (the locations count their failures themselves), and a monitor that is unknown with an
	// open incident (it was edited back to local meanwhile): the incident is closed or continued, never lost
	if e.multi() || (old.IncidentID != "" && old.State != StateDown) {
		st, tr = stepMulti(old, o, e.incStart, at)
	}
	id := e.m.ID
	r := record{}
	switch tr {
	case wentDown:
		st.IncidentID = uuid.Must(uuid.NewV7()).String()
		inc := &Incident{ID: st.IncidentID, MonitorID: id, StartedAt: at, Cause: o.Error}
		if e.lastDownNotified.IsZero() || at.Sub(e.lastDownNotified) >= flapGuard {
			st.Notified, inc.Notified, e.lastDownNotified, e.lastReminder = true, true, at, at
			r.Resolve = [][2]string{{events.MonitorUp, id}}
			r.Publish = []events.Event{downEvent(e.m, at, o.Error, at)}
		}
		r.Open, e.cause, e.incStart = inc, o.Error, at
	case wentUp:
		r.CloseID = old.IncidentID
		r.Resolve = [][2]string{{downType(e.m), id}}
		if old.Notified && e.m.Type != TypeTraffic { // Ruling P18-2: a traffic check only resolves traffic_low
			r.Publish = []events.Event{upEvent(e.m, e.outageStart(), at)}
		}
		e.cause, e.incStart = "", time.Time{}
	}
	e.st = st
	e.syncState()
	e.m.LastCheckAt, e.m.LastMS, e.m.LastError = at, o.MS, o.Error
	if !o.CertNotAfter.IsZero() {
		e.m.CertNotAfter = o.CertNotAfter.UTC()
	}
	if retry := at.Add(min(e.m.Interval, retryAfter)); st.State != StateDown && st.Failures > 0 && retry.Before(e.next) {
		if e.grid.IsZero() {
			e.grid = e.next
		}
		e.next = retry
	}

	res := Result{MonitorID: id, Time: at, OK: o.OK, State: StateUp, MS: o.MS, StatusCode: o.StatusCode, Error: o.Error}
	switch {
	case o.Unknown:
		res.State = st.State // never up for an unknown outcome (a manual check waiting on this one returns lastRes)
	case st.State == StateDown:
		res.State = StateDown
	}
	e.applied, e.lastRes, e.lastOut = e.applied+1, res, o
	keep := !o.Unknown
	if keep && e.m.Type == TypePassive && st.State == old.State {
		// Ruling 8: a passive result is stored only with traffic in the last minute or on a state change.
		keep = s.passive != nil && s.passive.Window(e.m.HostID, 1).Requests > 0
	}
	if keep {
		r.Result = &res
	}
	r.Monitor = e.m
	s.queue(r)

	if s.metrics != nil {
		result := "failed"
		switch {
		case o.Unknown:
			result = "unknown"
		case o.OK:
			result = "ok"
		}
		s.metrics.UptimeCheck(string(e.m.Type), result)
	}
	return res
}

// flapTick publishes the down event of an open, not notified incident once the last down event of its monitor is
// at least 15 minutes old (Ruling 15). For a notified open incident it publishes a reminder every 15 minutes; the
// notification rules decide which reminders are sent.
func (s *scheduler) flapTick(_ context.Context) {
	now := s.stamp()
	defer s.drain()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.states {
		if e.st.State != StateDown || e.st.IncidentID == "" {
			continue
		}
		if e.st.Notified {
			if now.Sub(e.lastReminder) >= reminderEvery {
				e.lastReminder = now
				s.queue(record{Monitor: e.m, Publish: []events.Event{reminderEvent(e.m, e.outageStart(), e.cause, now)}})
			}
			continue
		}
		if !e.lastDownNotified.IsZero() && now.Sub(e.lastDownNotified) < flapGuard {
			continue
		}
		e.st.Notified, e.lastDownNotified, e.lastReminder = true, now, now
		s.queue(record{
			Monitor: e.m, NotifyID: e.st.IncidentID,
			Resolve: [][2]string{{events.MonitorUp, e.m.ID}},
			Publish: []events.Event{downEvent(e.m, e.outageStart(), e.cause, now)},
		})
	}
}

// snapshot returns every monitor with its current state, ordered like Repo.ListMonitors.
func (s *scheduler) snapshot() []Monitor {
	s.mu.Lock()
	out := make([]Monitor, 0, len(s.states))
	for _, e := range s.states {
		out = append(out, e.m)
	}
	s.mu.Unlock()
	slices.SortFunc(out, func(a, b Monitor) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
	return out
}

// downType is the event type of an outage of m: uptime.traffic_low for traffic checks, else uptime.monitor_down.
func downType(m Monitor) string {
	if m.Type == TypeTraffic {
		return events.TrafficLow
	}
	return events.MonitorDown
}

func utcText(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05") + " UTC" }

// downEvent builds uptime.monitor_down (Ruling 14). Targets and addresses are never part of it.
func downEvent(m Monitor, since time.Time, cause string, at time.Time) events.Event {
	title, what := "Down: ", " is down since "
	if m.Type == TypeTraffic {
		title, what = "Traffic low: ", " has low traffic since "
	}
	e := events.Event{
		Type: downType(m), Key: m.ID, Severity: m.Severity,
		Title:   title + m.Name,
		Message: m.Name + what + utcText(since) + ": " + cause + ".",
		Fields: map[string]string{
			"monitor_id": m.ID, "monitor_name": m.Name, "monitor_type": string(m.Type), "cause": cause,
			"started_at": since.UTC().Format(time.RFC3339), "reminder": "false",
		},
		Path: "/uptime/monitors/" + m.ID,
		Time: at,
	}
	if m.CheckFrom.Multi() {
		e.Fields["locations"] = cause
	}
	if m.HostID != "" {
		e.HostIDs = []string{m.HostID}
	}
	return e
}

// reminderEvent builds the uptime.monitor_down reminder of an outage that is still open at at.
func reminderEvent(m Monitor, since time.Time, cause string, at time.Time) events.Event {
	e := downEvent(m, since, cause, at)
	e.Repeat = true
	e.Title = "Still down: " + m.Name
	what := " is down since "
	if m.Type == TypeTraffic {
		e.Title, what = "Traffic still low: "+m.Name, " has low traffic since "
	}
	e.Message = m.Name + what + utcText(since) + " (" + at.Sub(since).Round(time.Second).String() + "): " + cause + "."
	e.Fields["reminder"] = "true"
	return e
}

// upEvent builds uptime.monitor_up for an outage from started to ended.
func upEvent(m Monitor, started, ended time.Time) events.Event {
	d := ended.Sub(started).Round(time.Second).String()
	e := events.Event{
		Type: events.MonitorUp, Key: m.ID,
		Title:   "Up again: " + m.Name,
		Message: m.Name + " is up again after " + d + ".",
		Fields: map[string]string{
			"monitor_id": m.ID, "monitor_name": m.Name, "monitor_type": string(m.Type),
			"started_at": started.UTC().Format(time.RFC3339), "ended_at": ended.UTC().Format(time.RFC3339), "duration": d,
		},
		Path: "/uptime/monitors/" + m.ID,
		Time: ended,
	}
	if m.HostID != "" {
		e.HostIDs = []string{m.HostID}
	}
	return e
}
