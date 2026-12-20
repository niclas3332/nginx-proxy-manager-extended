package uptime

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Checks from several locations (fleet controller). A monitor whose Check from is not local keeps one state per
// location in memory (locState, stepped with the monitor's failure threshold). The overall state comes from combine
// over the location states and the down rule, stepped with threshold 1 through the normal apply path (incident,
// events, stored result, hourly stats). It is evaluated at every interval tick of the monitor and at once when a
// location change flips the combined outcome. The location table is memory only: after a restart every location is
// unknown until results arrive, and a stored down stays down (no up event) for the stale window, then it is unknown.
// When every location becomes unknown the monitor is unknown, also when it was down (its incident stays open until
// a known result closes it).

const (
	maxRemoteError  = 300 // bytes of a remote error text and of the combine text
	staleGrace      = 30 * time.Second
	locationRefresh = 10 * time.Second // the scheduler loop reads the instance list at least this often
	localFallback   = "This instance"  // name of the local location when the instance list does not name it
	noLocationError = "No result from any location"
)

// LocationInstance is an instance of the fleet that can be a location. Ready is false while it is not connected or
// runs an incompatible version (its location counts unknown). An entry with ID "local" only names this instance.
// Skipped holds, per monitor ID, why the instance does not run the check (shown as the location's error while it has
// no result).
type LocationInstance struct {
	ID, Name string
	Ready    bool
	Skipped  map[string]string
}

// RemoteResult is one check result of an instance for a monitor of this controller.
type RemoteResult struct {
	MonitorID    string    `json:"monitor_id"`
	At           time.Time `json:"at"`
	OK           bool      `json:"ok"`
	Unknown      bool      `json:"unknown,omitempty"`
	MS           int       `json:"ms"`
	StatusCode   int       `json:"status_code,omitempty"`
	Error        string    `json:"error,omitempty"`
	CertNotAfter time.Time `json:"cert_not_after,omitzero"`
	// AgeMS is how old the result is when the instance sends it (its own clock); the fleet controller sets At from its
	// receive time minus AgeMS, so a clock difference of the instance does not matter. nil = At is used as sent.
	AgeMS *int64 `json:"age_ms,omitempty"`
}

// LocationView is the current state of one location of a monitor (memory only).
type LocationView struct {
	ID, Name    string
	State       State // pending (no result yet) | up | down | unknown
	LastCheckAt time.Time
	LastMS      int // -1 = none
	LastError   string
	StatusCode  int
}

// locState is the state of one location of a monitor.
type locState struct {
	st   monitorState // stepped with the monitor's failure threshold
	last Result       // the last applied result (Time = when the probe ran)
	at   time.Time    // when the controller got it (staleness)
	cert time.Time    // CertNotAfter of the last result
	seen bool         // the location was up or down since the entry was created, loaded, paused or resumed
}

func newLocState(st State, now time.Time) *locState {
	return &locState{st: monitorState{State: st, Since: now}, last: Result{MS: -1}}
}

// combine evaluates the down rule over the location states. Locations in state pending or unknown are ignored; when
// none is up or down the outcome is unknown. A failure names the down locations (at most 300 bytes); an OK outcome
// has the average response time of the up locations (-1 without one).
func combine(rule string, locs []LocationView) Outcome {
	var (
		known       int
		downs       []LocationView
		msSum, msN  int
		firstUpCode int
		upSeen      bool
	)
	for _, l := range locs {
		switch l.State {
		case StateUp:
			known++
			if !upSeen {
				firstUpCode, upSeen = l.StatusCode, true
			}
			if l.LastMS >= 0 {
				msSum += l.LastMS
				msN++
			}
		case StateDown:
			known++
			downs = append(downs, l)
		}
	}
	if known == 0 {
		return Outcome{Unknown: true, MS: -1, Error: noLocationError}
	}
	d := len(downs)
	var holds bool
	switch rule {
	case DownAny:
		holds = d >= 1
	case DownMajority:
		holds = 2*d > known
	default:
		holds = d == known
	}
	if holds {
		parts := make([]string, len(downs))
		for i, l := range downs {
			parts[i] = l.Name + ": " + l.LastError
		}
		text := fmt.Sprintf("Down from %d of %d locations: %s", d, known, strings.Join(parts, "; "))
		return Outcome{MS: -1, StatusCode: downs[0].StatusCode, Error: cutText(text, maxRemoteError)}
	}
	o := Outcome{OK: true, MS: -1, StatusCode: firstUpCode}
	if msN > 0 {
		o.MS = msSum / msN
	}
	return o
}

// cutText makes s valid UTF-8 without control characters and cuts it to at most n bytes.
func cutText(s string, n int) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// staleAfter is the age after which a remote location result counts unknown.
func staleAfter(m Monitor) time.Duration { return 2*m.Interval + m.Timeout + staleGrace }

// ---- scheduler side; every method with a lock comment runs with s.mu held ----

// multi reports whether e checks from several locations.
func (e *entry) multi() bool { return e.m.CheckFrom.Multi() }

// hasLocal reports whether this instance is a location of e (it probes at the ticks).
func (e *entry) hasLocal() bool { return e.locs[LocalLocation] != nil }

// anySeen reports whether a location of e was up or down since the table was (re)built.
func (e *entry) anySeen() bool {
	for _, l := range e.locs {
		if l.seen {
			return true
		}
	}
	return false
}

// locIDs returns the locations of m in order: the listed ones that still exist (selected), or this instance and
// every instance (all). Without any, this instance checks. s.mu is held.
func (s *scheduler) locIDs(m Monitor) []string {
	var ids []string
	switch m.CheckFrom.Mode {
	case CheckAll:
		ids = append(ids, LocalLocation)
		for _, li := range s.locList {
			ids = append(ids, li.ID)
		}
	case CheckSelected:
		for _, id := range m.CheckFrom.Instances {
			if _, ok := s.locByID[id]; id == LocalLocation || ok {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		ids = []string{LocalLocation}
	}
	return ids
}

// syncLocs makes the location table of e match its locations: new ones start in state fresh, removed ones are
// dropped, locations of instances that are not ready become unknown. It reports whether a location that was up or
// down was dropped or became unknown. s.mu is held.
func (s *scheduler) syncLocs(e *entry, fresh State, now time.Time) (lost bool) {
	if !e.multi() {
		e.locs, e.locOrder = nil, nil
		return false
	}
	ids := s.locIDs(e.m)
	if e.locs == nil {
		e.locs, e.locsSince = map[string]*locState{}, now
	}
	for id, l := range e.locs {
		if !slices.Contains(ids, id) {
			lost = lost || l.st.State == StateUp || l.st.State == StateDown
			delete(e.locs, id)
		}
	}
	for _, id := range ids {
		l := e.locs[id]
		if l == nil {
			l = newLocState(fresh, now)
			e.locs[id] = l
		}
		if id != LocalLocation && !s.locByID[id].Ready {
			lost = s.setUnknown(l, now) || lost
		}
	}
	e.locOrder = ids
	return lost
}

// resetLocs sets every location of e pending without a result (pause and resume): nothing from before is
// evaluated. s.mu is held.
func (s *scheduler) resetLocs(e *entry, now time.Time) {
	if e.locs == nil {
		return
	}
	for id := range e.locs {
		e.locs[id] = newLocState(StatePending, now)
	}
	e.locsSince = now
}

// setUnknown sets a location unknown (offline, stale or gone); it reports whether it was up or down.
func (s *scheduler) setUnknown(l *locState, now time.Time) bool {
	was := l.st.State
	if was != StateUnknown {
		l.st = monitorState{State: StateUnknown, Since: now}
	}
	return was == StateUp || was == StateDown
}

// stepLoc applies outcome o of a probe that ran at ran to location l of e; at is the controller time. s.mu is held.
func (s *scheduler) stepLoc(e *entry, l *locState, o Outcome, ran, at time.Time) {
	st, _ := step(l.st, o, e.m.FailureThreshold, at)
	st.IncidentID, st.Notified = "", false
	l.st = st
	l.last = Result{MonitorID: e.m.ID, Time: ran, OK: o.OK, State: st.State, MS: o.MS, StatusCode: o.StatusCode, Error: o.Error}
	l.at, l.cert = at, o.CertNotAfter
	l.seen = l.seen || st.State == StateUp || st.State == StateDown
}

// locationViews returns the locations of e in order. s.mu is held.
func (s *scheduler) locationViews(e *entry) []LocationView {
	out := make([]LocationView, 0, len(e.locOrder))
	for _, id := range e.locOrder {
		l := e.locs[id]
		if l == nil {
			continue
		}
		name := s.locByID[id].Name
		if id == LocalLocation {
			name = s.localName
		}
		if name == "" {
			name = id
		}
		v := LocationView{ID: id, Name: name, State: l.st.State, LastCheckAt: l.last.Time, LastMS: l.last.MS,
			LastError: l.last.Error, StatusCode: l.last.StatusCode}
		if why := s.locByID[id].Skipped[e.m.ID]; why != "" && v.State != StateUp && v.State != StateDown {
			v.LastError = why // the instance does not run this check
		}
		out = append(out, v)
	}
	return out
}

// evaluate combines the location states of e with its down rule. s.mu is held.
func (s *scheduler) evaluate(e *entry) Outcome {
	o := combine(e.m.DownRule, s.locationViews(e))
	for _, l := range e.locs {
		if (l.st.State == StateUp || l.st.State == StateDown) && !l.cert.IsZero() && (o.CertNotAfter.IsZero() || l.cert.Before(o.CertNotAfter)) {
			o.CertNotAfter = l.cert
		}
	}
	return o
}

// evalIfFlip applies the combined outcome of e at once when it changes the state of the monitor. An unknown
// outcome is applied only with allowUnknown (a location lost its known state). s.mu is held.
func (s *scheduler) evalIfFlip(e *entry, now time.Time, allowUnknown bool) {
	if !e.multi() || e.paused() || e.st.State == StatePaused {
		return
	}
	o := s.evaluate(e)
	if o.Unknown && !allowUnknown {
		return
	}
	if st, _ := stepMulti(e.st, o, e.incStart, now); st.State == e.st.State {
		return
	}
	s.apply(e, o, now)
}

// stepMulti is the overall state machine of a monitor with several locations (threshold 1). Unlike step, an
// unknown outcome also moves a down monitor to unknown (it must not stay down on data that is gone); the open
// incident stays open without an up event. From unknown with an open incident, OK closes it (wentUp) and a failure
// is down again in the same incident, with Since = incStart (the incident's start; now when it is not known).
func stepMulti(s monitorState, o Outcome, incStart, now time.Time) (monitorState, transition) {
	if s.IncidentID == "" || (s.State == StateDown && !o.Unknown) {
		return step(s, o, 1, now)
	}
	set := func(st State) {
		if s.State != st {
			s.State, s.Since = st, now
		}
	}
	switch {
	case o.Unknown:
		set(StateUnknown)
		s.Failures = 0
		return s, none
	case o.OK:
		set(StateUp)
		s.Failures, s.IncidentID, s.Notified = 0, "", false
		return s, wentUp
	}
	s.State, s.Since, s.Failures = StateDown, now, 1
	if !incStart.IsZero() {
		s.Since = incStart
	}
	return s, none
}

// heldResult is the answer of a check whose unknown outcome is held back: the monitor's current state.
func heldResult(e *entry, o Outcome, at time.Time) Result {
	return Result{MonitorID: e.m.ID, Time: at, State: e.st.State, MS: -1, Error: o.Error}
}

// unknownHeld reports whether an unknown outcome of e is held back: no location was up or down since the table was
// (re)built and the stale window has not passed yet (after a start, a change or a resume). s.mu is held.
func (e *entry) unknownHeld(o Outcome, now time.Time) bool {
	return o.Unknown && !e.anySeen() && now.Sub(e.locsSince) <= staleAfter(e.m)
}

// setLocations stores fn and reads it at once.
func (s *scheduler) setLocations(fn func() []LocationInstance) {
	if fn == nil {
		s.locFn.Store(nil)
	} else {
		s.locFn.Store(&fn)
	}
	s.refreshLocations()
}

// refreshLocations reads the instance list (without a lock: fn may take locks of the fleet controller) and
// updates the locations of every monitor when it changed. It calls the probes hook when the set of ready instances
// changed.
func (s *scheduler) refreshLocations() {
	// one refresh at a time, so an older read of the list never overwrites a newer one
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	var list []LocationInstance
	if fn := s.locFn.Load(); fn != nil {
		list = (*fn)()
	}
	local := localFallback
	remote := make([]LocationInstance, 0, len(list))
	var key, readyKey strings.Builder
	for _, li := range list {
		if li.ID == LocalLocation {
			if li.Name != "" {
				local = li.Name
			}
			continue
		}
		if li.ID == "" || slices.ContainsFunc(remote, func(x LocationInstance) bool { return x.ID == li.ID }) {
			continue
		}
		remote = append(remote, li)
		fmt.Fprintf(&key, "%s\x00%s\x00%t\x00", li.ID, li.Name, li.Ready)
		for _, mid := range slices.Sorted(maps.Keys(li.Skipped)) {
			fmt.Fprintf(&key, "%s\x01%s\x00", mid, li.Skipped[mid])
		}
		if li.Ready {
			readyKey.WriteString(li.ID + "\x00")
		}
	}
	key.WriteString(local)
	now := s.stamp()
	readyChanged := false
	func() {
		defer s.drain()
		s.mu.Lock()
		defer s.mu.Unlock()
		if key.String() == s.locKey {
			return
		}
		ready := sortedKey(readyKey.String())
		readyChanged = ready != s.locReady
		s.locKey, s.locReady, s.localName = key.String(), ready, local
		s.locList = remote
		s.locByID = make(map[string]LocationInstance, len(remote))
		for _, li := range remote {
			s.locByID[li.ID] = li
		}
		for _, e := range s.states {
			if e.multi() {
				lost := s.syncLocs(e, StatePending, now)
				s.evalIfFlip(e, now, lost)
			}
		}
	}()
	if readyChanged {
		s.probesChanged()
	}
}

func sortedKey(k string) string {
	parts := strings.Split(k, "\x00")
	slices.Sort(parts)
	return strings.Join(parts, "\x00")
}

// probesChanged calls the probes hook (without a lock).
func (s *scheduler) probesChanged() {
	if fn := s.onProbes.Load(); fn != nil {
		(*fn)()
	}
}

// reportRemote applies the results of an instance. Results of unknown monitors, of monitors the instance is not a
// location of, of an instance that is not ready, of paused monitors, or older than the stored one are dropped.
func (s *scheduler) reportRemote(instanceID string, rs []RemoteResult) {
	if instanceID == "" || instanceID == LocalLocation || len(rs) == 0 {
		return
	}
	now := s.stamp()
	defer s.drain()
	s.mu.Lock()
	defer s.mu.Unlock()
	if li, ok := s.locByID[instanceID]; !ok || !li.Ready {
		s.signal() // the list may be old: the loop reads it again
		return
	}
	for _, r := range rs {
		e := s.states[r.MonitorID]
		if e == nil || !e.multi() || e.paused() || e.st.State == StatePaused {
			continue
		}
		l := e.locs[instanceID]
		if l == nil {
			continue
		}
		at := r.At.UTC()
		if at.IsZero() || at.After(now) {
			at = now
		}
		// a resent or older result, or one already stale when it arrives, is dropped
		if (!l.last.Time.IsZero() && !at.After(l.last.Time)) || now.Sub(at) > staleAfter(e.m) {
			continue
		}
		o := Outcome{OK: r.OK && !r.Unknown, Unknown: r.Unknown, MS: max(r.MS, -1), StatusCode: r.StatusCode,
			Error: cutText(r.Error, maxRemoteError), CertNotAfter: r.CertNotAfter.UTC()}
		if o.OK {
			o.Error = ""
		}
		s.stepLoc(e, l, o, at, now)
		s.evalIfFlip(e, now, true)
	}
}

// remoteGone sets every location of the instance unknown at once (it disconnected or runs another version) and
// evaluates the monitors whose outcome flips.
func (s *scheduler) remoteGone(instanceID string) {
	if instanceID == "" || instanceID == LocalLocation {
		return
	}
	now := s.stamp()
	defer s.drain()
	s.mu.Lock()
	defer s.mu.Unlock()
	if li, ok := s.locByID[instanceID]; ok && li.Ready {
		li.Ready = false
		s.locByID[instanceID] = li
		s.locKey = "" // the next refresh applies the list again
	}
	for _, e := range s.states {
		if l := e.locs[instanceID]; l != nil && e.multi() {
			if s.setUnknown(l, now) {
				s.evalIfFlip(e, now, true)
			}
		}
	}
	s.signal()
}

// sweepStale sets remote locations whose last result is older than 2 × interval + timeout + 30 s unknown.
func (s *scheduler) sweepStale() {
	now := s.stamp()
	defer s.drain()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.states {
		if !e.multi() || e.paused() || e.st.State == StatePaused {
			continue
		}
		lost := false
		for id, l := range e.locs {
			if id == LocalLocation || (l.st.State != StateUp && l.st.State != StateDown) {
				continue
			}
			if now.Sub(l.at) > staleAfter(e.m) {
				lost = s.setUnknown(l, now) || lost
			}
		}
		if lost {
			s.evalIfFlip(e, now, true)
		}
	}
}

// ---- service side ----

// SetLocations sets fn, which lists the instances that can be locations (nil or empty: only this instance). fn is
// called without a lock of the uptime service, at once and then by the scheduler loop at least every 10 s; it must
// not call into the uptime service.
func (s *Service) SetLocations(fn func() []LocationInstance) { s.sched.setLocations(fn) }

// SetOnProbesChanged sets fn, called (without a lock of the service) after a monitor whose Check from is not local
// was created, updated, deleted, paused or resumed, and when the set of ready instances changed. fn must not block.
func (s *Service) SetOnProbesChanged(fn func()) {
	if fn == nil {
		s.sched.onProbes.Store(nil)
		return
	}
	s.sched.onProbes.Store(&fn)
}

// SetOnCheckNow sets fn, called (without a lock of the service) when a manual check of a monitor whose Check from is
// not local starts, so the other instances can probe it at once. fn must not block.
func (s *Service) SetOnCheckNow(fn func(monitorID string)) {
	if fn == nil {
		s.onCheckNow.Store(nil)
		return
	}
	s.onCheckNow.Store(&fn)
}

// ReportRemote applies check results of an instance (see scheduler.reportRemote).
func (s *Service) ReportRemote(instanceID string, rs []RemoteResult) {
	s.sched.reportRemote(instanceID, rs)
}

// RemoteGone sets the locations of an instance unknown at once (it disconnected or runs another version).
func (s *Service) RemoteGone(instanceID string) { s.sched.remoteGone(instanceID) }
