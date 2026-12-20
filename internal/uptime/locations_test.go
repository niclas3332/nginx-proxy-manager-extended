package uptime

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestCombine(t *testing.T) {
	loc := func(name string, st State) LocationView {
		return LocationView{ID: name, Name: name, State: st, LastMS: 10, LastError: map[State]string{StateDown: "timeout"}[st]}
	}
	updown := []LocationView{loc("A", StateUp), loc("B", StateUp), loc("C", StateDown)}
	downUnknown := []LocationView{loc("A", StateDown), loc("B", StateUnknown)}
	unknowns := []LocationView{loc("A", StateUnknown), loc("B", StatePending)}
	for _, c := range []struct {
		rule string
		locs []LocationView
		want State // up, down or unknown
	}{
		{DownAny, updown, StateDown}, {DownMajority, updown, StateUp}, {DownAll, updown, StateUp},
		{DownAny, downUnknown, StateDown}, {DownMajority, downUnknown, StateDown}, {DownAll, downUnknown, StateDown},
		{DownAny, unknowns, StateUnknown}, {DownMajority, unknowns, StateUnknown}, {DownAll, unknowns, StateUnknown},
		{DownAll, []LocationView{loc("A", StateUp)}, StateUp},
	} {
		o := combine(c.rule, c.locs)
		got := StateDown
		switch {
		case o.Unknown:
			got = StateUnknown
		case o.OK:
			got = StateUp
		}
		if got != c.want {
			t.Errorf("%s over %v: %s (%+v), want %s", c.rule, c.locs, got, o, c.want)
		}
	}
	if o := combine(DownAny, updown); o.Error != "Down from 1 of 3 locations: C: timeout" || o.MS != -1 {
		t.Errorf("failure text: %+v", o)
	}
	if o := combine(DownAll, updown); o.MS != 10 || o.Error != "" {
		t.Errorf("ok outcome: %+v", o)
	}
	long := []LocationView{}
	for range 40 {
		l := loc("instance-with-a-long-name", StateDown)
		l.LastError = "connection refused"
		long = append(long, l)
	}
	if o := combine(DownAll, long); len(o.Error) > maxRemoteError {
		t.Errorf("text of %d bytes", len(o.Error))
	}
}

// TestMultiLocation: the down rule over the local location and instance B, the immediate evaluation when a
// location flips the outcome, RemoteGone (Review Focus 1) and the restart path.
func TestMultiLocation(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
		clock := &fakeClock{t: t0}
		e := &schedEnv{t: t, ctx: context.Background(), st: st, repo: NewRepo(st, clock.now), clock: clock, sc: &script{t: t, q: map[string][]Outcome{}}}
		const b = "inst-b"
		instances := func() []LocationInstance { return []LocationInstance{{ID: b, Name: "B", Ready: true}} }
		multi := func(name, rule string) Monitor {
			m := schedMonitor(name, "", 1)
			m.CheckFrom, m.DownRule = CheckFrom{Mode: CheckSelected, Instances: []string{LocalLocation, b}}, rule
			return e.monitor(m)
		}
		okOut := Outcome{OK: true, MS: 20, StatusCode: 200}
		fail := Outcome{MS: 12, StatusCode: 503, Error: "HTTP 503"}

		all := multi("all", DownAll)
		if got := e.stored(all.ID); got.CheckFrom.Mode != CheckSelected || len(got.CheckFrom.Instances) != 2 || got.DownRule != DownAll {
			t.Fatalf("stored check_from: %+v %s", got.CheckFrom, got.DownRule)
		}
		anyM := multi("any", DownAny)
		pub := &recPub{}
		s, w := e.newScheduler(pub, nil)
		s.setLocations(instances)
		if err := s.load(e.ctx); err != nil {
			t.Fatal(err)
		}

		// rule all: B up, local down → up; B down → down at once with one incident and one down event
		s.reportRemote(b, []RemoteResult{{MonitorID: all.ID, At: t0, OK: true, MS: 30, StatusCode: 200}})
		e.sc.push(anyM.ID, okOut) // the first local check of the second monitor runs at the same tick
		e.checkAt(s, w, t0, all.ID, fail)
		if m := e.stored(all.ID); m.State != StateUp {
			t.Fatalf("local down, B up: %+v", m)
		}
		clock.set(t0.Add(10 * time.Second))
		s.reportRemote(b, []RemoteResult{{MonitorID: all.ID, At: t0.Add(10 * time.Second), MS: -1, Error: "timeout"}})
		e.flush(w)
		if m := e.stored(all.ID); m.State != StateDown {
			t.Fatalf("both down: %+v", m)
		}
		if incs := e.incidents(all.ID); len(incs) != 1 || !incs[0].EndedAt.IsZero() {
			t.Fatalf("incidents: %+v", incs)
		}
		_, evs := pub.take()
		const text = "Down from 2 of 2 locations: This instance: HTTP 503; B: timeout"
		if len(evs) != 1 || evs[0].Type != events.MonitorDown || evs[0].Fields["locations"] != text || evs[0].Fields["cause"] != text {
			t.Fatalf("down events: %+v", evs)
		}
		// an older result of B is dropped
		s.reportRemote(b, []RemoteResult{{MonitorID: all.ID, At: t0, OK: true, MS: 30}})
		e.flush(w)
		if m := e.stored(all.ID); m.State != StateDown {
			t.Fatalf("an older result counted: %+v", m)
		}

		// Review Focus 1, rule any: local up, B down → down; RemoteGone(B) → B unknown, the monitor is up again
		clock.set(t0.Add(25 * time.Second))
		s.reportRemote(b, []RemoteResult{{MonitorID: anyM.ID, At: t0.Add(25 * time.Second), MS: -1, Error: "timeout"}})
		e.flush(w)
		if m := e.stored(anyM.ID); m.State != StateDown {
			t.Fatalf("rule any, B down: %+v", m)
		}
		pub.take()
		clock.set(t0.Add(30 * time.Second))
		s.remoteGone(b)
		e.flush(w)
		if m := e.stored(anyM.ID); m.State != StateUp {
			t.Fatalf("after RemoteGone: %+v", m)
		}
		if incs := e.incidents(anyM.ID); len(incs) != 1 || incs[0].EndedAt.IsZero() {
			t.Fatalf("incident not closed: %+v", incs)
		}
		if _, evs := pub.take(); len(evs) != 1 || evs[0].Type != events.MonitorUp {
			t.Fatalf("up events: %+v", evs)
		}
		s.mu.Lock()
		views := s.locationViews(s.states[anyM.ID])
		s.mu.Unlock()
		if len(views) != 2 || views[0].State != StateUp || views[1].Name != "B" || views[1].State != StateUnknown {
			t.Fatalf("location views: %+v", views)
		}

		// restart: the stored down stays down with every location unknown, and no up event
		pub2 := &recPub{}
		s2, w2 := e.newScheduler(pub2, nil)
		s2.setLocations(instances)
		if err := s2.load(e.ctx); err != nil {
			t.Fatal(err)
		}
		e2 := s2.states[all.ID]
		if e2.st.State != StateDown || e2.st.IncidentID == "" {
			t.Fatalf("loaded state: %+v", e2.st)
		}
		for id, l := range e2.locs {
			if l.st.State != StateUnknown {
				t.Fatalf("location %s after load: %s", id, l.st.State)
			}
		}
		e.sc.push(anyM.ID, okOut)
		e.checkAt(s2, w2, t0.Add(time.Minute), all.ID, Outcome{Unknown: true, MS: -1, Error: "ICMP not permitted"})
		s2.sweepStale()
		e.flush(w2)
		if m := e.stored(all.ID); m.State != StateDown {
			t.Fatalf("after restart: %+v", m)
		}
		if _, evs := pub2.take(); len(evs) != 0 {
			t.Fatalf("events after restart: %+v", evs)
		}
	})
}

// TestCheckNowHook: a manual check of a monitor that checks from other instances calls the hook and probes this
// instance when it is a location.
func TestCheckNowHook(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) { checkNowHook(t, st) })
}

func checkNowHook(t *testing.T, st *store.Store) {
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: t0}
	svc := New(Options{Store: st, Now: clock.now, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	sc := &script{t: t, q: map[string][]Outcome{}}
	svc.sched.probe = sc.probe
	var asked []string
	svc.SetOnCheckNow(func(id string) { asked = append(asked, id) })
	m := schedMonitor("multi", "", 1)
	m.CheckFrom = CheckFrom{Mode: CheckSelected, Instances: []string{LocalLocation}}
	v, err := svc.CreateMonitor(context.Background(), proxy.Actor{}, m, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Locations) != 1 || v.Locations[0].ID != LocalLocation || v.Locations[0].State != StatePending {
		t.Fatalf("locations: %+v", v.Locations)
	}
	sc.push(v.ID, Outcome{OK: true, MS: 5, StatusCode: 200})
	res, err := svc.CheckNow(context.Background(), proxy.Actor{}, v.ID, false)
	if err != nil || res.State != StateUp || res.MS != 5 {
		t.Fatalf("check now: %+v %v", res, err)
	}
	if strings.Join(asked, ",") != v.ID {
		t.Fatalf("hook calls: %v", asked)
	}
}

// TestMultiLocationPauseAndGrace: a resume evaluates nothing from before the pause; a remote-only monitor without
// any result turns unknown after the stale window; a remote result turns unknown when it gets stale; a manual check
// of a remote-only monitor evaluates the locations.
func TestMultiLocationPauseAndGrace(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
		clock := &fakeClock{t: t0}
		e := &schedEnv{t: t, ctx: context.Background(), st: st, repo: NewRepo(st, clock.now), clock: clock, sc: &script{t: t, q: map[string][]Outcome{}}}
		const b = "inst-b"
		instances := func() []LocationInstance { return []LocationInstance{{ID: b, Name: "B", Ready: true}} }
		remote := func(name string) Monitor {
			m := schedMonitor(name, "", 1)
			m.CheckFrom = CheckFrom{Mode: CheckSelected, Instances: []string{b}}
			return e.monitor(m)
		}
		down := func(id string, at time.Time) RemoteResult {
			return RemoteResult{MonitorID: id, At: at, MS: -1, Error: "timeout"}
		}

		// pause and resume: the location that was down before the pause opens nothing until a new result arrives
		p := remote("paused")
		pub := &recPub{}
		s, w := e.newScheduler(pub, nil)
		s.setLocations(instances)
		if err := s.load(e.ctx); err != nil {
			t.Fatal(err)
		}
		s.reportRemote(b, []RemoteResult{down(p.ID, t0)})
		e.flush(w)
		if m := e.stored(p.ID); m.State != StateDown || len(e.incidents(p.ID)) != 1 {
			t.Fatalf("before the pause: %+v", m)
		}
		pub.take()
		clock.set(t0.Add(time.Hour))
		p.Enabled = false
		s.upsert(p)
		p.Enabled = true
		s.upsert(p)
		s.runDue(e.ctx) // the tick after the resume has no result: the state stays pending
		e.flush(w)
		if m := e.stored(p.ID); m.State != StatePending {
			t.Fatalf("after the resume: %+v", m)
		}
		if incs := e.incidents(p.ID); len(incs) != 1 || incs[0].EndedAt.IsZero() {
			t.Fatalf("incidents after the resume: %+v", incs)
		}
		if _, evs := pub.take(); len(evs) != 0 {
			t.Fatalf("events after the resume: %+v", evs)
		}
		s.reportRemote(b, []RemoteResult{down(p.ID, t0.Add(time.Hour))})
		e.flush(w)
		if m := e.stored(p.ID); m.State != StateDown || len(e.incidents(p.ID)) != 2 {
			t.Fatalf("new result after the resume: %+v", m)
		}
		// every location unknown: the monitor is unknown, not down; the incident stays open, no up event
		pub.take()
		s.remoteGone(b)
		e.flush(w)
		if m, incs := e.stored(p.ID), e.incidents(p.ID); m.State != StateUnknown || !incs[0].EndedAt.IsZero() {
			t.Fatalf("all locations unknown: %+v %+v", m, incs)
		}
		if _, evs := pub.take(); len(evs) != 0 {
			t.Fatalf("events when all locations are unknown: %+v", evs)
		}

		// restart with a stored up and no result from B: up within the stale window, unknown after it
		g := remote("grace")
		g.State, g.StateSince = StateUp, t0
		if err := e.repo.SaveState(e.ctx, st.DB, g); err != nil {
			t.Fatal(err)
		}
		t1 := t0.Add(2 * time.Hour)
		clock.set(t1)
		pub2 := &recPub{}
		s2, w2 := e.newScheduler(pub2, nil)
		s2.setLocations(instances)
		if err := s2.load(e.ctx); err != nil {
			t.Fatal(err)
		}
		s2.runDue(e.ctx)
		e.flush(w2)
		if m := e.stored(g.ID); m.State != StateUp {
			t.Fatalf("within the stale window: %+v", m)
		}
		grace := staleAfter(g) + 10*time.Second
		clock.set(t1.Add(grace))
		s2.runDue(e.ctx)
		e.flush(w2)
		if m := e.stored(g.ID); m.State != StateUnknown {
			t.Fatalf("after the stale window: %+v", m)
		}

		// a known remote result turns unknown once it is stale
		t2 := t1.Add(grace)
		s2.reportRemote(b, []RemoteResult{{MonitorID: g.ID, At: t2, OK: true, MS: 9}})
		e.flush(w2)
		if m := e.stored(g.ID); m.State != StateUp {
			t.Fatalf("B up: %+v", m)
		}
		clock.set(t2.Add(staleAfter(g) + time.Second))
		s2.sweepStale()
		e.flush(w2)
		if m := e.stored(g.ID); m.State != StateUnknown {
			t.Fatalf("stale result: %+v", m)
		}
		// a result that is already stale when it arrives is dropped
		s2.reportRemote(b, []RemoteResult{{MonitorID: g.ID, At: t2.Add(500 * time.Millisecond), OK: true, MS: 9}})
		e.flush(w2)
		if m := e.stored(g.ID); m.State != StateUnknown {
			t.Fatalf("an old result counted: %+v", m)
		}

		// manual check of a remote-only monitor: no probe, the locations are evaluated
		t3 := clock.now()
		s2.reportRemote(b, []RemoteResult{down(g.ID, t3)})
		res, _, err := s2.checkNow(e.ctx, g.ID)
		if err != nil || res.State != StateDown || res.Error != "Down from 1 of 1 locations: B: timeout" {
			t.Fatalf("check now: %+v %v", res, err)
		}
	})
}

// TestMultiLocationUnknownIncident: a monitor that is unknown with an open incident keeps it across a restart, and
// after an edit back to local an OK check closes it with an up event that counts from the real start of the outage.
func TestMultiLocationUnknownIncident(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
		clock := &fakeClock{t: t0}
		e := &schedEnv{t: t, ctx: context.Background(), st: st, repo: NewRepo(st, clock.now), clock: clock, sc: &script{t: t, q: map[string][]Outcome{}}}
		const b = "inst-b"
		instances := func() []LocationInstance { return []LocationInstance{{ID: b, Name: "B", Ready: true}} }
		m := schedMonitor("outage", "", 1)
		m.CheckFrom = CheckFrom{Mode: CheckSelected, Instances: []string{b}}
		m = e.monitor(m)

		pub := &recPub{}
		s, w := e.newScheduler(pub, nil)
		s.setLocations(instances)
		if err := s.load(e.ctx); err != nil {
			t.Fatal(err)
		}
		s.reportRemote(b, []RemoteResult{{MonitorID: m.ID, At: t0, MS: -1, Error: "timeout"}})
		e.flush(w)
		clock.set(t0.Add(50 * time.Minute))
		s.remoteGone(b)
		e.flush(w)
		if got := e.stored(m.ID); got.State != StateUnknown {
			t.Fatalf("after RemoteGone: %+v", got)
		}
		if _, evs := pub.take(); len(evs) != 1 || evs[0].Type != events.MonitorDown {
			t.Fatalf("events before the restart: %+v", evs)
		}

		// restart while unknown: the incident stays open and attached
		clock.set(t0.Add(55 * time.Minute))
		pub2 := &recPub{}
		s2, w2 := e.newScheduler(pub2, nil)
		s2.setLocations(instances)
		if err := s2.load(e.ctx); err != nil {
			t.Fatal(err)
		}
		incs := e.incidents(m.ID)
		if len(incs) != 1 || !incs[0].EndedAt.IsZero() || s2.states[m.ID].st.IncidentID != incs[0].ID {
			t.Fatalf("incident after the restart: %+v %+v", incs, s2.states[m.ID].st)
		}
		if calls, _ := pub2.take(); len(calls) != 0 {
			t.Fatalf("resolves at load: %v", calls)
		}

		// edit back to local; the OK check closes the incident with the real outage start
		local := m
		local.CheckFrom = CheckFrom{Mode: CheckLocal}
		s2.upsert(local)
		e.checkAt(s2, w2, t0.Add(time.Hour), m.ID, Outcome{OK: true, MS: 5, StatusCode: 200})
		if incs := e.incidents(m.ID); !incs[0].EndedAt.Equal(t0.Add(time.Hour)) {
			t.Fatalf("incident not closed: %+v", incs)
		}
		_, evs := pub2.take()
		if len(evs) != 1 || evs[0].Type != events.MonitorUp || evs[0].Fields["started_at"] != t0.Format(time.RFC3339) ||
			evs[0].Fields["duration"] != "1h0m0s" {
			t.Fatalf("up event: %+v", evs)
		}
	})
}

// TestUnknownResultNotUp: the in-memory result of an unknown outcome (the one a manual check that waited on a running
// check returns) carries the kept state, never up (final review P8).
func TestUnknownResultNotUp(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
		clock := &fakeClock{t: t0}
		e := &schedEnv{t: t, ctx: context.Background(), st: st, repo: NewRepo(st, clock.now), clock: clock, sc: &script{t: t, q: map[string][]Outcome{}}}
		const b = "inst-b"
		m := schedMonitor("waited", "", 1)
		m.CheckFrom = CheckFrom{Mode: CheckSelected, Instances: []string{LocalLocation, b}}
		m = e.monitor(m)
		s, w := e.newScheduler(&recPub{}, nil)
		s.setLocations(func() []LocationInstance { return []LocationInstance{{ID: b, Name: "B", Ready: true}} })
		if err := s.load(e.ctx); err != nil {
			t.Fatal(err)
		}
		s.reportRemote(b, []RemoteResult{{MonitorID: m.ID, At: t0, OK: true, MS: 9}})
		e.flush(w)
		clock.set(t0.Add(5 * time.Second))
		s.remoteGone(b)
		e.checkAt(s, w, t0.Add(10*time.Second), m.ID, Outcome{Unknown: true, MS: -1, Error: "ICMP not permitted"})
		s.mu.Lock()
		res := s.states[m.ID].lastRes
		s.mu.Unlock()
		if res.State == StateUp {
			t.Fatalf("the result of an unknown outcome says up: %+v", res)
		}
	})
}
