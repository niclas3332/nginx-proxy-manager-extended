package uptime

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestStateMachine(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	fail := Outcome{MS: -1, Error: "timeout"}
	ok := Outcome{OK: true, MS: 5}
	unknown := Outcome{Unknown: true, MS: -1, Error: "ICMP not permitted"}
	down := monitorState{State: StateDown, Failures: 3, IncidentID: "i1", Notified: true}
	for _, c := range []struct {
		name      string
		in        monitorState
		o         Outcome
		threshold int
		want      State
		failures  int
		tr        transition
	}{
		{"pending fail", monitorState{State: StatePending}, fail, 3, StatePending, 1, none},
		{"pending ok", monitorState{State: StatePending}, ok, 3, StateUp, 0, none},
		{"up two fails", monitorState{State: StateUp, Failures: 1}, fail, 3, StateUp, 2, none},
		{"up third fail", monitorState{State: StateUp, Failures: 2}, fail, 3, StateDown, 3, wentDown},
		{"down fail", down, fail, 3, StateDown, 4, none},
		{"down ok", down, ok, 3, StateUp, 0, wentUp},
		{"up unknown", monitorState{State: StateUp}, unknown, 3, StateUnknown, 0, none},
		{"down unknown", down, unknown, 3, StateDown, 3, none},
		{"threshold 1", monitorState{State: StateUp}, fail, 1, StateDown, 1, wentDown},
	} {
		got, tr := step(c.in, c.o, c.threshold, now)
		if got.State != c.want || got.Failures != c.failures || tr != c.tr {
			t.Errorf("%s: got %+v %v, want %s failures %d transition %v", c.name, got, tr, c.want, c.failures, c.tr)
		}
		if c.name == "down unknown" && (got.IncidentID != "i1" || !got.Notified) {
			t.Errorf("down unknown lost the incident: %+v", got)
		}
		if c.name == "down ok" && got.IncidentID != "" {
			t.Errorf("down ok kept the incident: %+v", got)
		}
	}
}

// recPub records Publish and Resolve calls in order.
type recPub struct {
	mu     sync.Mutex
	calls  []string
	events []events.Event
}

func (p *recPub) Publish(e events.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, "publish "+e.Type)
	p.events = append(p.events, e)
}

func (p *recPub) Resolve(typ, key string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, "resolve "+typ+" "+key)
}

// take returns the calls and events since the last take.
func (p *recPub) take() ([]string, []events.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, e := p.calls, p.events
	p.calls, p.events = nil, nil
	return c, e
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) set(t time.Time) { c.mu.Lock(); defer c.mu.Unlock(); c.t = t }

// script is a probe that returns the queued outcomes per monitor ID.
type script struct {
	t  *testing.T
	mu sync.Mutex
	q  map[string][]Outcome
}

func (s *script) push(id string, o ...Outcome) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.q[id] = append(s.q[id], o...)
}

func (s *script) left(id string) int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.q[id]) }

func (s *script) probe(_ context.Context, m Monitor) Outcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.q[m.ID]) == 0 {
		s.t.Errorf("unexpected check of %s", m.Name)
		return Outcome{Unknown: true, MS: -1}
	}
	o := s.q[m.ID][0]
	s.q[m.ID] = s.q[m.ID][1:]
	return o
}

type schedEnv struct {
	t     *testing.T
	ctx   context.Context
	st    *store.Store
	repo  *Repo
	clock *fakeClock
	sc    *script
}

func (e *schedEnv) newScheduler(pub events.Publisher, met *metrics.Metrics) (*scheduler, *writer) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	w := newWriter(e.st, e.repo, pub, met, log)
	s := newScheduler(&Prober{}, w, met, e.clock.now, log)
	s.probe = e.sc.probe
	s.jitter = func(time.Duration) time.Duration { return 0 }
	return s, w
}

func (e *schedEnv) monitor(m Monitor) Monitor {
	e.t.Helper()
	if err := m.Normalize(); err != nil {
		e.t.Fatal(err)
	}
	if err := e.repo.CreateMonitor(e.ctx, e.st.DB, &m); err != nil {
		e.t.Fatal(err)
	}
	return m
}

// flush stores every queued record of w.
func (e *schedEnv) flush(w *writer) {
	e.t.Helper()
	var recs []record
	for {
		select {
		case r := <-w.in:
			recs = append(recs, r)
			continue
		default:
		}
		break
	}
	if err := w.store(e.ctx, recs); err != nil {
		e.t.Fatal(err)
	}
}

// checkAt sets the clock, runs the due checks with the given outcomes of m and stores the records.
func (e *schedEnv) checkAt(s *scheduler, w *writer, at time.Time, id string, o ...Outcome) {
	e.t.Helper()
	e.clock.set(at)
	e.sc.push(id, o...)
	for range o {
		s.runDue(e.ctx)
		s.workers.Wait()
	}
	if n := e.sc.left(id); n != 0 {
		e.t.Fatalf("at %s: %d outcomes not used", at.Format(time.TimeOnly), n)
	}
	e.flush(w)
}

func (e *schedEnv) stored(id string) Monitor {
	e.t.Helper()
	m, err := e.repo.GetMonitor(e.ctx, e.st.DB, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return m
}

func (e *schedEnv) incidents(id string) []Incident {
	e.t.Helper()
	list, err := e.repo.ListIncidents(e.ctx, e.st.DB, IncidentFilter{MonitorIDs: []string{id}})
	if err != nil {
		e.t.Fatal(err)
	}
	return list
}

func (e *schedEnv) results(id string) []Result {
	e.t.Helper()
	list, err := e.repo.Results(e.ctx, e.st.DB, id, time.Unix(0, 0), e.clock.now().Add(time.Hour), 100)
	if err != nil {
		e.t.Fatal(err)
	}
	return list
}

func schedMonitor(name, hostID string, threshold int) Monitor {
	m := DefaultMonitor(TypeHTTP)
	m.Name, m.HostID, m.FailureThreshold = name, hostID, threshold
	m.HTTP.URL = "http://192.0.2.10/"
	return m
}

func TestScheduler(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
		clock := &fakeClock{t: t0}
		e := &schedEnv{t: t, ctx: context.Background(), st: st, repo: NewRepo(st, clock.now), clock: clock, sc: &script{t: t, q: map[string][]Outcome{}}}
		fail503 := Outcome{MS: 12, StatusCode: 503, Error: "HTTP 503"}
		okOut := Outcome{OK: true, MS: 20, StatusCode: 200}

		// Main timeline: http monitor on h1, interval 60 s, threshold 2.
		web := e.monitor(schedMonitor("web", "h1", 2))
		pub := &recPub{}
		s, w := e.newScheduler(pub, nil)
		if err := s.load(e.ctx); err != nil {
			t.Fatal(err)
		}
		e.checkAt(s, w, t0, web.ID, fail503)
		if next := s.states[web.ID].next; !next.Equal(t0.Add(30 * time.Second)) {
			t.Fatalf("next after the first failure: %s", next)
		}
		e.checkAt(s, w, t0.Add(30*time.Second), web.ID, fail503)
		if m := e.stored(web.ID); m.State != StateDown || m.LastError != "HTTP 503" {
			t.Fatalf("after two failures: %+v", m)
		}
		incs := e.incidents(web.ID)
		if len(incs) != 1 || incs[0].Cause != "HTTP 503" || !incs[0].EndedAt.IsZero() || !incs[0].Notified {
			t.Fatalf("incident: %+v", incs)
		}
		calls, evs := pub.take()
		if strings.Join(calls, "|") != "resolve uptime.monitor_up "+web.ID+"|publish uptime.monitor_down" {
			t.Fatalf("down calls: %v", calls)
		}
		down := evs[0]
		if down.Key != web.ID || len(down.HostIDs) != 1 || down.HostIDs[0] != "h1" || down.Fields["cause"] != "HTTP 503" ||
			down.Path != "/uptime/monitors/"+web.ID || down.Title != "Down: web" || down.Severity != events.Warning {
			t.Fatalf("down event: %+v", down)
		}
		res := e.results(web.ID)
		if len(res) != 2 || res[0].State != StateDown || res[1].State != StateUp || res[0].OK {
			t.Fatalf("results: %+v", res)
		}
		hours, err := e.repo.History(e.ctx, st.DB, web.ID, t0, t0.Add(time.Hour), false, time.UTC)
		if err != nil || len(hours) != 1 || hours[0].Checks != 2 || hours[0].Failed != 2 || hours[0].Down != 1 || hours[0].AvgMS != 12 {
			t.Fatalf("hourly: %+v %v", hours, err)
		}

		e.checkAt(s, w, t0.Add(90*time.Second), web.ID, okOut)
		if incs := e.incidents(web.ID); !incs[0].EndedAt.Equal(t0.Add(90 * time.Second)) {
			t.Fatalf("incident not closed: %+v", incs)
		}
		calls, evs = pub.take()
		if strings.Join(calls, "|") != "resolve uptime.monitor_down "+web.ID+"|publish uptime.monitor_up" || evs[0].Fields["duration"] != "1m0s" {
			t.Fatalf("up calls: %v %+v", calls, evs)
		}

		// Flap: down again at t0+3 min, within 15 min of the last down event.
		e.checkAt(s, w, t0.Add(150*time.Second), web.ID, fail503)
		e.checkAt(s, w, t0.Add(3*time.Minute), web.ID, fail503)
		incs = e.incidents(web.ID)
		if len(incs) != 2 || incs[0].Notified || !incs[0].EndedAt.IsZero() {
			t.Fatalf("second incident: %+v", incs)
		}
		if _, evs := pub.take(); len(evs) != 0 {
			t.Fatalf("events while flapping: %+v", evs)
		}
		e.clock.set(t0.Add(10 * time.Minute))
		s.flapTick(e.ctx)
		e.flush(w)
		if _, evs := pub.take(); len(evs) != 0 {
			t.Fatalf("flap tick before 15 min: %+v", evs)
		}
		guardEnd := t0.Add(30*time.Second + flapGuard)
		e.clock.set(guardEnd)
		s.flapTick(e.ctx)
		e.flush(w)
		calls, evs = pub.take()
		if len(evs) != 1 || evs[0].Type != events.MonitorDown || calls[0] != "resolve uptime.monitor_up "+web.ID {
			t.Fatalf("late down event: %v", calls)
		}
		if incs := e.incidents(web.ID); !incs[0].Notified {
			t.Fatalf("late event not marked: %+v", incs[0])
		}
		e.checkAt(s, w, guardEnd, web.ID, okOut)
		if _, evs := pub.take(); len(evs) != 1 || evs[0].Type != events.MonitorUp {
			t.Fatalf("up after late down: %+v", evs)
		}
		// A third incident inside the guard window opens and closes without events.
		e.checkAt(s, w, t0.Add(16*time.Minute), web.ID, fail503)
		e.checkAt(s, w, t0.Add(16*time.Minute+30*time.Second), web.ID, fail503)
		e.checkAt(s, w, t0.Add(17*time.Minute+30*time.Second), web.ID, okOut)
		e.clock.set(t0.Add(31 * time.Minute))
		s.flapTick(e.ctx)
		e.flush(w)
		if incs := e.incidents(web.ID); len(incs) != 3 || incs[0].EndedAt.IsZero() {
			t.Fatalf("third incident: %+v", incs)
		}
		if _, evs := pub.take(); len(evs) != 0 {
			t.Fatalf("events of the third incident: %+v", evs)
		}

		// Restart: down and notified, then a new scheduler loads the state; only the up event follows.
		e.checkAt(s, w, t0.Add(31*time.Minute), web.ID, fail503)
		e.checkAt(s, w, t0.Add(31*time.Minute+30*time.Second), web.ID, fail503)
		if _, evs := pub.take(); len(evs) != 1 || evs[0].Type != events.MonitorDown {
			t.Fatalf("down before restart: %+v", evs)
		}
		pub2 := &recPub{}
		s2, w2 := e.newScheduler(pub2, nil)
		if err := s2.load(e.ctx); err != nil {
			t.Fatal(err)
		}
		if st := s2.states[web.ID].st; st.State != StateDown || st.IncidentID == "" || !st.Notified {
			t.Fatalf("loaded state: %+v", st)
		}
		s2.flapTick(e.ctx)
		e.checkAt(s2, w2, t0.Add(33*time.Minute), web.ID, okOut)
		if calls, evs := pub2.take(); len(evs) != 1 || evs[0].Type != events.MonitorUp || len(calls) != 2 {
			t.Fatalf("after restart: %v", calls)
		}

		// Unknown: the state is unknown, no result, no incident.
		ping := DefaultMonitor(TypePing)
		ping.Name, ping.Ping.Host = "gw", "192.0.2.1"
		ping = e.monitor(ping)
		s3, w3 := e.newScheduler(&recPub{}, nil)
		s3.upsert(ping)
		e.checkAt(s3, w3, t0.Add(40*time.Minute), ping.ID, Outcome{Unknown: true, MS: -1, Error: "ICMP not permitted"})
		if m := e.stored(ping.ID); m.State != StateUnknown || m.LastError != "ICMP not permitted" {
			t.Fatalf("unknown: %+v", m)
		}
		if len(e.results(ping.ID)) != 0 || len(e.incidents(ping.ID)) != 0 {
			t.Fatal("unknown stored a result or an incident")
		}

		// Shutdown: queued records are stored when the writer's context ends.
		_, w4 := e.newScheduler(&recPub{}, nil)
		for i := range 5 {
			r := Result{MonitorID: ping.ID, Time: t0.Add(time.Duration(i) * time.Second), OK: true, State: StateUp, MS: 1}
			w4.in <- record{Monitor: ping, Result: &r}
		}
		cctx, cancel := context.WithCancel(e.ctx)
		cancel()
		done := make(chan struct{})
		go func() { w4.run(cctx); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("writer did not return")
		}
		if n := len(e.results(ping.ID)); n != 5 {
			t.Fatalf("results after shutdown: %d", n)
		}

		// checkNow, a monitor deleted while its record is queued, pausing a down monitor, metrics.
		met := metrics.New()
		pub5 := &recPub{}
		s5, w5 := e.newScheduler(pub5, met)
		now5 := e.monitor(schedMonitor("now", "", 3))
		gone := e.monitor(schedMonitor("gone", "", 1))
		paused := e.monitor(schedMonitor("paused", "h2", 1))
		for _, m := range []Monitor{now5, gone, paused} {
			s5.upsert(m)
		}
		e.clock.set(t0.Add(50 * time.Minute))
		e.sc.push(now5.ID, okOut)
		r, o, err := s5.checkNow(e.ctx, now5.ID)
		if err != nil || !o.OK || r.MS != 20 || r.State != StateUp {
			t.Fatalf("checkNow: %+v %+v %v", r, o, err)
		}
		e.flush(w5)
		if res := e.results(now5.ID); len(res) != 1 || !res[0].Time.Equal(r.Time) || res[0].MS != 20 {
			t.Fatalf("checkNow row: %+v", res)
		}

		e.sc.push(gone.ID, fail503)
		if _, _, err := s5.checkNow(e.ctx, gone.ID); err != nil {
			t.Fatal(err)
		}
		if err := e.repo.DeleteMonitor(e.ctx, st.DB, gone.ID); err != nil {
			t.Fatal(err)
		}
		s5.remove(gone.ID)
		e.flush(w5)
		if len(e.results(gone.ID)) != 0 || len(e.incidents(gone.ID)) != 0 {
			t.Fatal("a deleted monitor got rows")
		}
		if _, evs := pub5.take(); len(evs) != 0 {
			t.Fatalf("events of a deleted monitor: %+v", evs)
		}

		e.sc.push(paused.ID, fail503)
		if _, _, err := s5.checkNow(e.ctx, paused.ID); err != nil {
			t.Fatal(err)
		}
		e.flush(w5)
		pub5.take()
		paused.Enabled = false
		s5.upsert(paused)
		e.flush(w5)
		if incs := e.incidents(paused.ID); len(incs) != 1 || !incs[0].EndedAt.Equal(t0.Add(50*time.Minute)) {
			t.Fatalf("pause did not close the incident: %+v", incs)
		}
		if m := e.stored(paused.ID); m.State != StatePaused {
			t.Fatalf("paused state: %+v", m)
		}
		if calls, evs := pub5.take(); len(evs) != 0 || strings.Join(calls, "|") != "resolve uptime.monitor_down "+paused.ID {
			t.Fatalf("pause calls: %v", calls)
		}

		rec := httptest.NewRecorder()
		met.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
		if !strings.Contains(rec.Body.String(), `npme_uptime_checks_total{result="failed",type="http"} 2`) {
			t.Fatalf("metrics: %s", rec.Body.String())
		}
	})
}

// TestUptimeReminder: a monitor that stays down gets a reminder every 15 minutes, none after it is up again.
func TestUptimeReminder(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
		clock := &fakeClock{t: t0}
		e := &schedEnv{t: t, ctx: context.Background(), st: st, repo: NewRepo(st, clock.now), clock: clock, sc: &script{t: t, q: map[string][]Outcome{}}}
		m1 := e.monitor(schedMonitor("m1", "h1", 1))
		pub := &recPub{}
		s, w := e.newScheduler(pub, nil)
		if err := s.load(e.ctx); err != nil {
			t.Fatal(err)
		}
		e.checkAt(s, w, t0, m1.ID, Outcome{MS: 12, StatusCode: 503, Error: "HTTP 503"})
		if _, evs := pub.take(); len(evs) != 1 || evs[0].Repeat || evs[0].Fields["reminder"] != "false" {
			t.Fatalf("down event: %+v", evs)
		}
		tick := func(at time.Time) []events.Event {
			t.Helper()
			e.clock.set(at)
			s.flapTick(e.ctx)
			e.flush(w)
			_, evs := pub.take()
			return evs
		}
		if evs := tick(t0.Add(14 * time.Minute)); len(evs) != 0 {
			t.Fatalf("reminder before 15 min: %+v", evs)
		}
		evs := tick(t0.Add(15 * time.Minute))
		if len(evs) != 1 || !evs[0].Repeat || evs[0].Type != events.MonitorDown || evs[0].Key != m1.ID ||
			evs[0].Title != "Still down: m1" || evs[0].Fields["reminder"] != "true" ||
			evs[0].Message != "m1 is down since 2026-12-17 10:00:00 UTC (15m0s): HTTP 503." {
			t.Fatalf("reminder: %+v", evs)
		}
		e.checkAt(s, w, t0.Add(16*time.Minute), m1.ID, Outcome{OK: true, MS: 20, StatusCode: 200})
		if _, evs := pub.take(); len(evs) != 1 || evs[0].Type != events.MonitorUp {
			t.Fatalf("up: %+v", evs)
		}
		if evs := tick(t0.Add(31 * time.Minute)); len(evs) != 0 {
			t.Fatalf("reminder after up: %+v", evs)
		}
	})
}

// TestSchedulerLoad: a monitor stored as paused never makes the loop wait for a past time, and load closes stray
// open incidents.
func TestSchedulerLoad(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
		clock := &fakeClock{t: t0}
		e := &schedEnv{t: t, ctx: context.Background(), st: st, repo: NewRepo(st, clock.now), clock: clock, sc: &script{t: t, q: map[string][]Outcome{}}}
		save := func(m Monitor) {
			if err := e.repo.SaveState(e.ctx, st.DB, m); err != nil {
				t.Fatal(err)
			}
		}
		openInc := func(id string, start time.Time) Incident {
			i := Incident{MonitorID: id, StartedAt: start, Cause: "timeout", Notified: true}
			if err := e.repo.OpenIncident(e.ctx, st.DB, &i); err != nil {
				t.Fatal(err)
			}
			return i
		}

		// Managed monitor stored paused (its host was disabled), enabled.
		hostPaused := schedMonitor("host paused", "h1", 2)
		hostPaused.Managed = "http"
		hostPaused = e.monitor(hostPaused)
		hostPaused.State, hostPaused.StateSince = StatePaused, t0.Add(-time.Hour)
		save(hostPaused)
		// Up monitor with an open incident left behind.
		up := e.monitor(schedMonitor("up", "", 2))
		up.State, up.StateSince = StateUp, t0.Add(-2*time.Minute)
		save(up)
		stray := openInc(up.ID, t0.Add(-10*time.Minute))
		// Down monitor with two open incidents: the older one is closed when the newer one started.
		down := e.monitor(schedMonitor("down", "", 2))
		down.State, down.StateSince = StateDown, t0.Add(-5*time.Minute)
		save(down)
		older := openInc(down.ID, t0.Add(-20*time.Minute))
		newer := openInc(down.ID, t0.Add(-5*time.Minute))

		pub := &recPub{}
		s, w := e.newScheduler(pub, nil)
		if err := s.load(e.ctx); err != nil {
			t.Fatal(err)
		}
		if calls, _ := pub.take(); len(calls) != 2 {
			t.Fatalf("resolves at load: %v", calls)
		}
		if got := e.incidents(up.ID); len(got) != 1 || got[0].ID != stray.ID || !got[0].EndedAt.Equal(up.StateSince) {
			t.Fatalf("stray incident of an up monitor: %+v", got)
		}
		got := e.incidents(down.ID)
		if len(got) != 2 || got[0].ID != newer.ID || !got[0].EndedAt.IsZero() || got[1].ID != older.ID || !got[1].EndedAt.Equal(newer.StartedAt) {
			t.Fatalf("incidents of the down monitor: %+v", got)
		}
		if s.states[down.ID].st.IncidentID != newer.ID {
			t.Fatalf("attached incident: %+v", s.states[down.ID].st)
		}

		// Only the two active monitors are due; afterwards the next due time is in the future.
		e.clock.set(t0.Add(2 * time.Minute))
		e.sc.push(up.ID, Outcome{OK: true, MS: 1})
		e.sc.push(down.ID, Outcome{MS: -1, Error: "timeout"})
		s.runDue(e.ctx)
		s.workers.Wait()
		if next, ok := s.nextDue(); !ok || !next.After(e.clock.now()) {
			t.Fatalf("next due %s %v: the loop would spin", next, ok)
		}
		e.flush(w)
		// Resume through setHostDisabled; then the monitor is checked.
		s.setHostDisabled(nil)
		e.checkAt(s, w, t0.Add(2*time.Minute+30*time.Second), hostPaused.ID, Outcome{OK: true, MS: 1})
		if m := e.stored(hostPaused.ID); m.State != StateUp {
			t.Fatalf("resumed monitor: %+v", m)
		}
	})
}

// TestWriterRetry: a failed batch is kept and stored by the next flush; after writerAttempts failures it is dropped
// and counted.
func TestWriterRetry(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
		clock := &fakeClock{t: t0}
		e := &schedEnv{t: t, ctx: context.Background(), st: st, repo: NewRepo(st, clock.now), clock: clock}
		m := e.monitor(schedMonitor("web", "", 2))
		met := metrics.New()
		w := newWriter(st, e.repo, &recPub{}, met, slog.New(slog.NewTextHandler(io.Discard, nil)))
		rename := func(from, to string) {
			if _, err := st.DB.ExecContext(e.ctx, "ALTER TABLE "+from+" RENAME TO "+to); err != nil {
				t.Fatal(err)
			}
		}
		res := Result{MonitorID: m.ID, Time: t0, OK: true, State: StateUp, MS: 5}
		w.batch = []record{{Monitor: m, Result: &res}}

		rename("uptime_results", "uptime_results_off")
		w.flush(e.ctx, time.Second, false)
		if len(w.batch) != 1 || w.attempts != 1 {
			t.Fatalf("failed batch not kept: %d records, %d attempts", len(w.batch), w.attempts)
		}
		rename("uptime_results_off", "uptime_results")
		w.flush(e.ctx, time.Second, false)
		if len(w.batch) != 0 || len(e.results(m.ID)) != 1 {
			t.Fatalf("retry: %d left, %d stored", len(w.batch), len(e.results(m.ID)))
		}
		if h, err := e.repo.History(e.ctx, st.DB, m.ID, t0, t0.Add(time.Hour), false, time.UTC); err != nil || len(h) != 1 || h[0].Checks != 1 {
			t.Fatalf("hourly after retry: %+v %v", h, err)
		}

		res2 := Result{MonitorID: m.ID, Time: t0.Add(time.Minute), OK: true, State: StateUp, MS: 5}
		w.batch = []record{{Monitor: m, Result: &res2}}
		rename("uptime_results", "uptime_results_off")
		for range writerAttempts {
			w.flush(e.ctx, time.Second, false)
		}
		rename("uptime_results_off", "uptime_results")
		if len(w.batch) != 0 || w.attempts != 0 {
			t.Fatalf("batch not dropped: %d records, %d attempts", len(w.batch), w.attempts)
		}
		rec := httptest.NewRecorder()
		met.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
		if !strings.Contains(rec.Body.String(), "npme_uptime_records_dropped_total 1") {
			t.Fatal("dropped records not counted")
		}
	})
}
