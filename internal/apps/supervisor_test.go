package apps

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/fcgi"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
)

func TestStateMachine(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	tm := func(m float64) time.Time { return t0.Add(time.Duration(m * float64(time.Minute))) }
	crash := func(d time.Duration, reason string) []Action {
		return []Action{{Kind: ActMarkDown}, {Kind: ActCrashed, After: d, Reason: reason}, {Kind: ActScheduleRestart, After: d, Reason: reason}}
	}
	crashStop := func(d time.Duration, reason string) []Action {
		return []Action{{Kind: ActMarkDown}, {Kind: ActStop, Reason: reason}, {Kind: ActCrashed, After: d, Reason: reason}, {Kind: ActScheduleRestart, After: d, Reason: reason}}
	}
	start := []Action{{Kind: ActStart}}
	up := []Action{{Kind: ActMarkUp}}
	exit1 := func(at time.Time) Input { return Input{Kind: InExit, Exit: Exit{Code: 1}, At: at} }
	in := func(k InputKind, at time.Time) Input { return Input{Kind: k, At: at} }

	type step struct {
		in      Input
		state   State
		acts    []Action
		backoff time.Duration // checked when non-zero
	}

	// Crashes 6 minutes apart never reach 5 within 10 minutes: the delay doubles up to the cap.
	doubling := []step{{in: in(InStart, t0), state: StateStarting, acts: start}}
	for i, s := range []int{1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300} {
		at, d := tm(float64(6*i)+1), time.Duration(s)*time.Second
		doubling = append(doubling,
			step{in: exit1(at), state: StateBackoff, acts: crash(d, reasonCrash)},
			step{in: in(InBackoffDone, at.Add(d)), state: StateStarting, acts: start})
	}

	// Five crashes within 10 minutes: crash loop, no restart until the next start, resolved by the next healthy start.
	var loop []step
	for i, s := range []int{1, 2, 4, 8} {
		d := time.Duration(s) * time.Second
		loop = append(loop,
			step{in: exit1(tm(float64(i))), state: StateBackoff, acts: crash(d, reasonCrash)},
			step{in: in(InBackoffDone, tm(float64(i)+0.5)), state: StateStarting, acts: start})
	}
	loop = append(loop,
		step{in: exit1(tm(4)), state: StateCrashed, acts: []Action{{Kind: ActMarkDown}, {Kind: ActCrashLoop, Reason: reasonCrash}}},
		step{in: in(InBackoffDone, tm(4.5)), state: StateCrashed},
		step{in: in(InStart, tm(5)), state: StateStarting, acts: start},
		step{in: in(InHealthOK, tm(5.1)), state: StateRunning, acts: []Action{{Kind: ActMarkUp}, {Kind: ActResolveLoop}}},
		step{in: exit1(tm(6)), state: StateBackoff, acts: crash(time.Second, reasonCrash)}, // the start began a fresh count
	)

	cases := []struct {
		name   string
		policy string
		state  State
		steps  []step
	}{
		{"start, healthy, crash, restart", RestartAlways, StateStopped, []step{
			{in: in(InStart, t0), state: StateStarting, acts: start},
			{in: in(InHealthFail, tm(0.1)), state: StateStarting}, // failures while starting only wait for the timeout
			{in: in(InHealthOK, tm(0.2)), state: StateRunning, acts: up},
			{in: exit1(tm(1)), state: StateBackoff, acts: crash(time.Second, reasonCrash)},
			{in: in(InBackoffDone, tm(1).Add(time.Second)), state: StateStarting, acts: start},
		}},
		{"backoff doubles up to 300 s", RestartAlways, StateStopped, doubling},
		{"crash loop", RestartAlways, StateStarting, loop},
		{"on-failure and exit code 0", RestartOnFailure, StateRunning, []step{
			{in: Input{Kind: InExit, Exit: Exit{Code: 0}, At: t0}, state: StateStopped, acts: []Action{{Kind: ActMarkDown}}},
		}},
		{"on-failure and exit code 1", RestartOnFailure, StateRunning, []step{
			{in: exit1(t0), state: StateBackoff, acts: crash(time.Second, reasonCrash)},
		}},
		{"always and exit code 0", RestartAlways, StateRunning, []step{
			{in: Input{Kind: InExit, Exit: Exit{Code: 0}, At: t0}, state: StateBackoff, acts: crash(time.Second, reasonCrash)},
		}},
		{"health failures", RestartAlways, StateRunning, []step{
			{in: in(InHealthFail, t0), state: StateRunning},
			{in: in(InHealthFail, tm(0.2)), state: StateRunning},
			{in: in(InHealthOK, tm(0.4)), state: StateRunning}, // a success resets the count
			{in: in(InHealthFail, tm(0.6)), state: StateRunning},
			{in: in(InHealthFail, tm(0.8)), state: StateRunning},
			{in: in(InHealthFail, tm(1)), state: StateUnhealthy, acts: []Action{{Kind: ActMarkDown}}},
			{in: in(InHealthOK, tm(1.2)), state: StateRunning, acts: up},
		}},
		{"unhealthy for 5 minutes", RestartAlways, StateRunning, []step{
			{in: in(InHealthFail, t0), state: StateRunning},
			{in: in(InHealthFail, t0), state: StateRunning},
			{in: in(InHealthFail, t0), state: StateUnhealthy, acts: []Action{{Kind: ActMarkDown}}},
			{in: in(InHealthFail, tm(4.9)), state: StateUnhealthy},
			{in: in(InTick, tm(5)), state: StateBackoff, acts: crashStop(time.Second, reasonUnhealthy)},
		}},
		{"10 minutes healthy reset the backoff", RestartAlways, StateStarting, []step{
			{in: exit1(t0), state: StateBackoff, acts: crash(time.Second, reasonCrash), backoff: 2 * time.Second},
			{in: in(InBackoffDone, tm(0.1)), state: StateStarting, acts: start},
			{in: exit1(tm(0.2)), state: StateBackoff, acts: crash(2*time.Second, reasonCrash), backoff: 4 * time.Second},
			{in: in(InBackoffDone, tm(0.3)), state: StateStarting, acts: start},
			{in: in(InHealthOK, tm(1)), state: StateRunning, acts: up},
			{in: in(InTick, tm(10.9)), state: StateRunning, backoff: 4 * time.Second},
			{in: in(InHealthOK, tm(11)), state: StateRunning, acts: []Action{{Kind: ActResolveCrash}}, backoff: time.Second},
			{in: in(InTick, tm(12)), state: StateRunning, backoff: time.Second}, // resolved once
		}},
		{"stop while backoff", RestartAlways, StateRunning, []step{
			{in: exit1(t0), state: StateBackoff, acts: crash(time.Second, reasonCrash)},
			{in: in(InStop, tm(0.01)), state: StateStopped},
			{in: in(InBackoffDone, tm(0.02)), state: StateStopped},
		}},
		{"stop", RestartAlways, StateRunning, []step{
			{in: in(InStop, t0), state: StateStopping, acts: []Action{{Kind: ActMarkDown}, {Kind: ActStop}}},
			{in: Input{Kind: InExit, Exit: Exit{Code: -1, Signal: "SIGTERM"}, At: tm(0.1)}, state: StateStopped},
		}},
		{"start timeout counts as a crash", RestartAlways, StateStarting, []step{
			{in: in(InStartTimeout, t0), state: StateBackoff, acts: crashStop(time.Second, reasonStartTimeout)},
			{in: in(InBackoffDone, tm(0.1)), state: StateStarting, acts: start},
			{in: in(InStartTimeout, tm(1.1)), state: StateBackoff, acts: crashStop(2*time.Second, reasonStartTimeout)},
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := newMachine(c.policy)
			m.State = c.state
			for i, s := range c.steps {
				acts := m.step(s.in)
				if m.State != s.state || !slices.Equal(acts, s.acts) {
					t.Fatalf("step %d (input %d): state %s, actions %+v; want %s, %+v", i, s.in.Kind, m.State, acts, s.state, s.acts)
				}
				if s.backoff != 0 && m.Backoff != s.backoff {
					t.Fatalf("step %d: backoff %s, want %s", i, m.Backoff, s.backoff)
				}
			}
		})
	}
}

// fakeChecker answers like a healthy or an unhealthy instance. While gate is set, every check waits until the gate
// is closed (inFlight counts the waiting ones).
type fakeChecker struct {
	healthy  atomic.Bool
	gate     atomic.Pointer[chan struct{}]
	inFlight atomic.Int32
}

func (c *fakeChecker) Check(ctx context.Context, _ int) error {
	if g := c.gate.Load(); g != nil {
		c.inFlight.Add(1)
		select {
		case <-*g:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if c.healthy.Load() {
		return nil
	}
	return errors.New("not healthy")
}

// fakeStarts starts fake instances: each one ends when it is stopped or, with crash set, at once with exit code 1.
type fakeStarts struct {
	crash    atomic.Bool
	n        atomic.Int32
	holdStop atomic.Pointer[chan struct{}] // while set, a stop waits until it is closed
}

func (f *fakeStarts) start(context.Context) (*Instance, error) {
	n := int(f.n.Add(1))
	done := make(chan Exit, 1)
	var once sync.Once
	end := func(e Exit) Exit {
		once.Do(func() { done <- e })
		return e
	}
	inst := NewInstance("fake", 20000+n, 1000+n, func(time.Duration) Exit {
		if h := f.holdStop.Load(); h != nil {
			<-*h
		}
		return end(Exit{Code: -1, Signal: "SIGTERM", At: time.Now()})
	}, done)
	if f.crash.Load() {
		end(Exit{Code: 1, At: time.Now()})
	}
	return inst, nil
}

func fastTimings() timings {
	return timings{
		healthEvery: 5 * time.Millisecond, startPoll: 2 * time.Millisecond, healthTimeout: time.Second,
		unhealthyRestart: time.Hour, backoffMin: time.Millisecond, backoffMax: 4 * time.Millisecond,
		healthyReset: time.Hour, loopWindow: time.Hour, loopCrashes: 5,
	}
}

func waitFor(t *testing.T, s *Supervisor, what string, ok func(Snapshot) bool) Snapshot {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		snap := s.Snapshot()
		if ok(snap) {
			return snap
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; snapshot %+v", what, snap)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSupervisor(t *testing.T) {
	const appID = "0194f000-0000-7000-8000-000000000001"

	t.Run("marker only while running", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), appID+".up")
		chk := &fakeChecker{}
		starts := &fakeStarts{}
		s := NewSupervisor(appID, RestartAlways, marker, chk, Hooks{Start: starts.start}, time.Now, nil)
		s.m.timings = fastTimings()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go s.Run(ctx)

		markerExists := func() bool {
			_, err := os.Stat(marker)
			return err == nil
		}
		s.Start()
		waitFor(t, s, "a started instance", func(x Snapshot) bool { return x.State == StateStarting && x.PID != 0 })
		if markerExists() {
			t.Fatal("marker exists while starting")
		}
		chk.healthy.Store(true)
		waitFor(t, s, "running", func(x Snapshot) bool { return x.State == StateRunning })
		if !markerExists() {
			t.Fatal("marker missing while running")
		}
		chk.healthy.Store(false)
		waitFor(t, s, "unhealthy", func(x Snapshot) bool { return x.State == StateUnhealthy })
		if markerExists() {
			t.Fatal("marker exists while unhealthy")
		}
		chk.healthy.Store(true)
		waitFor(t, s, "running again", func(x Snapshot) bool { return x.State == StateRunning })
		if !markerExists() {
			t.Fatal("marker missing while running again")
		}
		select {
		case <-s.Stop(time.Second):
		case <-time.After(5 * time.Second):
			t.Fatal("Stop did not finish")
		}
		if snap := s.Snapshot(); snap.State != StateStopped || snap.PID != 0 {
			t.Fatalf("after Stop: %+v", snap)
		}
		if markerExists() {
			t.Fatal("marker exists after Stop")
		}
		if starts.n.Load() != 1 {
			t.Fatalf("%d starts, want 1", starts.n.Load())
		}
	})

	t.Run("late check of a stopping instance", func(t *testing.T) {
		// Running app, a check in flight; Stop and Start before the old instance has ended; the old check then
		// answers OK. It must not mark the app running: the new instance starts once the old one is gone.
		marker := filepath.Join(t.TempDir(), appID+".up")
		chk := &fakeChecker{}
		chk.healthy.Store(true)
		starts := &fakeStarts{}
		s := NewSupervisor(appID, RestartAlways, marker, chk, Hooks{Start: starts.start}, time.Now, nil)
		s.m.timings = fastTimings()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go s.Run(ctx)

		s.Start()
		waitFor(t, s, "running", func(x Snapshot) bool { return x.State == StateRunning })
		checkGate, stopGate := make(chan struct{}), make(chan struct{})
		chk.gate.Store(&checkGate)
		for deadline := time.Now().Add(5 * time.Second); chk.inFlight.Load() == 0; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("no check in flight")
			}
		}
		starts.holdStop.Store(&stopGate)
		s.Stop(time.Second)
		s.Start()
		waitFor(t, s, "starting while the old instance ends", func(x Snapshot) bool { return x.State == StateStarting })
		chk.gate.Store(nil)
		close(checkGate)
		time.Sleep(30 * time.Millisecond)
		if snap := s.Snapshot(); snap.State != StateStarting {
			t.Fatalf("the old instance's check changed the state: %+v", snap)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatal("marker created by the old instance's check")
		}
		close(stopGate)
		snap := waitFor(t, s, "the new instance running", func(x Snapshot) bool { return x.State == StateRunning })
		if snap.PID != 1002 || starts.n.Load() != 2 {
			t.Fatalf("snapshot %+v after %d starts, want the second instance", snap, starts.n.Load())
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatal("marker missing for the new instance")
		}
	})

	t.Run("crash loop publishes one event", func(t *testing.T) {
		var mu sync.Mutex
		var published []events.Event
		var restarts []string
		var sweeps atomic.Int32
		starts := &fakeStarts{}
		starts.crash.Store(true)
		h := Hooks{
			Start: starts.start,
			Publish: func(e events.Event) {
				mu.Lock()
				published = append(published, e)
				mu.Unlock()
			},
			Resolve:  func(string, string) {},
			Restarts: func(reason string) { mu.Lock(); restarts = append(restarts, reason); mu.Unlock() },
			Sweep:    func() { sweeps.Add(1) },
		}
		s := NewSupervisor(appID, RestartAlways, filepath.Join(t.TempDir(), appID+".up"), &fakeChecker{}, h, time.Now, nil)
		s.m.timings = fastTimings()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go s.Run(ctx)

		s.Start()
		snap := waitFor(t, s, "crashed", func(x Snapshot) bool { return x.State == StateCrashed })
		time.Sleep(30 * time.Millisecond) // no restart may follow
		if n := starts.n.Load(); n != 5 {
			t.Fatalf("%d starts, want 5", n)
		}
		if snap.Restarts != 4 || snap.LastExit == nil || snap.LastExit.Code != 1 {
			t.Fatalf("snapshot %+v", snap)
		}
		if n := sweeps.Load(); n != 5 {
			t.Fatalf("%d sweeps, want one after every ended instance (5)", n)
		}
		mu.Lock()
		defer mu.Unlock()
		var loops, crashes int
		for _, e := range published {
			switch e.Type {
			case events.AppCrashLoop:
				loops++
				if e.Key != appID {
					t.Fatalf("crash loop key %q, want the app ID", e.Key)
				}
			case events.AppCrashed:
				crashes++
			}
		}
		if loops != 1 || crashes != 4 {
			t.Fatalf("%d crash loop and %d crashed events, want 1 and 4", loops, crashes)
		}
		if len(restarts) != 4 || restarts[0] != reasonCrash {
			t.Fatalf("restarts %v", restarts)
		}
	})
}

func TestFastCGIPing(t *testing.T) {
	serve := func(t *testing.T, body string) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go fcgi.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/__npme_ping" || r.Method != http.MethodGet {
				http.NotFound(w, r)
				return
			}
			_, _ = io.WriteString(w, body)
		}))
		return ln.Addr().String()
	}
	ctx := func() context.Context {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		t.Cleanup(cancel)
		return c
	}

	if err := fcgiPing(ctx(), serve(t, "pong")); err != nil {
		t.Fatalf("pong: %v", err)
	}
	if err := fcgiPing(ctx(), serve(t, "nope")); err == nil {
		t.Fatal("nope: no error")
	}

	// A listener that accepts and never answers.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	short, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	began := time.Now()
	if err := fcgiPing(short, ln.Addr().String()); err == nil {
		t.Fatal("silent listener: no error")
	}
	if d := time.Since(began); d > 2*time.Second {
		t.Fatalf("silent listener took %s", d)
	}
}
