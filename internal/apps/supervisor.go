package apps

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginxuser"
)

// Hooks connect a Supervisor to the apps service. Every hook may be nil except Start.
type Hooks struct {
	// Start starts a new instance (the service picks version, port and env). An error counts as a crash.
	Start func(ctx context.Context) (*Instance, error)
	// Publish and Resolve raise and resolve app.crashed and app.crash_loop (key = app ID). The supervisor fills
	// Type, Key, Title, Message, Path and the fields it knows (app_id, exit_code, signal, restarts,
	// next_restart_in; app_id, crashes, window_minutes); the service adds app_name and the hosts serving the app.
	Publish func(events.Event)
	Resolve func(typ, key string)
	// Restarts is called when the supervisor restarts the app on its own (reason crash, start_timeout or unhealthy).
	Restarts func(reason string)
	// Sweep is called after an instance ended (on its own or stopped), before the supervisor starts another one: a
	// main process that exited may have left detached children (Ruling 18, carry T7-2). The service sweeps the app
	// uid only when no other instance of the app runs (a zero-downtime deploy runs a second one).
	Sweep func()
	// Exited is called when the app exited with code 0 under restart policy on-failure: the supervisor is stopped
	// and the service stores desired state stopped.
	Exited func()
}

// Snapshot is the supervisor state for views. LastExit is nil before the first exit; NextRestartAt is zero
// outside backoff.
type Snapshot struct {
	State             State
	InstancePort, PID int
	Since             time.Time // when State began
	Restarts          int       // automatic restarts
	LastExit          *Exit
	NextRestartAt     time.Time
}

// Supervisor runs one app: it starts instances through Hooks.Start, probes their health, keeps the health marker
// (nginx routes to the app only while it exists) and restarts after crashes with backoff (Ruling 17). All work
// happens in the Run goroutine; Start, Stop, Configure and Snapshot may be called from anywhere.
type Supervisor struct {
	appID, marker string
	h             Hooks
	now           func() time.Time
	log           *slog.Logger

	mu     sync.Mutex
	queue  []any
	closed bool          // Run is returning: no more messages
	ended  chan struct{} // closed when Run has stopped everything
	snap   Snapshot
	wake   chan struct{}

	// Owned by Run (set before Run starts or through the queue).
	m                         machine
	chk                       Checker
	startTimeout, stopTimeout time.Duration
	ctx                       context.Context
	inst                      *Instance // the current instance (also while it is being stopped)
	instStopping              bool      // the supervisor stops inst: its exit is no crash
	launching                 bool      // Hooks.Start runs
	launchWG                  sync.WaitGroup
	watchWG                   sync.WaitGroup // watch goroutines (WaitWatchers)
	pendingStart              bool           // start once the ending instance is gone
	stopAfterStart            bool           // stop the instance Hooks.Start returns
	stopAfterStartTimeout     time.Duration
	reqStopTimeout            time.Duration // timeout of the Stop call being handled (0 = stopTimeout)
	startFailed               bool          // lastExit stands for a failed Hooks.Start
	checking                  bool          // a health check of inst runs
	restartReason             string
	restarts                  int
	lastExit                  *Exit
	nextRestartAt             time.Time
	timers                    [timerKinds]*time.Timer
	gens                      [timerKinds]int
	waiters                   []chan struct{} // Stop callers
}

type timerKind int

const (
	timerBackoff timerKind = iota
	timerHealth
	timerDeadline // start timeout
	timerKinds
)

type (
	msgStart struct{}
	msgStop  struct {
		timeout time.Duration
		done    chan struct{}
	}
	msgConfig struct {
		policy                    string
		chk                       Checker
		startTimeout, stopTimeout time.Duration
	}
	msgStarted struct {
		inst *Instance
		err  error
	}
	msgExit struct {
		inst *Instance
		exit Exit
	}
	msgHealth struct {
		inst *Instance
		err  error
	}
	msgTimer struct {
		kind timerKind
		gen  int
	}
	msgAdopt struct {
		inst  *Instance
		reply chan adoptReply
	}
	adoptReply struct {
		old *Instance
		ok  bool
	}
)

// NewSupervisor returns a stopped supervisor of app appID with restart policy policy (RestartAlways or
// RestartOnFailure), its health marker at markerPath and checker chk. Start timeout 60 s and stop timeout 10 s
// until Configure sets the app's values. now is the clock of the state machine (nil = time.Now).
func NewSupervisor(appID string, policy string, markerPath string, chk Checker, h Hooks, now func() time.Time, log *slog.Logger) *Supervisor {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Supervisor{
		appID: appID, marker: markerPath, h: h, now: now, log: log.With("app_id", appID),
		wake: make(chan struct{}, 1), ended: make(chan struct{}),
		m: newMachine(policy), chk: chk,
		startTimeout: 60 * time.Second, stopTimeout: 10 * time.Second,
	}
	s.snap = Snapshot{State: StateStopped, Since: now()}
	return s
}

// Start asks the app to run (start, restart after crashed). It does nothing while the app runs or starts.
func (s *Supervisor) Start() { s.post(msgStart{}) }

// Stop asks the app to stop: SIGTERM, SIGKILL after timeout (≤ 0 = the configured stop timeout; for this stop
// only). The channel is closed when no instance is left (after Run returned: when Run's shutdown has finished).
func (s *Supervisor) Stop(timeout time.Duration) <-chan struct{} {
	done := make(chan struct{})
	if !s.post(msgStop{timeout: timeout, done: done}) {
		return s.ended
	}
	return done
}

// Configure sets the app's restart policy, checker and timeouts (values ≤ 0 and a nil checker keep the current
// ones). They apply from the next start, policy at once.
func (s *Supervisor) Configure(policy string, chk Checker, startTimeout, stopTimeout time.Duration) {
	s.post(msgConfig{policy: policy, chk: chk, startTimeout: startTimeout, stopTimeout: stopTimeout})
}

// Adopt makes inst the app's current instance: a zero-downtime deploy or restart started inst itself, found it
// healthy and switched nginx to its port. The app must be running or unhealthy with an instance that is neither
// starting nor being stopped; then it is running with inst (marker created), and Adopt returns the replaced instance,
// which the caller stops (its exit is no crash). ok is false otherwise (stopped, stopping, starting, backoff,
// crashed, or Run has returned): the supervisor is unchanged and the caller stops inst.
func (s *Supervisor) Adopt(inst *Instance) (old *Instance, ok bool) {
	reply := make(chan adoptReply, 1)
	if !s.post(msgAdopt{inst: inst, reply: reply}) {
		return nil, false
	}
	r := <-reply
	return r.old, r.ok
}

// Snapshot returns the current state.
func (s *Supervisor) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := s.snap
	if snap.LastExit != nil {
		e := *snap.LastExit
		snap.LastExit = &e
	}
	return snap
}

// post queues msg for Run; false when Run has returned.
func (s *Supervisor) post(msg any) bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	s.queue = append(s.queue, msg)
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return true
}

func (s *Supervisor) pop() (any, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queue) == 0 {
		return nil, false
	}
	msg := s.queue[0]
	s.queue = s.queue[1:]
	return msg, true
}

// Run is the event loop. When ctx ends it stops the instance (with the stop timeout), removes the marker and
// returns; later Stop calls return a closed channel.
func (s *Supervisor) Run(ctx context.Context) {
	s.ctx = ctx
	defer s.shutdown()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		}
		for {
			msg, ok := s.pop()
			if !ok {
				break
			}
			s.handle(msg)
			s.updateSnapshot()
			s.settle()
		}
	}
}

func (s *Supervisor) handle(msg any) {
	switch m := msg.(type) {
	case msgStart:
		s.apply(s.m.step(Input{Kind: InStart, At: s.now()}))
	case msgStop:
		s.waiters = append(s.waiters, m.done)
		s.reqStopTimeout = m.timeout // this stop only; automatic stops keep the configured timeout
		s.apply(s.m.step(Input{Kind: InStop, At: s.now()}))
		s.reqStopTimeout = 0
	case msgConfig:
		if m.policy != "" {
			s.m.Policy = m.policy
		}
		if m.chk != nil {
			s.chk = m.chk
		}
		if m.startTimeout > 0 {
			s.startTimeout = m.startTimeout
		}
		if m.stopTimeout > 0 {
			s.stopTimeout = m.stopTimeout
		}
	case msgStarted:
		s.started(m)
	case msgAdopt:
		if s.launching || s.inst == nil || s.instStopping || (s.m.State != StateRunning && s.m.State != StateUnhealthy) {
			m.reply <- adoptReply{}
			return
		}
		old := s.inst
		// The old instance's exit and a check of it still in flight are ignored from now on (they compare inst).
		s.inst, s.checking = m.inst, false
		s.goWatch(m.inst)
		s.apply(s.m.step(Input{Kind: InAdopt, At: s.now()}))
		s.armHealth()
		m.reply <- adoptReply{old: old, ok: true}
	case msgExit:
		if m.inst != s.inst {
			return
		}
		wasStopping := s.instStopping
		s.inst, s.instStopping, s.checking = nil, false, false
		s.cancelTimer(timerHealth)
		s.lastExit, s.startFailed = &m.exit, false
		// An instance the supervisor stopped on its own (start timeout, unhealthy, a start overtaking a stop) is
		// already counted; only a requested stop waits for its exit.
		if !wasStopping || s.m.State == StateStopping {
			s.exited(m.exit)
		}
	case msgHealth:
		if m.inst != s.inst || s.inst == nil || s.instStopping {
			return // a result of an instance that ended or is being stopped says nothing about the next one
		}
		s.checking = false
		kind := InHealthOK
		if m.err != nil {
			kind = InHealthFail
			s.log.Debug("app health check failed", "err", m.err)
		}
		started := s.m.State == StateStarting
		s.apply(s.m.step(Input{Kind: kind, At: s.now()}))
		if started && s.m.State == StateRunning && s.h.Resolve != nil {
			s.h.Resolve(events.AppDeployFailed, s.appID) // a healthy start ends a failed (cold) deploy start
		}
		s.armHealth()
	case msgTimer:
		if m.gen != s.gens[m.kind] {
			return
		}
		s.timers[m.kind] = nil
		switch m.kind {
		case timerBackoff:
			reason := s.restartReason
			acts := s.m.step(Input{Kind: InBackoffDone, At: s.now()})
			if slices.ContainsFunc(acts, func(a Action) bool { return a.Kind == ActStart }) {
				s.restarts++
				if s.h.Restarts != nil {
					s.h.Restarts(reason)
				}
			}
			s.apply(acts)
		case timerDeadline:
			s.apply(s.m.step(Input{Kind: InStartTimeout, At: s.now()}))
		case timerHealth:
			if s.inst == nil || s.instStopping {
				return
			}
			if s.m.State == StateRunning || s.m.State == StateUnhealthy {
				s.apply(s.m.step(Input{Kind: InTick, At: s.now()}))
			}
			if s.checking {
				s.armHealth() // a check still runs: keep the ticks (time rules) going, no second check
			} else if active(s.m.State) && s.inst != nil && !s.instStopping {
				s.check()
			}
		}
	}
}

// exited feeds the end of the current instance into the machine.
func (s *Supervisor) exited(e Exit) {
	acts := s.m.step(Input{Kind: InExit, Exit: e, At: s.now()})
	s.apply(acts)
	if s.m.State == StateStopped && e.Code == 0 && e.Signal == "" && slices.ContainsFunc(acts, func(a Action) bool { return a.Kind == ActMarkDown }) {
		if s.h.Exited != nil {
			s.h.Exited() // restart policy on-failure: the app ended by itself
		}
	}
}

// started takes the result of Hooks.Start.
func (s *Supervisor) started(m msgStarted) {
	s.launching = false
	unwanted, timeout := s.stopAfterStart, s.stopAfterStartTimeout
	s.stopAfterStart, s.stopAfterStartTimeout = false, 0
	if m.err != nil {
		s.log.Warn("app start failed", "err", m.err)
		e := Exit{Code: -1, At: s.now()}
		s.lastExit, s.startFailed = &e, true
		if !unwanted || s.m.State == StateStopping {
			s.exited(e)
		}
		return
	}
	s.inst = m.inst
	s.goWatch(m.inst)
	if unwanted {
		s.stopInstance(timeout)
		return
	}
	s.armHealth()
}

// watch waits for the end of inst, lets the service sweep the app uid, then reports the exit.
func (s *Supervisor) goWatch(inst *Instance) {
	s.watchWG.Add(1)
	go func() {
		defer s.watchWG.Done()
		s.watch(inst)
	}()
}

// WaitWatchers waits until the watch goroutine of every instance the supervisor ran has ended, its sweep included.
// Call it after Run returned and every instance handed out by Adopt is stopped (a deleted app: its uid may be
// given to another app only after the last sweep).
func (s *Supervisor) WaitWatchers() { s.watchWG.Wait() }

func (s *Supervisor) watch(inst *Instance) {
	e := <-inst.Done()
	if s.h.Sweep != nil {
		s.h.Sweep()
	}
	s.post(msgExit{inst: inst, exit: e})
}

// apply runs the actions of one step.
func (s *Supervisor) apply(acts []Action) {
	for _, a := range acts {
		switch a.Kind {
		case ActStart:
			if s.inst != nil || s.launching {
				s.pendingStart = true // after the ending instance is gone (settle)
			} else {
				s.launch()
			}
		case ActStop:
			s.pendingStart = false
			s.cancelTimer(timerHealth)
			if s.inst != nil {
				s.stopInstance(s.reqStopTimeout)
			} else if s.launching {
				s.stopAfterStart, s.stopAfterStartTimeout = true, s.reqStopTimeout
			}
		case ActScheduleRestart:
			s.restartReason = a.Reason
			s.armTimer(timerBackoff, a.After)
			s.nextRestartAt = s.now().Add(a.After)
		case ActMarkUp:
			if err := os.WriteFile(s.marker, nil, 0o600); err != nil {
				s.log.Error("app health marker not created", "err", err)
			} else if err := nginxuser.Grant(s.marker, nginxuser.ReadFile); err != nil {
				// apps mode: nginx opens the marker (disable_symlinks of PHP hosts opens instead of stat)
				s.log.Error("app health marker not given to the nginx group", "err", err)
			}
		case ActMarkDown:
			s.markDown()
		case ActCrashed:
			s.publishCrashed(a)
		case ActCrashLoop:
			s.publishLoop()
		case ActResolveCrash:
			if s.h.Resolve != nil {
				s.h.Resolve(events.AppCrashed, s.appID)
			}
		case ActResolveLoop:
			if s.h.Resolve != nil {
				s.h.Resolve(events.AppCrashLoop, s.appID)
			}
		}
	}
	if s.m.State != StateBackoff {
		s.cancelTimer(timerBackoff)
		s.nextRestartAt = time.Time{}
	}
	if s.m.State != StateStarting {
		s.cancelTimer(timerDeadline)
	}
}

// settle runs after every message (after the snapshot, so a released Stop caller sees the final state): once no instance is left and no start runs, Stop callers are released and a
// pending start begins.
func (s *Supervisor) settle() {
	if s.inst != nil || s.launching {
		return
	}
	for _, w := range s.waiters {
		close(w)
	}
	s.waiters = nil
	if s.pendingStart {
		s.pendingStart = false
		if s.m.State == StateStarting {
			s.launch()
		}
	}
}

// launch runs Hooks.Start in its own goroutine and arms the start timeout.
func (s *Supervisor) launch() {
	s.launching = true
	s.armTimer(timerDeadline, s.startTimeout)
	ctx, stopTimeout := s.ctx, s.stopTimeout
	s.launchWG.Add(1)
	go func() {
		defer s.launchWG.Done()
		inst, err := s.h.Start(ctx)
		if err == nil && inst == nil {
			err = errors.New("no instance")
		}
		if !s.post(msgStarted{inst: inst, err: err}) && inst != nil {
			inst.Stop(stopTimeout)
		}
	}()
}

// stopInstance stops the current instance with timeout (≤ 0 = the configured stop timeout).
func (s *Supervisor) stopInstance(timeout time.Duration) {
	if timeout <= 0 {
		timeout = s.stopTimeout
	}
	s.instStopping = true
	go s.inst.Stop(timeout) // the exit arrives through watch
}

// armHealth schedules the next check of the current instance: startPoll while starting, healthEvery after.
func (s *Supervisor) armHealth() {
	if s.inst == nil || s.instStopping || !active(s.m.State) {
		return
	}
	d := s.m.healthEvery
	if s.m.State == StateStarting {
		d = s.m.startPoll
	}
	s.armTimer(timerHealth, d)
}

func (s *Supervisor) check() {
	s.checking = true
	inst, chk, ctx, timeout := s.inst, s.chk, s.ctx, s.m.healthTimeout
	go func() {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		err := chk.Check(cctx, inst.Port)
		cancel()
		s.post(msgHealth{inst: inst, err: err})
	}()
}

func active(st State) bool {
	return st == StateStarting || st == StateRunning || st == StateUnhealthy
}

func (s *Supervisor) armTimer(k timerKind, d time.Duration) {
	s.cancelTimer(k)
	gen := s.gens[k]
	s.timers[k] = time.AfterFunc(d, func() { s.post(msgTimer{kind: k, gen: gen}) })
}

func (s *Supervisor) cancelTimer(k timerKind) {
	s.gens[k]++
	if s.timers[k] != nil {
		s.timers[k].Stop()
		s.timers[k] = nil
	}
}

func (s *Supervisor) markDown() {
	if err := os.Remove(s.marker); err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.log.Error("app health marker not removed", "err", err)
	}
}

func (s *Supervisor) publishCrashed(a Action) {
	if s.h.Publish == nil {
		return
	}
	f := map[string]string{
		"app_id": s.appID, "exit_code": "", "signal": "",
		"restarts": strconv.Itoa(s.restarts), "next_restart_in": a.After.String(),
	}
	var msg string
	switch a.Reason {
	case reasonStartTimeout:
		msg = fmt.Sprintf("The app did not get healthy within %s", s.startTimeout)
	case reasonUnhealthy:
		msg = fmt.Sprintf("The app was unhealthy for %s", s.m.unhealthyRestart)
	default:
		msg = "The app exited"
		if s.startFailed {
			msg = "The app could not be started"
		} else if e := s.lastExit; e != nil {
			f["exit_code"], f["signal"] = strconv.Itoa(e.Code), e.Signal
			if e.Signal != "" {
				msg = "The app was ended by " + e.Signal
			} else {
				msg = fmt.Sprintf("The app exited with code %d", e.Code)
			}
		}
	}
	s.h.Publish(events.Event{
		Type: events.AppCrashed, Key: s.appID, Title: "App crashed",
		Message: msg + "; it is restarted in " + a.After.String() + ".",
		Fields:  f, Path: "/apps/" + s.appID, Time: s.now(),
	})
}

func (s *Supervisor) publishLoop() {
	if s.h.Publish == nil {
		return
	}
	window := int(s.m.loopWindow / time.Minute)
	s.h.Publish(events.Event{
		Type: events.AppCrashLoop, Key: s.appID, Title: "App crash loop",
		Message: fmt.Sprintf("The app crashed %d times within %d minutes and is not restarted until it is started again.", len(s.m.Crashes), window),
		Fields: map[string]string{
			"app_id": s.appID, "crashes": strconv.Itoa(len(s.m.Crashes)), "window_minutes": strconv.Itoa(window),
		},
		Path: "/apps/" + s.appID, Time: s.now(),
	})
}

func (s *Supervisor) updateSnapshot() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snap.State != s.m.State {
		s.snap.State, s.snap.Since = s.m.State, s.now()
	}
	s.snap.InstancePort, s.snap.PID = 0, 0
	if s.inst != nil {
		s.snap.InstancePort, s.snap.PID = s.inst.Port, s.inst.PID
	}
	s.snap.Restarts = s.restarts
	s.snap.LastExit = s.lastExit
	s.snap.NextRestartAt = s.nextRestartAt
}

// shutdown ends Run: no new start, the instance is stopped, the marker removed, Stop callers released.
func (s *Supervisor) shutdown() {
	for k := range timerKinds {
		s.cancelTimer(k)
	}
	s.launchWG.Wait() // Hooks.Start sees the cancelled context; its result is in the queue
	s.mu.Lock()
	s.closed = true
	queue := s.queue
	s.queue = nil
	s.mu.Unlock()
	stopped := false
	for _, msg := range queue {
		switch m := msg.(type) {
		case msgStarted:
			if m.inst != nil {
				m.inst.Stop(s.stopTimeout)
				stopped = true
			}
		case msgStop:
			s.waiters = append(s.waiters, m.done)
		case msgAdopt:
			m.reply <- adoptReply{} // the caller stops its instance
		}
	}
	s.markDown()
	if s.inst != nil {
		s.inst.Stop(s.stopTimeout)
		s.inst, stopped = nil, true
	}
	if stopped && s.h.Sweep != nil {
		s.h.Sweep() // awaited here: the watch goroutines may sweep too, after Run has returned
	}
	s.launching, s.pendingStart = false, false
	s.m.enter(StateStopped)
	s.updateSnapshot()
	s.settle()
	close(s.ended)
}
