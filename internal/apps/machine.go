package apps

import (
	"slices"
	"time"
)

// State is the supervisor state of an app (Ruling 17).
type State string

const (
	StateStopped   State = "stopped"
	StateStarting  State = "starting"
	StateRunning   State = "running"
	StateUnhealthy State = "unhealthy"
	StateBackoff   State = "backoff"
	StateCrashed   State = "crashed"
	StateStopping  State = "stopping"
)

// InputKind is what happened to an app.
type InputKind int

const (
	InStart        InputKind = iota + 1 // start, restart or deploy asked for the app to run
	InStop                              // stop asked for the app to stop
	InExit                              // the instance ended (Input.Exit)
	InHealthOK                          // a health check passed
	InHealthFail                        // a health check failed
	InStartTimeout                      // the instance did not get healthy within the start timeout
	InBackoffDone                       // the backoff delay is over
	InTick                              // time passed (checks the 10 min healthy reset and the 5 min unhealthy restart)
	InAdopt                             // a zero-downtime deploy or restart handed over a new, healthy instance
)

// Input is one input of the state machine. At is the time it happened (the machine never reads the clock).
type Input struct {
	Kind InputKind
	Exit Exit
	At   time.Time
}

// ActionKind is what the supervisor must do after a step.
type ActionKind int

const (
	ActStart           ActionKind = iota + 1 // start a new instance
	ActStop                                  // stop the current instance (Reason: why, "" for a requested stop)
	ActScheduleRestart                       // start again after After (Reason: crash, start_timeout or unhealthy)
	ActMarkUp                                // create the health marker: nginx routes to the app
	ActMarkDown                              // remove the health marker: nginx answers 503
	ActCrashed                               // publish app.crashed (After: delay of the restart, Reason)
	ActCrashLoop                             // publish app.crash_loop
	ActResolveCrash                          // resolve app.crashed
	ActResolveLoop                           // resolve app.crash_loop
)

// Action is one thing to do.
type Action struct {
	Kind   ActionKind
	After  time.Duration
	Reason string
}

// Restart reasons (Action.Reason, Hooks.Restarts).
const (
	reasonCrash        = "crash"
	reasonStartTimeout = "start_timeout"
	reasonUnhealthy    = "unhealthy"
)

// unhealthyAfter is the number of failed health checks in a row that make a running app unhealthy.
const unhealthyAfter = 3

// timings are the supervisor's durations (Ruling 17); tests shorten them.
type timings struct {
	healthEvery      time.Duration // health check interval while running or unhealthy
	startPoll        time.Duration // health check interval while starting
	healthTimeout    time.Duration // one health check
	unhealthyRestart time.Duration // continuously unhealthy for this long → restart
	backoffMin       time.Duration // first restart delay
	backoffMax       time.Duration // restart delay cap
	healthyReset     time.Duration // healthy for this long → backoff back to backoffMin, app.crashed resolved
	loopWindow       time.Duration // loopCrashes crashes within this window → crashed
	loopCrashes      int
}

func defaultTimings() timings {
	return timings{
		healthEvery: 10 * time.Second, startPoll: time.Second, healthTimeout: 5 * time.Second,
		unhealthyRestart: 5 * time.Minute, backoffMin: time.Second, backoffMax: 300 * time.Second,
		healthyReset: 10 * time.Minute, loopWindow: 10 * time.Minute, loopCrashes: 5,
	}
}

// machine is the state of one app's supervisor. step is pure: it reads only the machine and the input.
type machine struct {
	State   State
	Policy  string        // RestartAlways or RestartOnFailure
	Crashes []time.Time   // crashes within loopWindow
	Backoff time.Duration // delay of the next automatic restart (below backoffMin = backoffMin)
	// HealthFails counts failed checks in a row while running; UnhealthySince is when the app became unhealthy,
	// HealthySince when it last became healthy (zero while not running).
	HealthFails                  int
	UnhealthySince, HealthySince time.Time
	// CrashOpen and LoopOpen: an app.crashed or app.crash_loop event waits to be resolved.
	CrashOpen, LoopOpen bool

	timings
}

func newMachine(policy string) machine {
	return machine{State: StateStopped, Policy: policy, timings: defaultTimings()}
}

// step applies in and returns what to do (Ruling 17): backoff doubling from backoffMin to backoffMax, reset after
// healthyReset healthy; a crash is an unexpected exit, a start timeout or an unhealthy restart; loopCrashes crashes
// within loopWindow → crashed (no restart until the next InStart); unhealthyAfter failed checks → unhealthy,
// one passed check → running; unhealthy for unhealthyRestart → restart. Restart policy on-failure: exit code 0 → stopped.
func (m *machine) step(in Input) []Action {
	switch in.Kind {
	case InStart:
		switch m.State {
		case StateStopped, StateCrashed, StateBackoff, StateStopping:
			// A requested start begins a fresh count; an open app.crashed stays open until the healthy reset.
			m.Crashes, m.Backoff = nil, m.backoffMin
			m.enter(StateStarting)
			return []Action{{Kind: ActStart}}
		}
	case InStop:
		switch m.State {
		case StateStarting, StateRunning, StateUnhealthy:
			m.enter(StateStopping)
			return []Action{{Kind: ActMarkDown}, {Kind: ActStop}}
		case StateBackoff, StateCrashed:
			m.enter(StateStopped)
		}
	case InExit:
		switch m.State {
		case StateStopping:
			m.enter(StateStopped)
		case StateStarting, StateRunning, StateUnhealthy:
			if m.Policy == RestartOnFailure && in.Exit.Code == 0 && in.Exit.Signal == "" {
				m.enter(StateStopped)
				return []Action{{Kind: ActMarkDown}}
			}
			return m.crash(in.At, reasonCrash, false)
		}
	case InHealthOK:
		switch m.State {
		case StateStarting, StateUnhealthy:
			m.enter(StateRunning)
			m.HealthySince = in.At
			acts := []Action{{Kind: ActMarkUp}}
			if m.LoopOpen {
				m.LoopOpen = false
				acts = append(acts, Action{Kind: ActResolveLoop})
			}
			return acts
		case StateRunning:
			m.HealthFails = 0
			return m.timers(in.At)
		}
	case InHealthFail:
		switch m.State {
		case StateRunning:
			m.HealthFails++
			if m.HealthFails >= unhealthyAfter {
				m.enter(StateUnhealthy)
				m.UnhealthySince = in.At
				return []Action{{Kind: ActMarkDown}}
			}
			return m.timers(in.At)
		case StateUnhealthy:
			return m.timers(in.At)
		}
	case InTick:
		if m.State == StateRunning || m.State == StateUnhealthy {
			return m.timers(in.At)
		}
	case InStartTimeout:
		if m.State == StateStarting {
			return m.crash(in.At, reasonStartTimeout, true)
		}
	case InAdopt:
		switch m.State {
		case StateRunning, StateUnhealthy:
			m.enter(StateRunning)
			m.HealthySince = in.At
			return []Action{{Kind: ActMarkUp}}
		}
	case InBackoffDone:
		if m.State == StateBackoff {
			m.enter(StateStarting)
			return []Action{{Kind: ActStart}}
		}
	}
	return nil
}

// enter switches to state s and clears the health bookkeeping of the old state.
func (m *machine) enter(s State) {
	m.State = s
	m.HealthFails = 0
	m.UnhealthySince, m.HealthySince = time.Time{}, time.Time{}
}

// crash records a crash at at. stop: the instance still runs and must be stopped (start timeout, unhealthy).
func (m *machine) crash(at time.Time, reason string, stop bool) []Action {
	acts := []Action{{Kind: ActMarkDown}}
	if stop {
		acts = append(acts, Action{Kind: ActStop, Reason: reason})
	}
	m.Crashes = append(slices.DeleteFunc(m.Crashes, func(c time.Time) bool { return at.Sub(c) >= m.loopWindow }), at)
	if len(m.Crashes) >= m.loopCrashes {
		m.enter(StateCrashed)
		m.LoopOpen = true
		return append(acts, Action{Kind: ActCrashLoop, Reason: reason})
	}
	delay := min(max(m.Backoff, m.backoffMin), m.backoffMax)
	m.Backoff = min(2*delay, m.backoffMax)
	m.CrashOpen = true
	m.enter(StateBackoff)
	return append(acts, Action{Kind: ActCrashed, After: delay, Reason: reason}, Action{Kind: ActScheduleRestart, After: delay, Reason: reason})
}

// timers checks the time rules at at: healthyReset healthy → backoff reset (and app.crashed resolved);
// unhealthyRestart unhealthy → restart.
func (m *machine) timers(at time.Time) []Action {
	switch m.State {
	case StateRunning:
		if !m.HealthySince.IsZero() && at.Sub(m.HealthySince) >= m.healthyReset {
			m.Backoff, m.Crashes = m.backoffMin, nil
			if m.CrashOpen {
				m.CrashOpen = false
				return []Action{{Kind: ActResolveCrash}}
			}
		}
	case StateUnhealthy:
		if at.Sub(m.UnhealthySince) >= m.unhealthyRestart {
			return m.crash(at, reasonUnhealthy, true)
		}
	}
	return nil
}
