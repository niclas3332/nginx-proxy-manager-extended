package uptime

import "time"

// monitorState is the part of a monitor's state the state machine changes.
type monitorState struct {
	State      State
	Since      time.Time
	Failures   int
	IncidentID string // open incident, "" = none
	Notified   bool   // the open incident's down event was published
}

type transition int

const (
	none transition = iota
	wentDown
	wentUp
)

// step applies one outcome (Ruling 4). threshold ≥ 1. A failure counts up and goes down when the threshold is
// reached; one success goes up; unknown keeps down (recovery is not confirmed) and sets unknown otherwise. On
// wentDown the caller sets IncidentID and Notified; on wentUp both are cleared.
func step(s monitorState, o Outcome, threshold int, now time.Time) (monitorState, transition) {
	set := func(st State) {
		if s.State != st {
			s.State, s.Since = st, now
		}
	}
	switch {
	case o.Unknown:
		if s.State == StateDown {
			return s, none
		}
		set(StateUnknown)
		s.Failures = 0
		return s, none
	case o.OK:
		was := s.State
		set(StateUp)
		s.Failures = 0
		if was == StateDown {
			s.IncidentID, s.Notified = "", false
			return s, wentUp
		}
		return s, none
	}
	s.Failures++
	if s.State == StateDown || s.Failures < threshold {
		return s, none
	}
	set(StateDown)
	s.IncidentID, s.Notified = "", false
	return s, wentDown
}
