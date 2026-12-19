package fleet

import (
	"sort"
	"time"
)

// DefaultAliveWindow: a peer whose last heartbeat is younger than this is alive.
const DefaultAliveWindow = 45 * time.Second

// View is what a managed instance knows when it decides about the controller-offline alert (§8.5).
type View struct {
	Now          time.Time
	Delay        time.Duration
	SelfID       string
	SelfPriority int
	SelfSeen     time.Time            // last time this instance saw the controller (the member's start time at first)
	Peers        map[string]PeerState // from heartbeats, keyed by peer id
	PeerPriority map[string]int       // every listed peer except self
	AliveWindow  time.Duration        // 0 = DefaultAliveWindow
}

// PeerState is what this instance heard from one peer. LastHeard is zero for a peer never heard.
type PeerState struct{ LastHeard, ControllerSeen time.Time }

// Decision is the outcome of Decide.
type Decision struct {
	// ControllerOffline: no instance of the reachable group has seen the controller within the delay.
	ControllerOffline bool
	// Duty: this instance sends the alerts (controller offline and peers offline).
	Duty bool
	// OnlySelfCut: this instance has not seen the controller, but an alive peer has.
	OnlySelfCut bool
	// OfflinePeers are the listed peers heard before but not within the delay, sorted; only set with Duty.
	OfflinePeers []string
	// LastSeen is the latest time this instance or an alive peer saw the controller.
	LastSeen time.Time
}

// Decide applies the peer rule of §8.5. Among alive peers with the same priority the lower id has the duty.
func Decide(v View) Decision {
	window := v.AliveWindow
	if window <= 0 {
		window = DefaultAliveWindow
	}
	seen := v.SelfSeen
	var alive []string
	for id, st := range v.Peers {
		if _, listed := v.PeerPriority[id]; !listed || id == v.SelfID {
			continue
		}
		if st.LastHeard.IsZero() || v.Now.Sub(st.LastHeard) >= window {
			continue
		}
		alive = append(alive, id)
		if st.ControllerSeen.After(seen) {
			seen = st.ControllerSeen
		}
	}

	d := Decision{LastSeen: seen}
	d.ControllerOffline = v.Now.Sub(seen) > v.Delay
	d.OnlySelfCut = v.Now.Sub(v.SelfSeen) > v.Delay && !d.ControllerOffline
	if !d.ControllerOffline {
		return d
	}
	d.Duty = true
	for _, id := range alive {
		p := v.PeerPriority[id]
		if p < v.SelfPriority || (p == v.SelfPriority && id < v.SelfID) {
			d.Duty = false
			break
		}
	}
	if !d.Duty {
		return d
	}
	for id := range v.PeerPriority {
		if id == v.SelfID {
			continue
		}
		// A peer never heard is unreachable from here (another network, for example), not offline.
		st := v.Peers[id]
		if !st.LastHeard.IsZero() && v.Now.Sub(st.LastHeard) > v.Delay {
			d.OfflinePeers = append(d.OfflinePeers, id)
		}
	}
	sort.Strings(d.OfflinePeers)
	return d
}
