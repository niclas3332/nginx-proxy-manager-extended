package fleet

import (
	"slices"
	"testing"
	"time"
)

var decideNow = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

func view(selfPrio int, selfSeenAgo time.Duration, peers map[string]PeerState, prio map[string]int) View {
	return View{
		Now: decideNow, Delay: 3 * time.Minute, SelfID: "self", SelfPriority: selfPrio,
		SelfSeen: decideNow.Add(-selfSeenAgo), Peers: peers, PeerPriority: prio,
	}
}

func TestDecideAlone(t *testing.T) {
	d := Decide(view(1, 4*time.Minute, nil, nil))
	if !d.ControllerOffline || !d.Duty || d.OnlySelfCut {
		t.Fatalf("got %+v", d)
	}
}

func TestDecideOnlySelfCut(t *testing.T) {
	d := Decide(view(1, 4*time.Minute,
		map[string]PeerState{"p": {LastHeard: decideNow.Add(-5 * time.Second), ControllerSeen: decideNow.Add(-10 * time.Second)}},
		map[string]int{"p": 2}))
	if d.ControllerOffline || d.Duty || !d.OnlySelfCut {
		t.Fatalf("got %+v", d)
	}
}

func TestDecideDutyLowestPriority(t *testing.T) {
	d := Decide(view(2, 4*time.Minute,
		map[string]PeerState{"p": {LastHeard: decideNow.Add(-5 * time.Second), ControllerSeen: decideNow.Add(-5 * time.Minute)}},
		map[string]int{"p": 1}))
	if !d.ControllerOffline || d.Duty {
		t.Fatalf("got %+v", d)
	}
}

func TestDecideDutyTakeover(t *testing.T) {
	d := Decide(view(2, 4*time.Minute,
		map[string]PeerState{"p": {LastHeard: decideNow.Add(-60 * time.Second), ControllerSeen: decideNow.Add(-5 * time.Minute)}},
		map[string]int{"p": 1}))
	if !d.ControllerOffline || !d.Duty {
		t.Fatalf("got %+v", d)
	}
	if len(d.OfflinePeers) != 0 {
		t.Fatalf("p was heard 60 s ago, within the delay: %v", d.OfflinePeers)
	}
}

func TestDecideOfflinePeers(t *testing.T) {
	d := Decide(view(1, 4*time.Minute,
		map[string]PeerState{
			"b": {LastHeard: decideNow.Add(-5 * time.Minute)},
			"c": {LastHeard: decideNow.Add(-10 * time.Second)},
		},
		map[string]int{"a": 3, "b": 2, "c": 4}))
	if !d.ControllerOffline || !d.Duty {
		t.Fatalf("got %+v", d)
	}
	// b was not heard for 5 min; c is alive; a was never heard (unreachable from here), so it is not listed.
	if !slices.Equal(d.OfflinePeers, []string{"b"}) {
		t.Fatalf("offline peers = %v", d.OfflinePeers)
	}
}

func TestDecideNeverHeardNotOffline(t *testing.T) {
	d := Decide(view(1, 4*time.Minute, nil, map[string]int{"a": 2}))
	if !d.ControllerOffline || !d.Duty || len(d.OfflinePeers) != 0 {
		t.Fatalf("got %+v", d)
	}
}
