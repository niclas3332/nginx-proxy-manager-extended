package fleet

import (
	"net/netip"
	"slices"
)

// Peer addresses (Ruling R2, the instances never ban each other): a managed instance remembers the addresses of the
// other instances as it sees them on their fleet peer connections, which the instance's fleet key authenticates: the
// client address of a peer's incoming connection (X-Real-IP from nginx: the peer's outgoing address, which also sends
// its other traffic, e.g. a CrowdSec agent) and the address its own dial to a peer reached (the peer's URL address).
// They join the automatic fleet addresses (MemberOptions.OnPeerAddrs → AutoSet.SetPeers) whatever the controller's
// rights and share choices are, like the controller address. They are kept in memory while the peer is in the peer list
// (a restart learns them again when the peers reconnect, within seconds) and at most two per peer.

// peerSeen are the addresses of one peer: in = its last incoming connection, out = what the last dial to it reached.
type peerSeen struct{ in, out string }

// PeerAddrSeen records the client address ip of an incoming peer connection of the peer with key fingerprint fp
// (SocketOptions.OnPeerAddr). A key that is not a listed peer or an address that does not parse is ignored.
func (m *Member) PeerAddrSeen(fp, ip string) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	addr := a.WithZone("").Unmap().String()
	m.mu.Lock()
	id, ok := m.peerByFP[fp]
	changed := false
	if ok {
		s := m.peerAddrs[id]
		changed = s.in != addr
		s.in = addr
		m.peerAddrs[id] = s
	}
	m.mu.Unlock()
	if changed {
		m.signalPeerAddrs()
	}
}

// peerReached records the address the dial to peer id reached ("" = a proxy was in between: nothing is recorded).
func (m *Member) peerReached(id, addr string) {
	if addr == "" {
		return
	}
	m.mu.Lock()
	changed := false
	if _, listed := m.peerIDLocked(id); listed {
		s := m.peerAddrs[id]
		changed = s.out != addr
		s.out = addr
		m.peerAddrs[id] = s
	}
	m.mu.Unlock()
	if changed {
		m.signalPeerAddrs()
	}
}

// peerIDLocked reports whether id is a listed peer (not self). The caller holds m.mu.
func (m *Member) peerIDLocked(id string) (string, bool) {
	for fp, pid := range m.peerByFP {
		if pid == id {
			return fp, true
		}
	}
	return "", false
}

// prunePeerAddrsLocked drops the addresses of peers that are no longer listed and reports whether it dropped any. The
// caller holds m.mu (setPeersLocked).
func (m *Member) prunePeerAddrsLocked() bool {
	listed := map[string]bool{}
	for _, id := range m.peerByFP {
		listed[id] = true
	}
	dropped := false
	for id := range m.peerAddrs {
		if !listed[id] {
			delete(m.peerAddrs, id)
			dropped = true
		}
	}
	return dropped
}

// PeerAddrs returns the addresses of the listed peers as this instance saw them, distinct and sorted.
func (m *Member) PeerAddrs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, s := range m.peerAddrs {
		out = append(out, s.in, s.out)
	}
	return UnionAddrs(out)
}

// signalPeerAddrs tells Run to hand the peer addresses to OnPeerAddrs. It never waits.
func (m *Member) signalPeerAddrs() {
	select {
	case m.addrC <- struct{}{}:
	default:
	}
}

// publishPeerAddrs hands the peer addresses to OnPeerAddrs when they differ from the last list it got (Run).
func (m *Member) publishPeerAddrs(last *[]string) {
	if m.o.OnPeerAddrs == nil {
		return
	}
	l := m.PeerAddrs()
	if slices.Equal(l, *last) {
		return
	}
	*last = l
	m.o.OnPeerAddrs(slices.Clone(l))
}

// SelfURL returns the connect URL of this instance as the controller lists it in the peer list (the URL the controller
// and the peers dial), "" when this instance is not managed or the peer list does not hold it yet.
func (m *Member) SelfURL() string {
	m.ensureLoaded()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.peers {
		if p.HostKey == m.selfFP {
			return p.URL
		}
	}
	return ""
}
