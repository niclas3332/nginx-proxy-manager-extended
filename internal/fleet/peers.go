package fleet

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net"
	"net/http/httptrace"
	"sort"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/transport"
)

const (
	maxHeartbeatLine      = 64 << 10
	heartbeatWriteTimeout = 15 * time.Second
	peerOpenTimeout       = 15 * time.Second
	// refusedQuickTries: after the dialer started or after its last connection, this many refusals are retried with
	// the normal backoff (BackoffMin doubling) before RefusedBackoff applies. The controller pushes a new peer list to
	// every instance at about the same time, so the first dial to a new peer is often refused only because that peer
	// does not have the list with this instance yet; without the quick tries the new peer stays unconnected (no
	// heartbeats, its peer addresses unprotected, see peeraddrs.go) for RefusedBackoff. 4 tries = at most 5 refused
	// connects per dialer start, half of the peer's limit per address and key (connectMaxPerKey).
	refusedQuickTries = 4
)

// peerDialer keeps the outgoing connection to one peer.
type peerDialer struct {
	peer   Peer
	cancel context.CancelFunc
	done   chan struct{}
}

// syncDialers starts a dialer for every listed peer except self and stops dialers of peers that are gone or
// changed their URL or host key. No peers are dialed while the instance is not managed.
func (m *Member) syncDialers(ctx context.Context, dialers map[string]*peerDialer) {
	m.mu.Lock()
	want := map[string]Peer{}
	if m.mem != nil {
		for _, p := range m.peers {
			if p.HostKey != m.selfFP {
				want[p.ID] = p
			}
		}
	}
	m.mu.Unlock()
	for id, d := range dialers {
		if p, ok := want[id]; !ok || p.URL != d.peer.URL || p.HostKey != d.peer.HostKey {
			d.cancel()
			<-d.done
			delete(dialers, id)
		} else {
			d.peer = p
		}
	}
	for id, p := range want {
		if _, ok := dialers[id]; ok {
			continue
		}
		dctx, cancel := context.WithCancel(ctx)
		d := &peerDialer{peer: p, cancel: cancel, done: make(chan struct{})}
		dialers[id] = d
		go func() {
			defer close(d.done)
			m.dialPeer(dctx, p)
		}()
	}
}

// dialPeer connects to one peer with backoff until ctx ends. A peer that cannot be reached counts as
// unreachable (it may be in another network); only the first failure in a row is logged as a warning. A peer that
// refuses this instance is retried refusedQuickTries times with the normal backoff, then after RefusedBackoff.
func (m *Member) dialPeer(ctx context.Context, p Peer) {
	var backoff time.Duration
	warned := false
	quick := 0 // refusals retried with the normal backoff since the start or the last connection
	for ctx.Err() == nil {
		dctx, cancel := context.WithTimeout(ctx, dialTimeout)
		var reached atomic.Pointer[string] // the address the dial reached (peer addresses, peeraddrs.go)
		dctx = httptrace.WithClientTrace(dctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil {
				if a := peerAddr(info.Conn.RemoteAddr()); a != "" {
					reached.Store(&a)
				}
			}
		}})
		conn, err := transport.Dial(dctx, dialURL(p.URL), m.o.Identity, p.HostKey, m.o.HTTPClient)
		cancel()
		if err == nil && !viaProxy(m.o.HTTPClient, p.URL) {
			// through a proxy (HTTP(S)_PROXY) the reached address is the proxy's, never the peer's
			if a := reached.Load(); a != nil {
				m.peerReached(p.ID, *a)
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if !warned {
				m.o.Log.Warn("fleet: cannot reach peer", "peer", p.Name, "error", err)
				warned = true
			} else {
				m.o.Log.Debug("fleet: cannot reach peer", "peer", p.Name, "error", err)
			}
			if errors.Is(err, transport.ErrRefused) {
				if quick < refusedQuickTries {
					// the peer may not have the peer list with this instance yet (refusedQuickTries)
					quick++
					if !m.peerBackoff(ctx, &backoff) {
						return
					}
					continue
				}
				// the peer does not know this instance or rate limits it: retrying soon only adds failures
				backoff = 0
				if !m.wait(ctx, m.o.RefusedBackoff) {
					return
				}
				continue
			}
			if !m.peerBackoff(ctx, &backoff) {
				return
			}
			continue
		}
		warned, quick = false, 0
		up := time.Now()
		m.servePeerConn(ctx, conn, p.ID, p.HostKey, true)
		if time.Since(up) >= m.o.StableAfter {
			backoff = 0
		}
		if !m.peerBackoff(ctx, &backoff) {
			return
		}
	}
}

// peerBackoff grows the backoff (BackoffMin doubling up to BackoffMax, plus up to 20 % jitter) and waits.
func (m *Member) peerBackoff(ctx context.Context, backoff *time.Duration) bool {
	if *backoff == 0 {
		*backoff = m.o.BackoffMin
	} else {
		*backoff = min(*backoff*2, m.o.BackoffMax)
	}
	return m.wait(ctx, *backoff)
}

// wait waits d plus up to 20 % jitter; false when ctx ended.
func (m *Member) wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d + time.Duration(rand.Int64N(int64(d)/5+1)))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// ServePeer serves a connection a peer opened to this instance: only npme-peer channels with heartbeats.
func (m *Member) ServePeer(conn *transport.Conn) {
	fp := Fingerprint(conn.RemoteKey())
	m.mu.Lock()
	id, ok := m.peerByFP[fp]
	m.mu.Unlock()
	if !ok {
		return
	}
	m.servePeerConn(m.baseCtx, conn, id, fp, false)
}

// servePeerConn runs one peer connection until it or ctx ends. On an outgoing connection this instance
// opens the heartbeat channel and refuses every channel the peer opens; on an incoming one it accepts only
// npme-peer channels.
func (m *Member) servePeerConn(ctx context.Context, conn *transport.Conn, id, fp string, outgoing bool) {
	defer conn.Close()
	m.mu.Lock()
	if m.mem == nil || m.baseCtx.Err() != nil {
		m.mu.Unlock()
		return
	}
	m.peerConns[conn] = peerConnInfo{id: id, fp: fp}
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.peerConns, conn)
		m.mu.Unlock()
	}()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	if !outgoing {
		ServePeerChannels(conn, func(nc net.Conn) { m.peerChannel(ctx, nc, id) })
		return
	}
	go func() {
		for nc := range conn.Channels() {
			_ = nc.Reject(ssh.Prohibited, "channel type not allowed")
		}
	}()
	octx, ocancel := context.WithTimeout(ctx, peerOpenTimeout)
	nc, err := conn.Open(octx, transport.ChanPeer)
	ocancel()
	if err != nil {
		return
	}
	m.peerChannel(ctx, nc, id)
}

// peerChannel sends a heartbeat at once and every HeartbeatEvery, and records the heartbeats of peer id
// until the channel or ctx ends. The sender is always the authenticated peer; the From field is not trusted.
func (m *Member) peerChannel(ctx context.Context, nc net.Conn, id string) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { _ = nc.Close() })
	defer stop()
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		defer cancel()
		t := time.NewTicker(m.o.HeartbeatEvery)
		defer t.Stop()
		for {
			b, err := json.Marshal(m.heartbeat())
			if err != nil {
				return
			}
			_ = nc.SetWriteDeadline(time.Now().Add(heartbeatWriteTimeout))
			_, err = nc.Write(append(b, '\n'))
			_ = nc.SetWriteDeadline(time.Time{})
			if err != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	sc := bufio.NewScanner(nc)
	sc.Buffer(make([]byte, 0, 4096), maxHeartbeatLine)
	for sc.Scan() {
		var hb Heartbeat
		if json.Unmarshal(sc.Bytes(), &hb) != nil {
			continue
		}
		m.heardFrom(id, hb)
	}
	cancel()
	_ = nc.Close()
	<-writerDone
}

// heartbeat builds this instance's heartbeat.
func (m *Member) heartbeat() Heartbeat {
	now := m.o.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	hb := Heartbeat{From: m.selfID, At: now.UnixMilli(), Sees: []string{}}
	if seen := m.selfSeenLocked(now); !seen.IsZero() {
		hb.ControllerSeenAt = seen.UnixMilli()
	}
	for id, st := range m.heard {
		if now.Sub(st.LastHeard) < m.o.AliveWindow {
			hb.Sees = append(hb.Sees, id)
		}
	}
	sort.Strings(hb.Sees)
	return hb
}

// heardFrom records a heartbeat of peer id. The controller-seen time is taken as an age relative to the
// sender's clock, so clock skew between instances does not matter.
func (m *Member) heardFrom(id string, hb Heartbeat) {
	now := m.o.Now()
	st := PeerState{LastHeard: now}
	if hb.ControllerSeenAt > 0 && hb.At > 0 {
		age := max(time.Duration(hb.At-hb.ControllerSeenAt)*time.Millisecond, 0)
		st.ControllerSeen = now.Add(-age)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mem == nil {
		return
	}
	for _, listed := range m.peerByFP {
		if listed == id {
			m.heard[id] = st
			return
		}
	}
}
