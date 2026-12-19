// Package transport carries all fleet traffic: the controller dials an instance
// over wss:// (port 443), SSH runs inside the WebSocket, and HTTP requests and
// notices run over SSH channels. Both sides can open channels to the other.
package transport

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// SSH channel types used by the fleet.
const (
	ChanHTTP   = "npme-http"
	ChanNotice = "npme-notice"
	ChanPeer   = "npme-peer"
)

const (
	sshUser          = "npme"
	keepaliveRequest = "keepalive@npme"
	handshakeTimeout = 20 * time.Second
	// keepaliveMisses consecutive missed replies close the connection.
	keepaliveMisses = 3
	// channelQueue is how many incoming channels wait for the reader of
	// Channels(); more are rejected so the SSH connection never stalls.
	channelQueue = 16
)

// keepaliveEvery is the keepalive interval and also the reply timeout.
var keepaliveEvery = 15 * time.Second

// ErrHostKeyMismatch means the peer's host key does not have the expected fingerprint.
var ErrHostKeyMismatch = errors.New("fleet: host key mismatch")

// ErrRefused: the other side refused this instance (SSH key not accepted, HTTP 404 "not open" or 429 rate limited).
// Dialers wait longer before they try again.
var ErrRefused = errors.New("fleet: connection refused by the other side")

// Conn is one fleet connection: an SSH connection over a WebSocket.
type Conn struct {
	ssh    ssh.Conn
	chans  chan ssh.NewChannel
	remote ssh.PublicKey

	done      chan struct{}
	closeOnce sync.Once
	closeErr  error
	rtt       atomic.Int64 // nanoseconds of the last keepalive reply

	// dropKeepalive makes this side stop answering keepalives (test hook).
	dropKeepalive atomic.Bool
}

// newConn starts the request handler, the channel forwarder, the keepalive
// loop and the watcher that closes Done when the SSH connection ends.
func newConn(sc ssh.Conn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request, remote ssh.PublicKey) *Conn {
	c := &Conn{
		ssh:    sc,
		chans:  make(chan ssh.NewChannel, channelQueue),
		remote: remote,
		done:   make(chan struct{}),
	}
	every := keepaliveEvery
	go c.handleRequests(reqs)
	go c.forwardChannels(chans)
	go c.keepalive(every)
	go func() {
		_ = sc.Wait()
		_ = c.Close()
	}()
	return c
}

// Open opens a channel of type chanType to the peer and returns it as a net.Conn.
func (c *Conn) Open(ctx context.Context, chanType string) (net.Conn, error) {
	type result struct {
		ch  ssh.Channel
		err error
	}
	res := make(chan result, 1)
	go func() {
		ch, reqs, err := c.ssh.OpenChannel(chanType, nil)
		if err == nil {
			go ssh.DiscardRequests(reqs)
		}
		res <- result{ch, err}
	}()
	select {
	case r := <-res:
		if r.err != nil {
			return nil, r.err
		}
		return ChannelConn(r.ch), nil
	case <-ctx.Done():
		go func() {
			if r := <-res; r.err == nil {
				_ = r.ch.Close()
			}
		}()
		return nil, ctx.Err()
	case <-c.done:
		return nil, net.ErrClosed
	}
}

// Channels returns the channels the peer opens. The reader must Accept or
// Reject each one. It is closed when the connection ends.
func (c *Conn) Channels() <-chan ssh.NewChannel { return c.chans }

// Close closes the connection. It is safe to call more than once.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		if err := c.ssh.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			c.closeErr = err
		}
		close(c.done)
	})
	return c.closeErr
}

// Done is closed when the connection has ended.
func (c *Conn) Done() <-chan struct{} { return c.done }

// RTT is the duration of the last answered keepalive (0 before the first).
func (c *Conn) RTT() time.Duration { return time.Duration(c.rtt.Load()) }

// RemoteKey is the peer's public key: the host key on the dialing side, the
// authenticated client key on the accepting side.
func (c *Conn) RemoteKey() ssh.PublicKey { return c.remote }

func (c *Conn) handleRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		if req.Type == keepaliveRequest {
			if c.dropKeepalive.Load() {
				continue
			}
			_ = req.Reply(true, nil)
			continue
		}
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
	}
}

// forwardChannels hands incoming channels to Channels() and rejects them while
// its queue is full, so the SSH connection never blocks on a slow reader.
func (c *Conn) forwardChannels(in <-chan ssh.NewChannel) {
	defer close(c.chans)
	for nc := range in {
		select {
		case c.chans <- nc:
		default:
			_ = nc.Reject(ssh.ResourceShortage, "too many pending channels")
		}
	}
}

// keepalive sends keepalive@npme every interval; a reply that does not come
// within the interval is a miss, and keepaliveMisses misses in a row close the
// connection.
func (c *Conn) keepalive(every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	misses := 0
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
		}
		start := time.Now()
		res := make(chan error, 1)
		go func() {
			_, _, err := c.ssh.SendRequest(keepaliveRequest, true, nil)
			res <- err
		}()
		timer := time.NewTimer(every)
		select {
		case err := <-res:
			timer.Stop()
			if err != nil {
				_ = c.Close()
				return
			}
			c.rtt.Store(int64(time.Since(start)))
			misses = 0
			continue
		case <-timer.C:
		case <-c.done:
			timer.Stop()
			return
		}
		misses++
		if misses >= keepaliveMisses {
			_ = c.Close()
			return
		}
	}
}

// wsConn is the WebSocket as a net.Conn. Close drops the WebSocket at once
// (no close handshake, which could wait 10 s on a dead peer) and ends the
// NetConn context.
type wsConn struct {
	net.Conn
	ws     *websocket.Conn
	cancel context.CancelFunc
}

func newWSConn(ws *websocket.Conn) *wsConn {
	ctx, cancel := context.WithCancel(context.Background())
	return &wsConn{Conn: websocket.NetConn(ctx, ws, websocket.MessageBinary), ws: ws, cancel: cancel}
}

func (w *wsConn) Close() error {
	w.cancel()
	err := w.ws.CloseNow()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
