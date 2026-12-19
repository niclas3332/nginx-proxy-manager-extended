package transport

import (
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// fleetAddr is the fixed address of channel connections.
type fleetAddr struct{}

func (fleetAddr) Network() string { return "fleet" }
func (fleetAddr) String() string  { return "fleet" }

// ChannelConn turns an SSH channel into a net.Conn.
//
// A read deadline makes a pending Read return os.ErrDeadlineExceeded and
// keeps the channel open (net/http aborts its background read this way after
// every request). A write deadline closes the channel when it fires, because
// a blocked SSH channel write cannot be interrupted otherwise.
func ChannelConn(ch ssh.Channel) net.Conn {
	c := &channelConn{
		ch:     ch,
		data:   make(chan []byte),
		closed: make(chan struct{}),
	}
	c.rd.cancel = make(chan struct{})
	go c.pump()
	return c
}

type channelConn struct {
	ch ssh.Channel

	data    chan []byte // filled by pump, closed when the channel read ends
	readErr error       // set by pump before data is closed

	readMu sync.Mutex
	buf    []byte // rest of the last chunk, guarded by readMu

	rd struct {
		sync.Mutex
		timer  *time.Timer
		cancel chan struct{} // closed while the read deadline has passed
	}
	wd struct {
		sync.Mutex
		timer *time.Timer
	}
	writeExpired atomic.Bool

	closeOnce sync.Once
	closed    chan struct{}
	closeErr  error
}

func (c *channelConn) pump() {
	defer close(c.data)
	for {
		b := make([]byte, 32<<10)
		n, err := c.ch.Read(b)
		if n > 0 {
			select {
			case c.data <- b[:n]:
			case <-c.closed:
				c.readErr = net.ErrClosed
				return
			}
		}
		if err != nil {
			c.readErr = err
			return
		}
	}
}

func (c *channelConn) readCancel() chan struct{} {
	c.rd.Lock()
	defer c.rd.Unlock()
	return c.rd.cancel
}

func (c *channelConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	if len(p) == 0 {
		return 0, nil
	}
	cancel := c.readCancel()
	select {
	case <-cancel:
		return 0, os.ErrDeadlineExceeded
	default:
	}
	select {
	case b, ok := <-c.data:
		if !ok {
			return 0, c.readErr
		}
		n := copy(p, b)
		c.buf = b[n:]
		return n, nil
	case <-cancel:
		return 0, os.ErrDeadlineExceeded
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *channelConn) Write(p []byte) (int, error) {
	if c.writeExpired.Load() {
		return 0, os.ErrDeadlineExceeded
	}
	return c.ch.Write(p)
}

// CloseWrite sends EOF to the peer and keeps reading open.
func (c *channelConn) CloseWrite() error { return c.ch.CloseWrite() }

func (c *channelConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.rd.Lock()
		if c.rd.timer != nil {
			c.rd.timer.Stop()
		}
		c.rd.Unlock()
		c.wd.Lock()
		if c.wd.timer != nil {
			c.wd.timer.Stop()
		}
		c.wd.Unlock()
		c.closeErr = c.ch.Close()
	})
	return c.closeErr
}

func (c *channelConn) LocalAddr() net.Addr  { return fleetAddr{} }
func (c *channelConn) RemoteAddr() net.Addr { return fleetAddr{} }

func (c *channelConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *channelConn) SetReadDeadline(t time.Time) error {
	c.rd.Lock()
	defer c.rd.Unlock()
	if c.rd.timer != nil {
		c.rd.timer.Stop()
		c.rd.timer = nil
	}
	// A cancel channel that already fired is replaced by a fresh one.
	select {
	case <-c.rd.cancel:
		c.rd.cancel = make(chan struct{})
	default:
	}
	if t.IsZero() {
		return nil
	}
	cancel := c.rd.cancel
	d := time.Until(t)
	if d <= 0 {
		close(cancel)
		return nil
	}
	c.rd.timer = time.AfterFunc(d, func() {
		c.rd.Lock()
		defer c.rd.Unlock()
		// Only close the channel this timer was set for.
		if c.rd.cancel == cancel {
			select {
			case <-cancel:
			default:
				close(cancel)
			}
		}
	})
	return nil
}

func (c *channelConn) SetWriteDeadline(t time.Time) error {
	c.wd.Lock()
	defer c.wd.Unlock()
	if c.wd.timer != nil {
		c.wd.timer.Stop()
		c.wd.timer = nil
	}
	if t.IsZero() {
		return nil
	}
	fire := func() {
		c.writeExpired.Store(true)
		_ = c.Close()
	}
	d := time.Until(t)
	if d <= 0 {
		go fire()
		return nil
	}
	c.wd.timer = time.AfterFunc(d, fire)
	return nil
}

// ChannelListener is a net.Listener fed with connections by Push, so
// http.Server.Serve can run on SSH channels. The zero value is ready to use.
type ChannelListener struct {
	once   sync.Once
	conns  chan net.Conn
	done   chan struct{}
	closed sync.Once
}

// NewChannelListener returns an empty ChannelListener.
func NewChannelListener() *ChannelListener {
	l := &ChannelListener{}
	l.init()
	return l
}

func (l *ChannelListener) init() {
	l.once.Do(func() {
		l.conns = make(chan net.Conn)
		l.done = make(chan struct{})
	})
}

// Push hands c to the next Accept. It returns false when the listener is
// closed; the caller then still owns c.
func (l *ChannelListener) Push(c net.Conn) bool {
	l.init()
	select {
	case <-l.done:
		return false
	default:
	}
	select {
	case l.conns <- c:
		return true
	case <-l.done:
		return false
	}
}

// Accept waits for the next pushed connection.
func (l *ChannelListener) Accept() (net.Conn, error) {
	l.init()
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close stops Accept and Push. It is safe to call more than once.
func (l *ChannelListener) Close() error {
	l.init()
	l.closed.Do(func() { close(l.done) })
	return nil
}

// Addr returns the fixed fleet address.
func (l *ChannelListener) Addr() net.Addr { return fleetAddr{} }
