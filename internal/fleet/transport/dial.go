package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// defaultClient honours env proxies, verifies TLS and follows no redirects.
var defaultClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Dial opens a fleet connection to url (wss://…), authenticates with the
// client key and accepts only a host key whose SHA256 fingerprint is
// hostKeyFP (else ErrHostKeyMismatch). A nil httpClient uses a default client
// (env proxies, TLS verification on, no redirects).
func Dial(ctx context.Context, url string, client ssh.Signer, hostKeyFP string, httpClient *http.Client) (*Conn, error) {
	if httpClient == nil {
		httpClient = defaultClient
	}
	ws, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPClient: httpClient})
	if err != nil {
		if resp != nil && (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusTooManyRequests) {
			return nil, fmt.Errorf("%w: HTTP %d", ErrRefused, resp.StatusCode)
		}
		return nil, err
	}
	nc := newWSConn(ws)

	var (
		mu       sync.Mutex
		remote   ssh.PublicKey
		mismatch atomic.Bool
	)
	cfg := &ssh.ClientConfig{
		User: sshUser,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(client)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != hostKeyFP {
				mismatch.Store(true)
				return ErrHostKeyMismatch
			}
			mu.Lock()
			if remote == nil {
				remote = key
			}
			mu.Unlock()
			return nil
		},
		Timeout: handshakeTimeout,
	}
	sc, chans, reqs, err := handshake(ctx, nc, func(conn net.Conn) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
		return ssh.NewClientConn(conn, "fleet", cfg)
	})
	if err != nil {
		if mismatch.Load() && !errors.Is(err, ErrHostKeyMismatch) {
			return nil, fmt.Errorf("%w: %v", ErrHostKeyMismatch, err)
		}
		// x/crypto/ssh has no error type for a refused key, only this text
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, fmt.Errorf("%w: %v", ErrRefused, err)
		}
		return nil, err
	}
	mu.Lock()
	key := remote
	mu.Unlock()
	return newConn(sc, chans, reqs, key), nil
}

// handshake runs the SSH handshake on nc, bounded by handshakeTimeout and ctx.
// On error nc is closed.
func handshake(ctx context.Context, nc net.Conn, run func(net.Conn) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error)) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	_ = nc.SetDeadline(time.Now().Add(handshakeTimeout))
	stop := context.AfterFunc(ctx, func() { _ = nc.Close() })
	sc, chans, reqs, err := run(nc)
	cancelled := !stop()
	if err == nil && cancelled {
		_ = sc.Close()
		err = ctx.Err()
	}
	if err != nil {
		_ = nc.Close()
		if ctx.Err() != nil {
			return nil, nil, nil, fmt.Errorf("fleet handshake: %w", ctx.Err())
		}
		return nil, nil, nil, err
	}
	_ = nc.SetDeadline(time.Time{})
	return sc, chans, reqs, nil
}
