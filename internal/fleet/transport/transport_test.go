package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func newKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func wssURL(srv *httptest.Server) string {
	return "wss" + strings.TrimPrefix(srv.URL, "https") + "/fleet"
}

// serveHTTP answers "hello" on every ChanHTTP channel of c until c ends.
func serveHTTP(c *Conn) {
	l := NewChannelListener()
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello")
	})}
	done := make(chan struct{})
	go func() { _ = hs.Serve(l); close(done) }()
	for nc := range c.Channels() {
		if nc.ChannelType() != ChanHTTP {
			_ = nc.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}
		ch, reqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(reqs)
		if !l.Push(ChannelConn(ch)) {
			_ = ch.Close()
		}
	}
	_ = hs.Close()
	<-done
}

func TestDialAcceptHTTP(t *testing.T) {
	host, client := newKey(t), newKey(t)
	roles := make(chan string, 1)
	var handlers sync.WaitGroup
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlers.Add(1)
		defer handlers.Done()
		c, role, err := Accept(w, r, host, func(key ssh.PublicKey) (string, bool) {
			if ssh.FingerprintSHA256(key) == ssh.FingerprintSHA256(client.PublicKey()) {
				return "controller", true
			}
			return "", false
		})
		if err != nil {
			t.Errorf("accept: %v", err)
			return
		}
		roles <- role
		if got := ssh.FingerprintSHA256(c.RemoteKey()); got != ssh.FingerprintSHA256(client.PublicKey()) {
			t.Errorf("server RemoteKey = %s", got)
		}
		serveHTTP(c)
		_ = c.Close()
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := Dial(ctx, wssURL(srv), client, ssh.FingerprintSHA256(host.PublicKey()), srv.Client())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if got := <-roles; got != "controller" {
		t.Fatalf("role = %q", got)
	}
	if got := ssh.FingerprintSHA256(conn.RemoteKey()); got != ssh.FingerprintSHA256(host.PublicKey()) {
		t.Fatalf("client RemoteKey = %s", got)
	}

	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return conn.Open(ctx, ChanHTTP)
	}}
	hc := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := hc.Get("http://fleet/")
			if err != nil {
				t.Errorf("get: %v", err)
				return
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			if string(b) != "hello" {
				t.Errorf("body = %q", b)
			}
		}()
	}
	wg.Wait()
	// A second round reuses the kept-alive channels.
	resp, err := hc.Get("http://fleet/")
	if err != nil {
		t.Fatalf("second get: %v", err)
	}
	_ = resp.Body.Close()

	tr.CloseIdleConnections()
	if err := conn.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
	_ = conn.Close() // idempotent
	select {
	case <-conn.Done():
	case <-time.After(time.Second):
		t.Fatal("Done not closed after Close")
	}
	handlers.Wait()
}

func TestAcceptRejectsUnknownKey(t *testing.T) {
	host, client := newKey(t), newKey(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _, err := Accept(w, r, host, func(ssh.PublicKey) (string, bool) { return "", false })
		if err == nil {
			t.Error("accept admitted an unknown key")
			_ = c.Close()
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := Dial(ctx, wssURL(srv), client, ssh.FingerprintSHA256(host.PublicKey()), srv.Client())
	if err == nil {
		_ = conn.Close()
		t.Fatal("dial succeeded with an unknown key")
	}
}

func TestDialHostKeyMismatch(t *testing.T) {
	host, other, client := newKey(t), newKey(t), newKey(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _, err := Accept(w, r, host, func(ssh.PublicKey) (string, bool) { return "controller", true })
		if err == nil {
			_ = c.Close()
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := Dial(ctx, wssURL(srv), client, ssh.FingerprintSHA256(other.PublicKey()), srv.Client())
	if err == nil {
		_ = conn.Close()
		t.Fatal("dial succeeded with a wrong host key")
	}
	if !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("err = %v, want ErrHostKeyMismatch", err)
	}
}

func TestKeepaliveDetectsDeadPeer(t *testing.T) {
	old := keepaliveEvery
	keepaliveEvery = 50 * time.Millisecond
	t.Cleanup(func() { keepaliveEvery = old })

	host, client := newKey(t), newKey(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _, err := Accept(w, r, host, func(ssh.PublicKey) (string, bool) { return "controller", true })
		if err != nil {
			t.Errorf("accept: %v", err)
			return
		}
		c.dropKeepalive.Store(true) // test hook: the peer stops answering
		<-c.Done()
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := Dial(ctx, wssURL(srv), client, ssh.FingerprintSHA256(host.PublicKey()), srv.Client())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	select {
	case <-conn.Done():
	case <-time.After(time.Second):
		t.Fatal("dead peer not detected within 1 s")
	}
}
