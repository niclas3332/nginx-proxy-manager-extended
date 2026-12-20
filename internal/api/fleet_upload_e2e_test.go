package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// TestFleetUploadEndToEnd sends a 20 MiB archive from a client over real HTTP through both forward paths of a
// controller to a managed instance: the fleet proxy (/api/v1/fleet/instances/{id}/api/v1/sites/blog/versions) and
// the deploy socket (/api/deploy?instance=). The archive arrives byte-identical. Then the instance goes away in
// the middle of an upload: the client gets 502 fleet_unreachable, and no goroutine of the forward stays.
func TestFleetUploadEndToEnd(t *testing.T) {
	for _, path := range []string{"proxy", "deploy"} {
		t.Run(path, func(t *testing.T) { testFleetUploadEndToEnd(t, path) })
	}
}

func testFleetUploadEndToEnd(t *testing.T, path string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	f := newFixture(t)

	// the instance's upload handler hashes the body; a request with X-Test-Drop stops reading after 1 MiB,
	// reports it and waits until the test has stopped the instance
	started, unblock := make(chan struct{}, 1), make(chan struct{})
	stub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		var n int64
		if r.Header.Get("X-Test-Drop") == "1" {
			m, err := io.CopyN(h, r.Body, 1<<20)
			n += m
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			started <- struct{}{}
			<-unblock
		}
		m, err := io.Copy(h, r.Body)
		n += m
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"path":"`+r.URL.Path+`","n":`+strconv.FormatInt(n, 10)+`,"sha":"`+hex.EncodeToString(h.Sum(nil))+`"}`)
	})
	instID, stop := startStoppableInstance(ctx, t, f, stub)
	tok, _, err := f.deps.Tokens.Create(ctx, authz.SessionPrincipal(f.userID, "admin"), "ci",
		[]authz.Grant{{Scope: authz.ScopeSitesDeploy, Kind: authz.KindAll, ID: "*"}}, nil)
	if err != nil {
		t.Fatal(err)
	}

	var srv *httptest.Server
	var target string
	if path == "proxy" {
		srv = httptest.NewServer(f.handler)
		target = srv.URL + "/api/v1/fleet/instances/" + instID + "/api/v1/sites/blog/versions"
	} else {
		srv = httptest.NewServer(DeployHandler(f.deps, auth.NewLoginLimiter(f.deps.Now)))
		target = srv.URL + "/api/deploy?instance=" + instID + "&site=blog"
	}
	defer srv.Close()
	// keep-alive like the CLI and nginx in front of the admin socket: the server then answers an unread body with
	// its reply and closes the connection after it (a "Connection: close" request makes it reset at once)
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}

	archive := make([]byte, 20<<20)
	_, _ = rand.Read(archive)
	sum := sha256.Sum256(archive)
	type result struct {
		status int
		body   map[string]any
		err    error
	}
	upload := func(drop bool) result {
		req, _ := http.NewRequestWithContext(ctx, "POST", target, bytes.NewReader(archive))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/octet-stream")
		if drop {
			req.Header.Set("X-Test-Drop", "1")
		}
		resp, err := client.Do(req)
		if err != nil {
			return result{err: err}
		}
		defer resp.Body.Close()
		out := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return result{status: resp.StatusCode, body: out}
	}

	res := upload(false)
	if res.err != nil || res.status != http.StatusCreated || res.body["path"] != "/api/v1/sites/blog/versions" ||
		res.body["n"] != float64(len(archive)) || res.body["sha"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("upload: %+v", res)
	}

	// the baseline: the connections of the finished upload are closed, the count stays the same for a second
	tr.CloseIdleConnections()
	handlers, conns := forwardGoroutines()
	for since, settle := time.Now(), time.Now().Add(30*time.Second); time.Since(since) < time.Second && time.Now().Before(settle); {
		time.Sleep(50 * time.Millisecond)
		if h, c := forwardGoroutines(); h != handlers || c != conns {
			handlers, conns, since = h, c, time.Now()
		}
	}
	if handlers != 0 {
		t.Fatalf("%d forward handlers still run after a finished upload\n%s", handlers, forwardStacks())
	}
	done := make(chan result, 1)
	go func() { done <- upload(true) }()
	select {
	case <-started:
	case <-time.After(2 * time.Minute):
		t.Fatal("the upload did not reach the instance")
	}
	stop() // the instance goes away with the upload half sent
	close(unblock)
	select {
	case res = <-done:
	case <-time.After(2 * time.Minute):
		t.Fatal("no answer after the instance went away")
	}
	if res.err != nil || res.status != http.StatusBadGateway || res.body["code"] != "fleet_unreachable" {
		t.Fatalf("upload while the instance goes away: %+v (%v)", res, res.err)
	}

	// no goroutine of the forward stays: the handler returned, the tunnel round trip ended, and the HTTP/1 client
	// connections (the controller's over the tunnel, the test client's) are back to the baseline
	deadline := time.Now().Add(time.Minute)
	for {
		h, c := forwardGoroutines()
		if h == 0 && c <= conns {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutines left after the dropped upload: %d handlers, %d connections (before: %d)\n%s", h, c, conns, forwardStacks())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// forwardFrames name the functions of a forward: the proxy and deploy handlers and the controller's round trip.
var forwardFrames = []string{"api.fleetProxy", "api.deployToInstance", "api.copyFlushing", "fleet.(*Controller).Do"}

// forwardGoroutines counts the goroutines running a forward function and the HTTP/1 client connection goroutines
// (net/http persistConn read and write loops) of the process.
func forwardGoroutines() (handlers, conns int) {
	for _, g := range goroutineStacks() {
		switch {
		case containsAny(g, forwardFrames):
			handlers++
		case strings.Contains(g, "net/http.(*persistConn)"):
			conns++
		}
	}
	return handlers, conns
}

// forwardStacks returns the stacks forwardGoroutines counts.
func forwardStacks() string {
	var out []string
	for _, g := range goroutineStacks() {
		if containsAny(g, forwardFrames) || strings.Contains(g, "net/http.(*persistConn)") {
			out = append(out, g)
		}
	}
	return strings.Join(out, "\n\n")
}

func goroutineStacks() []string {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return strings.Split(string(buf[:n]), "\n\n")
		}
		buf = make([]byte, 2*len(buf))
	}
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
