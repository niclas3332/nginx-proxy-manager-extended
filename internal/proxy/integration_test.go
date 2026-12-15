package proxy_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const streamModule = "/usr/lib/nginx/modules/ngx_stream_module.so"

var itActor = proxy.Actor{Principal: authz.SessionPrincipal("u1", "admin"), IP: "127.0.0.1"}

// realNginx runs a real nginx through Controller and Supervisor, with an empty store and an upstream that answers 200.
type realNginx struct {
	svc      *proxy.Service
	port     int
	upstream *httptest.Server
	client   *http.Client
}

// startNginx skips the test when nginx is not on PATH, unless NPME_TEST_NGINX=1 (then it fails).
// The stored state is applied and nginx is started on a free port; it is stopped when the test ends.
func startNginx(t *testing.T, resolver string, prepare func(n *realNginx)) *realNginx {
	t.Helper()
	bin, err := exec.LookPath("nginx")
	if err != nil {
		if os.Getenv("NPME_TEST_NGINX") == "1" {
			t.Fatalf("NPME_TEST_NGINX=1 but nginx is not on PATH: %v", err)
		}
		t.Skip("nginx is not on PATH (set NPME_TEST_NGINX=1 to require it)")
	}
	ctx := context.Background()
	dir := t.TempDir()
	runDir := filepath.Join(dir, "run")

	s, err := store.Open(ctx, config.DriverSQLite, filepath.Join(dir, "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "upstream")
	}))
	t.Cleanup(up.Close)

	log := slog.New(slog.NewTextHandler(testWriter{t}, nil))
	mgr := nginx.NewManager(filepath.Join(dir, "nginx"), &nginx.ExecTester{Bin: bin, RunDir: runDir})
	sup := nginx.NewSupervisor(bin, runDir, mgr.CurrentConf, log)
	opts := nginx.Options{
		RunDir: runDir, HTTPPort: freePort(t), HTTPSPort: freePort(t), Resolver: resolver,
		CertsDir: filepath.Join(dir, "certs"), ACMEWebroot: filepath.Join(dir, "acme"),
	}
	if _, err := os.Stat(streamModule); err == nil {
		opts.StreamModule = streamModule
	}
	ctl := &nginx.Controller{Manager: mgr, Supervisor: sup, Options: opts}
	n := &realNginx{
		svc:      proxy.NewService(s, hosts.NewRepo(s, time.Now), proxy.NginxApplier(ctl), audit.NewLogger(s, time.Now), []int{opts.HTTPPort}),
		port:     opts.HTTPPort,
		upstream: up,
		client:   &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}},
	}
	if prepare != nil {
		prepare(n)
	}
	if err := n.svc.Apply(ctx); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- sup.Run(runCtx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("supervisor: %v", err)
		}
	})
	n.expect(t, "unknown.example.com", nil, http.StatusNotFound) // default server answers: nginx is up
	return n
}

// proxyHost returns a host for domain that forwards to the test upstream (or to forwardHost:80 if set).
func (n *realNginx) proxyHost(t *testing.T, domain, forwardHost string) hosts.Host {
	t.Helper()
	pc := &hosts.ProxyConfig{Scheme: "http", Host: "127.0.0.1", Port: n.upstream.Listener.Addr().(*net.TCPAddr).Port}
	if forwardHost != "" {
		pc.Host, pc.Port = forwardHost, 80
	}
	return hosts.Host{
		Name: domain, Kind: hosts.KindProxy, Enabled: true, Domains: []string{domain}, Proxy: pc,
		Network: hosts.NetworkPolicy{Mode: "everyone"},
	}
}

func (n *realNginx) createHost(t *testing.T, h hosts.Host) hosts.Host {
	t.Helper()
	res, err := n.svc.CreateHost(context.Background(), itActor, h, false)
	if err != nil {
		t.Fatalf("CreateHost %s: %v", h.Name, err)
	}
	return res.Item
}

func (n *realNginx) get(t *testing.T, host string, hdr map[string]string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", n.port), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// expect waits until requests answer with want for at least 300 ms: a reload switches workers asynchronously,
// and old workers can still accept a connection for a moment after a new worker answered.
func (n *realNginx) expect(t *testing.T, host string, hdr map[string]string, want int) {
	t.Helper()
	var (
		got   int
		since time.Time // start of the first request of the current run of wanted answers
	)
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		start := time.Now()
		if got = n.get(t, host, hdr); got != want {
			since = time.Time{}
			continue
		}
		if since.IsZero() {
			since = start
		} else if start.Sub(since) >= 300*time.Millisecond {
			return
		}
	}
	t.Fatalf("%s %v: status %d, want %d", host, hdr, got, want)
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(string(p))
	return len(p), nil
}

func TestNginxProxiesAndRestricts(t *testing.T) {
	ctx := context.Background()
	n := startNginx(t, "", nil)
	h := n.createHost(t, n.proxyHost(t, "app.example.com", ""))
	n.expect(t, "app.example.com", nil, http.StatusOK)

	h.Network = hosts.NetworkPolicy{Mode: "custom", CIDRs: []string{"10.0.0.0/8"}, Deny: "403"}
	if _, err := n.svc.UpdateHost(ctx, itActor, h.ID, h, false); err != nil {
		t.Fatal(err)
	}
	n.expect(t, "app.example.com", nil, http.StatusForbidden)

	res, err := n.svc.CreateProxyProfile(ctx, itActor, hosts.ProxyProfile{
		Name: "local proxy", Kind: "custom", Header: "CF-Connecting-IP", CIDRs: []string{"127.0.0.1/32"}, Enabled: true,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	n.expect(t, "app.example.com", map[string]string{"CF-Connecting-IP": "10.1.2.3"}, http.StatusOK)
	n.expect(t, "app.example.com", map[string]string{"CF-Connecting-IP": "8.8.8.8"}, http.StatusForbidden)

	p := res.Item
	p.CIDRs = []string{"192.0.2.0/24"} // the test client is no longer a trusted proxy: the header is ignored
	if _, err := n.svc.UpdateProxyProfile(ctx, itActor, p.ID, p, false); err != nil {
		t.Fatal(err)
	}
	n.expect(t, "app.example.com", map[string]string{"CF-Connecting-IP": "10.1.2.3"}, http.StatusForbidden)
}

func TestBrokenSnippetKeepsServing(t *testing.T) {
	n := startNginx(t, "", nil)
	h := n.createHost(t, n.proxyHost(t, "app.example.com", ""))
	n.expect(t, "app.example.com", nil, http.StatusOK)

	h.Snippet = "this_is_not_nginx;"
	_, err := n.svc.UpdateHost(context.Background(), itActor, h.ID, h, false)
	var te *nginx.TestError
	if !errors.As(err, &te) {
		t.Fatalf("err = %v, want *nginx.TestError", err)
	}
	if got := n.get(t, "app.example.com", nil); got != http.StatusOK {
		t.Fatalf("status after broken snippet = %d, want 200", got)
	}
}

func TestUnresolvableUpstreamStarts(t *testing.T) {
	n := startNginx(t, "127.0.0.1", func(n *realNginx) {
		n.createHost(t, n.proxyHost(t, "app.example.com", ""))
		n.createHost(t, n.proxyHost(t, "gone.example.com", "does-not-exist.invalid"))
	})
	n.expect(t, "gone.example.com", nil, http.StatusBadGateway)
	n.expect(t, "app.example.com", nil, http.StatusOK)
}

func TestBasicAuth(t *testing.T) {
	ctx := context.Background()
	n := startNginx(t, "", nil)
	res, err := n.svc.CreateAccessList(ctx, itActor, hosts.AccessList{
		Name: "team", Satisfy: "all", Users: []hosts.BasicUser{{Username: "alice", Password: "correct horse"}},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	h := n.proxyHost(t, "app.example.com", "")
	h.AccessListID = res.Item.ID
	n.createHost(t, h)

	n.expect(t, "app.example.com", nil, http.StatusUnauthorized)
	req, _ := http.NewRequest(http.MethodGet, "http://x/", nil)
	req.SetBasicAuth("alice", "correct horse")
	n.expect(t, "app.example.com", map[string]string{"Authorization": req.Header.Get("Authorization")}, http.StatusOK)
}
