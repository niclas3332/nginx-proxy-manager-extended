package proxy_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/errorlog"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const streamModule = "/usr/lib/nginx/modules/ngx_stream_module.so"

var itActor = proxy.Actor{Principal: authz.SessionPrincipal("u1", "admin"), IP: "127.0.0.1"}

// realNginx runs a real nginx through Controller and Supervisor, with an empty store and an upstream that answers 200.
type realNginx struct {
	svc      *proxy.Service
	ctl      *nginx.Controller
	store    *store.Store
	opts     nginx.Options
	port     int
	upstream *httptest.Server
	client   *http.Client
	roots    *x509.CertPool // trusted for HTTPS requests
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
	// the admin socket path must stay below the unix socket limit (~100 bytes): t.TempDir() can be too long
	sockDir, err := os.MkdirTemp("", "npme")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	opts := nginx.Options{
		RunDir: runDir, HTTPPort: freePort(t), HTTPSPort: freePort(t), Resolver: resolver,
		CertsDir: filepath.Join(dir, "certs"), ACMEWebroot: filepath.Join(dir, "acme"),
		AdminSocket: filepath.Join(sockDir, "admin.sock"),
	}
	if _, err := os.Stat(streamModule); err == nil {
		opts.StreamModule = streamModule
	}
	ctl := &nginx.Controller{Manager: mgr, Supervisor: sup, Options: opts}
	n := &realNginx{
		svc:      proxy.NewService(s, hosts.NewRepo(s, time.Now), proxy.NginxApplier(ctl), audit.NewLogger(s, time.Now), []int{opts.HTTPPort}),
		ctl:      ctl,
		store:    s,
		opts:     opts,
		port:     opts.HTTPPort,
		upstream: up,
		client: &http.Client{
			Timeout:       15 * time.Second,
			Transport:     &http.Transport{DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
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

// answer is the part of a response the tests compare. Empty body and location are not compared; header never is.
type answer struct {
	status         int
	body, location string
	header         http.Header
}

// do sends GET path for host to nginx: plain HTTP to the HTTP port, or HTTPS to the HTTPS port with host as SNI.
// A failed request answers status 0.
func (n *realNginx) do(t *testing.T, scheme, host, path string, hdr map[string]string) answer {
	t.Helper()
	client := n.client
	url := fmt.Sprintf("http://127.0.0.1:%d%s", n.port, path)
	if scheme == "https" {
		addr := fmt.Sprintf("127.0.0.1:%d", n.opts.HTTPSPort)
		client = &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				},
				TLSClientConfig: &tls.Config{ServerName: host, RootCAs: n.roots},
			},
			CheckRedirect: n.client.CheckRedirect,
		}
		url = "https://" + host + path
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return answer{}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return answer{status: resp.StatusCode, body: string(b), location: resp.Header.Get("Location"), header: resp.Header}
}

func (n *realNginx) get(t *testing.T, host string, hdr map[string]string) int {
	t.Helper()
	return n.do(t, "http", host, "/", hdr).status
}

func (n *realNginx) expect(t *testing.T, host string, hdr map[string]string, want int) {
	t.Helper()
	n.expectAnswer(t, "http", host, "/", hdr, answer{status: want})
}

// expectAnswer waits until requests answer like want for at least 300 ms: a reload switches workers
// asynchronously, and old workers can still accept a connection for a moment after a new worker answered.
func (n *realNginx) expectAnswer(t *testing.T, scheme, host, path string, hdr map[string]string, want answer) {
	t.Helper()
	matches := func(a answer) bool {
		return a.status == want.status && (want.body == "" || a.body == want.body) &&
			(want.location == "" || a.location == want.location)
	}
	var (
		got   answer
		since time.Time // start of the first request of the current run of wanted answers
	)
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		start := time.Now()
		if got = n.do(t, scheme, host, path, hdr); !matches(got) {
			since = time.Time{}
			continue
		}
		if since.IsZero() {
			since = start
		} else if start.Sub(since) >= 300*time.Millisecond {
			return
		}
	}
	t.Fatalf("%s://%s%s %v: got %+v, want %+v", scheme, host, path, hdr, got, want)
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

// selfSigned returns a self-signed certificate and its key in PEM for the domains.
func selfSigned(t *testing.T, domains ...string) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: domains[0]}, DNSNames: domains,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))
}

func TestHTTPSAndACMEPath(t *testing.T) {
	ctx := context.Background()
	n := startNginx(t, "", nil)

	// custom certificate, uploaded through the certificate service (writes the files and reloads nginx)
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	cs := certs.NewService(n.store, certs.NewRepo(n.store, box, time.Now), nil, n.opts.CertsDir, n.svc, audit.NewLogger(n.store, time.Now), time.Now)
	certPEM, keyPEM := selfSigned(t, "secure.example.com", "admin.example.com")
	c, err := cs.CreateCertificate(ctx, itActor, certs.Certificate{Name: "self-signed", Source: certs.SourceCustom, CertPEM: certPEM, KeyPEM: keyPEM}, false)
	if err != nil {
		t.Fatal(err)
	}
	n.roots = x509.NewCertPool()
	n.roots.AppendCertsFromPEM([]byte(certPEM))

	// HTTPS with SNI reaches the upstream; plain HTTP is redirected
	h := n.proxyHost(t, "secure.example.com", "")
	h.CertificateID, h.TLS = c.ID, hosts.TLSOptions{ForceHTTPS: true}
	h = n.createHost(t, h)
	n.expectAnswer(t, "https", "secure.example.com", "/", nil, answer{status: http.StatusOK, body: "upstream"})
	n.expectAnswer(t, "http", "secure.example.com", "/", nil, answer{status: http.StatusMovedPermanently, location: "https://secure.example.com/"})
	// X-Forwarded-Proto from a source that no proxy profile trusts is ignored: still redirected
	n.expectAnswer(t, "http", "secure.example.com", "/", map[string]string{"X-Forwarded-Proto": "https"},
		answer{status: http.StatusMovedPermanently, location: "https://secure.example.com/"})

	// X-Forwarded-Proto from a trusted proxy (custom profile 127.0.0.1/32, attached to the host): no redirect
	p, err := n.svc.CreateProxyProfile(ctx, itActor, hosts.ProxyProfile{
		Name: "local proxy", Kind: "custom", Header: "X-Forwarded-For", CIDRs: []string{"127.0.0.1/32"}, Enabled: true,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	h.ProxyProfileIDs = []string{p.Item.ID}
	if _, err := n.svc.UpdateHost(ctx, itActor, h.ID, h, false); err != nil {
		t.Fatal(err)
	}
	n.expectAnswer(t, "http", "secure.example.com", "/", map[string]string{"X-Forwarded-Proto": "https"}, answer{status: http.StatusOK, body: "upstream"})

	// a restricted host still serves the ACME challenge files
	challenge := filepath.Join(n.opts.ACMEWebroot, ".well-known", "acme-challenge")
	if err := os.MkdirAll(challenge, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(challenge, "tok"), []byte("tok.key-authorization"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.Network = hosts.NetworkPolicy{Mode: "custom", CIDRs: []string{"192.0.2.0/24"}, Deny: "403"}
	if _, err := n.svc.UpdateHost(ctx, itActor, h.ID, h, false); err != nil {
		t.Fatal(err)
	}
	n.expectAnswer(t, "http", "secure.example.com", "/x", nil, answer{status: http.StatusForbidden})
	n.expectAnswer(t, "http", "secure.example.com", "/.well-known/acme-challenge/tok", nil, answer{status: http.StatusOK, body: "tok.key-authorization"})

	// admin host: nginx proxies HTTPS to the admin socket. A minimal server stands in for the admin server and
	// answers ok only if nginx set X-Real-IP and dropped the X-NPME-Proxied header the client sent.
	ln, err := net.Listen("unix", n.opts.AdminSocket)
	if err != nil {
		t.Fatal(err)
	}
	admin := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" || r.Header.Get("X-Real-IP") != "127.0.0.1" || len(r.Header.Values("X-NPME-Proxied")) > 0 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, "path %s, X-Real-IP %q, X-NPME-Proxied %q", r.URL.Path, r.Header.Get("X-Real-IP"), r.Header.Values("X-NPME-Proxied"))
			return
		}
		_, _ = io.WriteString(w, "ok")
	})}
	go func() { _ = admin.Serve(ln) }()
	t.Cleanup(func() { _ = admin.Close() })
	n.createHost(t, hosts.Host{
		Name: "admin", Kind: hosts.KindAdmin, Enabled: true, Domains: []string{"admin.example.com"},
		CertificateID: c.ID, Network: hosts.NetworkPolicy{Mode: "local"},
	})
	n.expectAnswer(t, "https", "admin.example.com", "/healthz", map[string]string{"X-NPME-Proxied": "1"}, answer{status: http.StatusOK, body: "ok"})
}

func TestAccessLogTracking(t *testing.T) {
	ctx := context.Background()
	m := metrics.New()
	var adb *analytics.DB
	n := startNginx(t, "", func(n *realNginx) {
		// like the server: the socket is bound and the analytics service runs before nginx starts
		sock := filepath.Join(filepath.Dir(n.opts.AdminSocket), "access.sock")
		n.ctl.Options.AccessLogSocket = sock
		conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.SetReadBuffer(4 << 20); err != nil {
			t.Fatal(err)
		}
		if adb, err = analytics.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "analytics.db")); err != nil {
			t.Fatal(err)
		}
		// NPME_GEOIP=off semantics: no updater, no GeoIP files
		an, err := analytics.NewService(ctx, analytics.Options{DB: adb, Config: n.store, Metrics: m, GeoIP: analytics.NewGeoIP()})
		if err != nil {
			t.Fatal(err)
		}
		n.svc.SetOnApplied(an.SetHosts)
		runCtx, runCancel := context.WithCancel(ctx)
		serveCtx, serveCancel := context.WithCancel(ctx)
		runDone, serveDone := make(chan struct{}), make(chan struct{})
		go func() { an.Run(runCtx); close(runDone) }()
		<-an.Ready()
		go func() { an.Pipeline().Serve(serveCtx, conn); close(serveDone) }()
		t.Cleanup(func() { // runs after nginx stopped
			serveCancel()
			<-serveDone
			runCancel()
			<-runDone
			_ = adb.Close()
		})
	})
	h := n.createHost(t, n.proxyHost(t, "track.example.com", ""))
	chrome := map[string]string{"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}
	n.expectAnswer(t, "http", "track.example.com", "/p?a=1&token=x", chrome, answer{status: http.StatusOK})
	long := "/" + strings.Repeat("a", 16384)
	if a := n.do(t, "http", "track.example.com", long, nil); a.status != http.StatusOK {
		t.Fatalf("GET of a 16 KiB URI: status %d, want 200", a.status)
	}
	if a := n.do(t, "http", "unknown.example", "/unknown-host", nil); a.status != http.StatusNotFound {
		t.Fatalf("unknown host: status %d, want 404", a.status)
	}

	// waitRow polls the analytics database until query returns a row (the writer flushes every second).
	waitRow := func(what, query string, args []any, dest ...any) {
		t.Helper()
		var err error
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if err = adb.R.QueryRowContext(ctx, query, args...).Scan(dest...); err == nil {
				return
			}
		}
		t.Fatalf("%s: no row within 5 s: %v", what, err)
	}
	const sel = `SELECT r.host_id, d.name, r.method, r.query, r.status, r.bytes_out, r.upstream_addr, r.upstream_status, a.browser, r.bot
FROM an_requests r JOIN an_domains d ON d.id = r.domain_id JOIN an_paths p ON p.id = r.path_id JOIN an_agents a ON a.id = r.agent_id
WHERE p.path = ? LIMIT 1`
	type row struct {
		hostID, domain, method, query string
		status                        int
		bytesOut                      int64
		upstreamAddr                  string
		upstreamStatus                int
		browser                       string
		bot                           int
	}
	var r row
	scan := []any{&r.hostID, &r.domain, &r.method, &r.query, &r.status, &r.bytesOut, &r.upstreamAddr, &r.upstreamStatus, &r.browser, &r.bot}
	waitRow("GET /p", sel, []any{"/p"}, scan...)
	want := row{hostID: h.ID, domain: "track.example.com", method: "GET", query: "a=1", status: 200, upstreamAddr: n.upstream.Listener.Addr().String(),
		upstreamStatus: 200, browser: "Chrome", bot: 0}
	if r.bytesOut <= 0 {
		t.Errorf("bytes_out = %d, want > 0", r.bytesOut)
	}
	want.bytesOut = r.bytesOut
	if r != want {
		t.Errorf("row of GET /p = %+v, want %+v", r, want)
	}

	var pathLen int
	waitRow("16 KiB URI", `SELECT LENGTH(p.path) FROM an_requests r JOIN an_paths p ON p.id = r.path_id
WHERE r.host_id = ? AND LENGTH(p.path) > 16000 LIMIT 1`, []any{h.ID}, &pathLen)
	if pathLen != len(long) {
		t.Errorf("stored path length = %d, want %d", pathLen, len(long))
	}

	waitRow("unknown host", sel, []any{"/unknown-host"}, scan...)
	if r.hostID != "" || r.domain != "_" {
		t.Errorf("unknown host: host_id %q, domain %q, want \"\" and _", r.hostID, r.domain)
	}

	// requests2xx returns npme_http_requests_total of host h and status class 2xx.
	re := regexp.MustCompile(`(?m)^npme_http_requests_total\{host="` + regexp.QuoteMeta(h.ID) + `",status_class="2xx"\} (\S+)$`)
	requests2xx := func() float64 {
		t.Helper()
		rec := httptest.NewRecorder()
		m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		match := re.FindStringSubmatch(rec.Body.String())
		if match == nil {
			t.Fatalf("no npme_http_requests_total series for host %s and 2xx", h.ID)
		}
		v, err := strconv.ParseFloat(match[1], 64)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := requests2xx(); v < 1 {
		t.Errorf("npme_http_requests_total{host=%q,status_class=\"2xx\"} = %v, want >= 1", h.ID, v)
	}

	// Burst: 500 requests from 50 workers must all be counted. nginx drops access log lines the socket cannot
	// queue at once; the reader only copies datagrams into a queue so the socket empties fast. With the Linux
	// default of 10 queued datagrams lines get lost (README), so the burst runs only with a queue of 512 or more
	// (make test-nginx sets it).
	b, _ := os.ReadFile("/proc/sys/net/unix/max_dgram_qlen")
	if qlen, err := strconv.Atoi(strings.TrimSpace(string(b))); err != nil || qlen < 512 {
		t.Logf("burst check skipped: it needs net.unix.max_dgram_qlen >= 512 (got %q)", strings.TrimSpace(string(b)))
		return
	}
	base := requests2xx()
	for prev := -1.0; base != prev; base = requests2xx() { // wait until late lines of earlier requests arrived
		prev = base
		time.Sleep(300 * time.Millisecond)
	}
	const workers, perWorker = 50, 10
	errs := make(chan error, workers)
	for range workers {
		go func() {
			client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
			for range perWorker {
				req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/burst", n.port), nil)
				req.Host = "track.example.com"
				resp, err := client.Do(req)
				if err != nil {
					errs <- err
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errs <- fmt.Errorf("burst request: status %d", resp.StatusCode)
					return
				}
			}
			errs <- nil
		}()
	}
	for range workers {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	got := requests2xx() - base
	for deadline := time.Now().Add(5 * time.Second); got < workers*perWorker && time.Now().Before(deadline); got = requests2xx() - base {
		time.Sleep(50 * time.Millisecond)
	}
	if got != workers*perWorker {
		t.Errorf("burst: %v of %d requests counted (dropped lines: %v)", got, workers*perWorker, droppedLines(t, m))
	}
}

// droppedLines returns the npme_ingest_dropped_total series as text.
func droppedLines(t *testing.T, m *metrics.Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	var out []string
	for _, l := range strings.Split(rec.Body.String(), "\n") {
		if strings.HasPrefix(l, "npme_ingest_dropped_total{") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "; ")
}

// readDatagrams binds a unix datagram socket at path and sends a copy of every datagram it receives to the returned
// channel. The socket is closed when the test ends (after nginx stopped).
func readDatagrams(t *testing.T, path string) <-chan []byte {
	t.Helper()
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadBuffer(1 << 20); err != nil {
		t.Fatal(err)
	}
	ch := make(chan []byte, 4096)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64<<10)
		for {
			k, err := conn.Read(buf)
			if err != nil {
				return
			}
			select {
			case ch <- append([]byte(nil), buf[:k]...):
			default:
			}
		}
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})
	return ch
}

func TestErrorLogAndBlocks(t *testing.T) {
	var accessLines, errorLines <-chan []byte
	n := startNginx(t, "", func(n *realNginx) {
		// like the server: both sockets are bound before nginx starts
		dir := filepath.Dir(n.opts.AdminSocket)
		n.ctl.Options.AccessLogSocket = filepath.Join(dir, "access.sock")
		n.ctl.Options.ErrorLogSocket = filepath.Join(dir, "error.sock")
		n.ctl.Options.BlockDir = t.TempDir()
		accessLines = readDatagrams(t, n.ctl.Options.AccessLogSocket)
		errorLines = readDatagrams(t, n.ctl.Options.ErrorLogSocket)
	})
	h := n.proxyHost(t, "err.example.test", "")
	h.Proxy.Port = freePort(t) // nothing listens there
	n.createHost(t, h)
	n.expect(t, "err.example.test", nil, http.StatusBadGateway)

	var el errorlog.Line
	select {
	case b := <-errorLines:
		t.Logf("error log datagram: %s", b)
		var err error
		if el, err = errorlog.ParseDatagram(b); err != nil {
			t.Fatalf("ParseDatagram(%q): %v", b, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no error log datagram within 5 s")
	}
	if c := errorlog.Classify(el.Message); c != "upstream_refused" || el.Stream || el.Level != "error" || el.Conn == 0 {
		t.Fatalf("error line %+v: cause %q, want upstream_refused of an http connection", el, c)
	}

	// the 502 access line of the same request carries the same worker PID and connection number
	found := false
	for deadline := time.After(5 * time.Second); !found; {
		select {
		case b := <-accessLines:
			l, err := analytics.ParseDatagram(b)
			if err != nil {
				t.Fatalf("access datagram %q: %v", b, err)
			}
			r, err := analytics.Normalize(l, &analytics.Snapshot{})
			if err != nil {
				t.Fatalf("Normalize(%q): %v", b, err)
			}
			found = r.Status == http.StatusBadGateway && r.PID == el.PID && r.Conn == el.Conn
		case <-deadline:
			t.Fatalf("no 502 access line with pid %d and connection %d within 5 s", el.PID, el.Conn)
		}
	}

	// a marker file for the client address closes the next connection without an answer; removing it unblocks
	marker := filepath.Join(n.ctl.Options.BlockDir, nginx.AddrNames(netip.MustParseAddr("127.0.0.1"))[0])
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if a := n.do(t, "http", "err.example.test", "/", nil); a.status != 0 {
		t.Fatalf("blocked request: status %d, want no response", a.status)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if a := n.do(t, "http", "err.example.test", "/", nil); a.status != http.StatusBadGateway {
		t.Fatalf("unblocked request: status %d, want 502", a.status)
	}
}

// TestSiteServing serves a static site through a real nginx: SPA fallback, cache headers, clean URLs, the atomic
// current switch without reload, symlinks outside the version, the deploy and git webhook locations over plain HTTP
// and a preview host that maps <slug>.<preview domain> to previews/<slug>.
func TestSiteServing(t *testing.T) {
	ctx := context.Background()
	var deploys atomic.Int32
	n := startNginx(t, "", func(n *realNginx) {
		n.ctl.Options.SitesDir = t.TempDir()
		// like the admin socket: the socket path must stay below the unix socket limit
		n.ctl.Options.DeploySocket = filepath.Join(filepath.Dir(n.opts.AdminSocket), "deploy.sock")
		ln, err := net.Listen("unix", n.ctl.Options.DeploySocket)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { deploys.Add(1) })}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
	})
	site := sites.Site{Name: "www", KeepVersions: 5}
	if err := sites.NewRepo(n.store, time.Now).Insert(ctx, n.store.DB, &site); err != nil {
		t.Fatal(err)
	}
	// a certificate without PEM (before issuance): the host renders HTTP-only, the deploy location is still there
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	cert := certs.Certificate{Name: "c", Source: certs.SourceACME, Domains: []string{"site.example.test"}, Challenge: "http", KeyType: "ec256", Status: "pending"}
	if err := certs.NewRepo(n.store, box, time.Now).CreateCertificate(ctx, n.store.DB, &cert); err != nil {
		t.Fatal(err)
	}
	const domain = "site.example.test"
	n.createHost(t, hosts.Host{
		Name: "site", Kind: hosts.KindSite, Enabled: true, Domains: []string{domain}, CertificateID: cert.ID, DeployEndpoint: true,
		Site: &hosts.SiteConfig{SiteID: site.ID, SPA: true, CacheAssets: true}, Network: hosts.NetworkPolicy{Mode: "everyone"},
		Snippet: `add_header X-Frame-Options "DENY";`, // a server-level header must reach every content response
	})

	// the deploy and webhook locations answer 403 over plain HTTP (the default server would answer 404); nothing
	// reaches the socket
	n.expectAnswer(t, "http", domain, "/api/deploy", nil, answer{status: http.StatusForbidden})
	for _, path := range []string{"/api/deploy?site=www", "/api/hooks/git/AAAAAAAAAAAAAAAAAAAA-_"} {
		req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d%s", n.port, path), strings.NewReader("archive"))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = domain
		req.Header.Set("Authorization", "Bearer npme_example_secret")
		resp, err := n.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || deploys.Load() != 0 {
			t.Fatalf("POST %s over HTTP: status %d, %d requests at the deploy socket; want 403 and 0", path, resp.StatusCode, deploys.Load())
		}
	}

	// no active version: the SPA fallback ends in 404, not in a redirect cycle (500)
	if a := n.do(t, "http", domain, "/deep/link", nil); a.status != http.StatusNotFound {
		t.Fatalf("/deep/link without current: %d %q, want 404", a.status, a.body)
	}

	siteDir := filepath.Join(n.ctl.Options.SitesDir, site.ID)
	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(siteDir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	activate := func(version string) { // a new symlink renamed over current, like the sites service
		t.Helper()
		tmp := filepath.Join(siteDir, ".current-tmp")
		if err := os.Symlink("versions/"+version, tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(siteDir, "current")); err != nil {
			t.Fatal(err)
		}
	}
	for rel, content := range map[string]string{
		"index.html": "one", "assets/app-BXk2a9Zq.js": "js", "about/index.html": "about", "docs.html": "docs",
		"app.wasm": "\x00asm", ".env": "SECRET=1", "_next/static/.env": "SECRET=1",
	} {
		write("versions/v1/"+rel, content)
	}
	activate("v1")

	get := func(path string) answer {
		t.Helper()
		return n.do(t, "http", domain, path, nil)
	}
	for path, want := range map[string]struct{ body, cache string }{
		"/":                       {"one", "no-cache"},
		"/deep/link":              {"one", "no-cache"}, // SPA index
		"/assets/app-BXk2a9Zq.js": {"js", "public, max-age=31536000, immutable"},
	} {
		a := get(path)
		if a.status != http.StatusOK || a.body != want.body || a.header.Get("Cache-Control") != want.cache || a.header.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: %d %q Cache-Control %q X-Frame-Options %q, want 200 %q %q DENY",
				path, a.status, a.body, a.header.Get("Cache-Control"), a.header.Get("X-Frame-Options"), want.body, want.cache)
		}
	}
	if a := get("/assets/missing-AAAAAAA1.js"); a.status != http.StatusNotFound || a.body == "one" {
		t.Errorf("missing hashed asset: %d %q, want 404 without the index", a.status, a.body)
	}
	if a := get("/docs"); a.status != http.StatusOK || a.body != "docs" {
		t.Errorf("/docs: %d %q, want docs.html", a.status, a.body)
	}
	if a := get("/about"); !(a.status == http.StatusOK && a.body == "about") && !(a.status == http.StatusMovedPermanently && a.location == "/about/") {
		t.Errorf("/about: %d %q Location %q, want 200 about/index.html or 301 to /about/", a.status, a.body, a.location)
	}
	if a := get("/app.wasm"); a.status != http.StatusOK || a.header.Get("Content-Type") != "application/wasm" {
		t.Errorf("/app.wasm: %d Content-Type %q", a.status, a.header.Get("Content-Type"))
	}
	for _, path := range []string{"/.env", "/_next/static/.env"} {
		if a := get(path); a.status != http.StatusNotFound {
			t.Errorf("%s: %d %q, want 404", path, a.status, a.body)
		}
	}

	// a new version goes live with the symlink swap, without a reload
	write("versions/v2/index.html", "two")
	activate("v2")
	if a := get("/"); a.status != http.StatusOK || a.body != "two" {
		t.Errorf("/ after the swap: %d %q, want \"two\"", a.status, a.body)
	}

	// a preview host (no explicit network: local, which the test client is) serves previews/<slug>; the link is
	// switched like current, without a reload
	n.createHost(t, hosts.Host{
		Name: "previews", Kind: hosts.KindSite, Enabled: true, Domains: []string{"*.preview.site.example.test"},
		Site: &hosts.SiteConfig{SiteID: site.ID, CacheAssets: true, Previews: true},
	})
	preview := func(version string) {
		t.Helper()
		tmp := filepath.Join(siteDir, "previews", ".feat-tmp")
		if err := os.MkdirAll(filepath.Dir(tmp), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../versions/"+version, tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(siteDir, "previews", "feat")); err != nil {
			t.Fatal(err)
		}
	}
	preview("v2")
	n.expectAnswer(t, "http", "feat.preview.site.example.test", "/", nil, answer{status: http.StatusOK, body: "two"})
	if a := n.do(t, "http", "nope.preview.site.example.test", "/", nil); a.status != http.StatusNotFound {
		t.Errorf("unknown preview: %d %q, want 404", a.status, a.body)
	}
	preview("v1")
	if a := n.do(t, "http", "feat.preview.site.example.test", "/", nil); a.status != http.StatusOK || a.body != "one" {
		t.Errorf("preview after the relink: %d %q, want \"one\"", a.status, a.body)
	}

	// a symlink inside a version that points outside the sites directory is never followed
	secret := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secret, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(siteDir, "versions", "v2", "leak")); err != nil {
		t.Fatal(err)
	}
	if a := get("/leak"); a.body == "secret" || (a.status != http.StatusForbidden && a.status != http.StatusNotFound && a.body != "two") {
		t.Errorf("/leak: %d %q, want 403, 404 or the SPA index", a.status, a.body)
	}
}

// TestAppServing serves app hosts through a real nginx: the health marker gates a Node-like upstream without a reload;
// a PHP host serves static files from its document root, hides dotfiles and never follows a symlink whose owner
// differs from its target's (only checkable as root; the directive itself is asserted in TestRenderAppHost).
func TestAppServing(t *testing.T) {
	ctx := context.Background()
	n := startNginx(t, "", func(n *realNginx) {
		n.ctl.Options.AppsDir = t.TempDir()
		n.ctl.Options.AppMarkerDir = t.TempDir()
	})
	repo := apps.NewRepo(n.store, nil, time.Now)
	addApp := func(name string, kind apps.RuntimeKind, port int, vid string) apps.App {
		t.Helper()
		a := apps.App{Name: name, Runtime: kind, RuntimeVersion: "1.0.0", Config: apps.DefaultConfig(kind), Port: port, ActiveVersionID: vid}
		if err := repo.Insert(ctx, n.store.DB, &a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	appHost := func(domain, appID string) {
		n.createHost(t, hosts.Host{Name: domain, Kind: hosts.KindApp, Enabled: true, Domains: []string{domain},
			App: &hosts.AppConfig{AppID: appID, Websockets: true}, Network: hosts.NetworkPolicy{Mode: "everyone"}})
	}

	// a Node-like upstream on a free port of the app range
	var ln net.Listener
	for p := 20000; p < 21000 && ln == nil; p++ {
		ln, _ = net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(p))
	}
	if ln == nil {
		t.Fatal("no free port in 20000-20999")
	}
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "app") }))
	_ = up.Listener.Close()
	up.Listener = ln
	up.Start()
	t.Cleanup(up.Close)

	node := addApp("node", apps.RuntimeNode, ln.Addr().(*net.TCPAddr).Port, "0190ab12-0000-7000-8000-0000000000f1")
	appHost("node.example.test", node.ID)
	n.expectAnswer(t, "http", "node.example.test", "/", nil, answer{status: http.StatusServiceUnavailable})
	if err := os.WriteFile(filepath.Join(n.ctl.Options.AppMarkerDir, node.ID+".up"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if a := n.do(t, "http", "node.example.test", "/", nil); a.status != http.StatusOK || a.body != "app" { // no reload
		t.Fatalf("node app with marker: %d %q, want 200 app", a.status, a.body)
	}

	const vid = "0190ab12-0000-7000-8000-0000000000f2"
	php := addApp("php", apps.RuntimePHP, 20999, vid) // nothing listens: only static files and the gate are checked
	public := filepath.Join(n.ctl.Options.AppsDir, php.ID, "versions", vid, "app", "public")
	if err := os.MkdirAll(public, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"style.css": "body{}", ".env": "SECRET=1"} {
		if err := os.WriteFile(filepath.Join(public, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	appHost("php.example.test", php.ID)
	n.expectAnswer(t, "http", "php.example.test", "/style.css", nil, answer{status: http.StatusOK, body: "body{}"})
	if a := n.do(t, "http", "php.example.test", "/.env", nil); a.status != http.StatusNotFound {
		t.Errorf("/.env: %d %q, want 404", a.status, a.body)
	}
	if a := n.do(t, "http", "php.example.test", "/index.php", nil); a.status != http.StatusServiceUnavailable {
		t.Errorf("/index.php without marker: %d %q, want 503", a.status, a.body)
	}

	// with the marker only .php files that exist under the document root reach php-fpm (nothing listens on 20999)
	if err := os.WriteFile(filepath.Join(n.ctl.Options.AppMarkerDir, php.ID+".up"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if a := n.do(t, "http", "php.example.test", "/style.css/a.php", nil); a.status != http.StatusNotFound {
		t.Errorf("/style.css/a.php: %d %q, want 404", a.status, a.body)
	}

	// Symlinks whose owner differs from their target's are never followed below the apps folder: a link inside the
	// document root, the document root itself and the version's app folder. In production the app uid owns the link and
	// npme owns the target; here the test uid owns the link and root owns the target (/etc/passwd), which the same
	// owner check refuses. As root both owners are root, so the cases skip.
	// leak also compares with a file that does not exist behind the link: the answer must not tell them apart
	leak := func(domain, path string) {
		t.Helper()
		a, missing := n.do(t, "http", domain, path, nil), n.do(t, "http", domain, "/npme-missing-file", nil)
		if strings.Contains(a.body, "root:") || (a.status != http.StatusForbidden && a.status != http.StatusNotFound) || a.status != missing.status {
			t.Errorf("%s%s: %d %q (missing file: %d), want the same 403 or 404", domain, path, a.status, a.body, missing.status)
		}
		t.Logf("%s%s: %d, missing file: %d", domain, path, a.status, missing.status)
	}
	link := func(target, name string) {
		t.Helper()
		if err := os.RemoveAll(name); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	// symlinkApp creates a PHP app with a host and a live marker and waits until the host serves <doc root>/ok.txt
	// (the default server would answer 404 too). It returns the version's app folder.
	symlinkApp := func(name, docRoot string) string {
		t.Helper()
		const vid = "0190ab12-0000-7000-8000-0000000000f3"
		cfg := apps.DefaultConfig(apps.RuntimePHP)
		cfg.PHP.DocumentRoot = docRoot
		a := apps.App{Name: name, Runtime: apps.RuntimePHP, RuntimeVersion: "1.0.0", Config: cfg, Port: 20998, ActiveVersionID: vid}
		if err := repo.Insert(ctx, n.store.DB, &a); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(n.ctl.Options.AppMarkerDir, a.ID+".up"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(n.ctl.Options.AppsDir, a.ID, "versions", vid, "app")
		if err := os.MkdirAll(filepath.Join(dir, docRoot), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, docRoot, "ok.txt"), []byte("ok"), 0o644); err != nil {
			t.Fatal(err)
		}
		appHost(name+".example.test", a.ID)
		n.expectAnswer(t, "http", name+".example.test", "/ok.txt", nil, answer{status: http.StatusOK, body: "ok"})
		return dir
	}
	if os.Geteuid() == 0 {
		t.Log("symlink cases skipped: as root the link and /etc/passwd have the same owner")
		return
	}
	link("/etc/passwd", filepath.Join(public, "leak"))
	leak("php.example.test", "/leak")
	link("/etc", filepath.Join(symlinkApp("docroot", "public"), "public")) // the document root itself
	leak("docroot.example.test", "/passwd")
	link("/etc", symlinkApp("appdir", "")) // the version's app folder (document root "" = the app folder)
	leak("appdir.example.test", "/passwd")
}
