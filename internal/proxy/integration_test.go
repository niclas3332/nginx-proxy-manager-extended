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
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const streamModule = "/usr/lib/nginx/modules/ngx_stream_module.so"

var itActor = proxy.Actor{Principal: authz.SessionPrincipal("u1", "admin"), IP: "127.0.0.1"}

// realNginx runs a real nginx through Controller and Supervisor, with an empty store and an upstream that answers 200.
type realNginx struct {
	svc      *proxy.Service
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

// answer is the part of a response the tests compare. Empty body and location are not compared.
type answer struct {
	status         int
	body, location string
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
	return answer{status: resp.StatusCode, body: string(b), location: resp.Header.Get("Location")}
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
