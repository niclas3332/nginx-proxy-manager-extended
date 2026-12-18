package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/privdrop"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/tlsself"
)

const testKey = "0123456789abcdef0123456789abcdef-test"

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func testConfig(dir, key string) config.Config {
	return config.Config{
		DataDir:     dir,
		DBDriver:    config.DriverSQLite,
		DBDSN:       "file:" + filepath.Join(dir, "config.db"),
		AdminListen: "127.0.0.1:0",
		MasterKey:   key,
	}
}

type running struct {
	addr   string
	log    *syncBuf
	stop   func() error
	client *http.Client
}

func start(t *testing.T, cfg config.Config) *running {
	t.Helper()
	if cfg.RunDir == "" {
		cfg.RunDir = shortTempDir(t)
	}
	buf := &syncBuf{}
	log := slog.New(slog.NewJSONHandler(buf, nil))
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, log, ready) }()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		cancel()
		t.Fatalf("Run returned early: %v", err)
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatal("server not ready")
	}
	stopped := false
	stop := func() error {
		stopped = true
		cancel()
		return <-done
	}
	t.Cleanup(func() {
		if !stopped {
			_ = stop()
		}
	})

	pem, err := os.ReadFile(filepath.Join(cfg.DataDir, "tls", "admin.crt"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("bad cert pem")
	}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
	}
	return &running{addr: addr, log: buf, stop: stop, client: client}
}

func (r *running) do(t *testing.T, method, path, body string, hdr map[string]string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, "https://"+r.addr+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// shortTempDir returns a temp dir with a short path: unix socket paths are limited to about 100 bytes.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "npme")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

var codeRe = regexp.MustCompile(`"code":"([A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})"`)

// claim claims the instance with the setup code from the log and returns the session cookie.
func claim(t *testing.T, r *running) *http.Cookie {
	t.Helper()
	m := codeRe.FindStringSubmatch(r.log.String())
	if m == nil {
		t.Fatalf("no setup code in log: %s", r.log.String())
	}
	claim, _ := json.Marshal(map[string]string{"code": m[1], "username": "admin", "password": "correct horse battery"})
	req, _ := http.NewRequest("POST", "https://"+r.addr+"/api/v1/setup/claim", bytes.NewReader(claim))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-NPME-Request", "1")
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("claim: %d", resp.StatusCode)
	}
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "__Host-npme_session" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no session cookie")
	}
	return cookie
}

func TestServeEndToEnd(t *testing.T) {
	dir := t.TempDir()
	r := start(t, testConfig(dir, testKey))

	if code, body := r.do(t, "GET", "/healthz", "", nil); code != 200 || body != "ok" {
		t.Fatalf("healthz: %d %q", code, body)
	}
	cookie := claim(t, r)
	req, _ := http.NewRequest("GET", "https://"+r.addr+"/api/v1/auth/me", nil)
	req.AddCookie(cookie)
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("me: %d", resp.StatusCode)
	}
}

func TestRestartKeepsCertAndRejectsWrongKey(t *testing.T) {
	dir := t.TempDir()
	r := start(t, testConfig(dir, testKey))
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
	_, fp1, err := tlsself.EnsureCert(filepath.Join(dir, "tls"), nil)
	if err != nil {
		t.Fatal(err)
	}
	r = start(t, testConfig(dir, testKey))
	if err := r.stop(); err != nil {
		t.Fatal(err)
	}
	_, fp2, err := tlsself.EnsureCert(filepath.Join(dir, "tls"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if fp1 != fp2 {
		t.Fatalf("fingerprint changed: %s vs %s", fp1, fp2)
	}

	err = Run(context.Background(), testConfig(dir, "another-master-key-of-32-characters-or-more"), slog.New(slog.NewJSONHandler(io.Discard, nil)), nil)
	if !errors.Is(err, secretbox.ErrMasterKeyMismatch) {
		t.Fatalf("want ErrMasterKeyMismatch, got %v", err)
	}
}

func TestMissingMasterKeyFailsFast(t *testing.T) {
	err := Run(context.Background(), testConfig(t.TempDir(), ""), slog.New(slog.NewJSONHandler(io.Discard, nil)), nil)
	if err == nil || !strings.Contains(err.Error(), "npme genkey") {
		t.Fatalf("got %v", err)
	}
}

func TestBodyLimit(t *testing.T) {
	r := start(t, testConfig(t.TempDir(), testKey))
	big := `{"username":"` + strings.Repeat("a", 2<<20) + `"}`
	code, body := r.do(t, "POST", "/api/v1/auth/login", big, map[string]string{"Content-Type": "application/json", "X-NPME-Request": "1"})
	if code != 413 || !strings.Contains(body, `"body_too_large"`) {
		t.Fatalf("got %d %.200s", code, body)
	}
}

func TestRejectProxied(t *testing.T) {
	h := rejectProxied(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	req := httptest.NewRequest("GET", "/healthz", nil)
	req.Header.Set("X-NPME-Proxied", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), `"proxied_request"`) {
		t.Fatalf("proxied: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != 200 {
		t.Fatalf("direct: %d %s", rec.Code, rec.Body)
	}
}

func TestBodyLimitStreamed(t *testing.T) {
	r := start(t, testConfig(t.TempDir(), testKey))
	big := `{"username":"` + strings.Repeat("a", 2<<20) + `"}`
	req, err := http.NewRequest("POST", "https://"+r.addr+"/api/v1/auth/login", io.NopCloser(strings.NewReader(big)))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-NPME-Request", "1")
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 413 || !strings.Contains(string(b), `"body_too_large"`) {
		t.Fatalf("got %d %.200s", resp.StatusCode, b)
	}
}

func TestAdminSocket(t *testing.T) {
	cfg := testConfig(t.TempDir(), testKey)
	cfg.RunDir = shortTempDir(t)
	cfg.MetricsPublic = true // opens /metrics on the admin port only
	sock := filepath.Join(cfg.RunDir, "admin", "admin.sock")
	if err := os.Mkdir(filepath.Dir(sock), 0o755); err != nil { // the mode is fixed to 0700
		t.Fatal(err)
	}
	if err := os.WriteFile(sock, nil, 0o600); err != nil { // stale file from an earlier run
		t.Fatal(err)
	}
	r := start(t, cfg)
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket: %v %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Dir(sock)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("socket dir: %v %v", fi, err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}
	get := func(path, realIP string) (int, string) {
		req, _ := http.NewRequest("GET", "http://npme"+path, nil)
		if realIP != "" {
			req.Header.Set("X-Real-IP", realIP)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("/healthz", "203.0.113.9"); code != 200 || body != "ok" {
		t.Fatalf("with X-Real-IP: %d %s", code, body)
	}
	if code, body := get("/healthz", ""); code != 400 || !strings.Contains(body, `"bad_client_ip"`) {
		t.Fatalf("without X-Real-IP: %d %s", code, body)
	}
	if code, body := r.do(t, "GET", "/metrics", "", nil); code != 200 || !strings.Contains(body, "npme_ingest_lines_total") {
		t.Fatalf("public /metrics on the admin port: %d %.200s", code, body)
	}
	if code, body := get("/metrics", "203.0.113.9"); code != 401 || !strings.Contains(body, `"unauthenticated"`) {
		t.Fatalf("/metrics through the admin socket: %d %.200s", code, body)
	}

	// Requests through the admin host are marked (passkeys work there); the admin port ignores X-Forwarded-Host.
	req, _ := http.NewRequest("GET", "http://npme/api/v1/setup/status", nil)
	req.Host = "npme.example.test"
	req.Header.Set("X-Real-IP", "203.0.113.9")
	req.Header.Set("X-Forwarded-Host", "npme.example.test:8443")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"passkeys_available":true`) {
		t.Fatalf("setup status through the admin socket: %d %s", resp.StatusCode, b)
	}
	hdr := map[string]string{"X-Forwarded-Host": "npme.example.test:8443"}
	if code, body := r.do(t, "GET", "/api/v1/setup/status", "", hdr); code != 200 || !strings.Contains(body, `"passkeys_available":false`) {
		t.Fatalf("setup status on the admin port: %d %s", code, body)
	}
}

func TestAdminServesUI(t *testing.T) {
	r := start(t, testConfig(t.TempDir(), testKey))
	get := func(path string) *http.Response {
		resp, err := r.client.Get("https://" + r.addr + path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}
	resp := get("/hosts/x")
	if (resp.StatusCode != 200 && resp.StatusCode != 503) || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/") ||
		resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Errorf("UI path: %d %q %q", resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("X-Frame-Options"))
	}
	resp = get("/api/v1/system/version")
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") ||
		resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("version: %d %q %q", resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Referrer-Policy"))
	}
	resp = get("/api/v1/nope")
	if resp.StatusCode != 404 || resp.Header.Get("Content-Type") != "application/problem+json" {
		t.Errorf("unknown API path: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
}

func TestAppsModeChecks(t *testing.T) {
	dir := t.TempDir()
	secret := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("fake-master-key"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil { // the umask may have removed bits
			t.Fatal(err)
		}
		return p
	}
	closed, open := secret("key", 0o400), secret("key-open", 0o644)
	on := config.Config{Apps: true}
	drop := &privdrop.Result{UID: 10001, GID: 10001}
	all := uint64(1<<privdrop.CapChown | 1<<privdrop.CapKill | 1<<privdrop.CapSetGID | 1<<privdrop.CapSetUID)
	full := sandbox.Protections{FS: true, NoNewPrivs: true}
	for _, c := range []struct {
		name    string
		cfg     config.Config
		drop    *privdrop.Result
		eff     uint64
		secrets []string
		prot    sandbox.Protections
		ok      bool
		reason  string
	}{
		{"not enabled", config.Config{}, nil, 0, nil, full, false, ""},
		{"not dropped", on, nil, 0, nil, full, false, "--user 0:0"},
		{"capabilities missing", on, drop, 0xc0, nil, full, false, "--cap-add KILL"},
		{"secret readable by others", on, drop, all, []string{closed, open}, full, false, "chmod 400 " + open},
		{"no landlock (hard links are blocked by seccomp)", on, drop, all, nil, sandbox.Protections{NoNewPrivs: true}, true, ""},
		{"all fine", on, drop, all, []string{closed}, full, true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			ok, reason := appsAvailability(c.cfg, c.drop, c.eff, c.secrets, c.prot)
			if ok != c.ok || (c.reason == "" && reason != "") || !strings.Contains(reason, c.reason) {
				t.Errorf("got %v %q, want %v with %q", ok, reason, c.ok, c.reason)
			}
		})
	}

	t.Run("fixDataPerms", func(t *testing.T) {
		data := t.TempDir()
		for name, mode := range map[string]os.FileMode{"certs": 0o755, "sites": 0o755, "apps": 0o755} {
			if err := os.Mkdir(filepath.Join(data, name), mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(data, name), mode); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(data, "config.db"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(data, "config.db"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := fixDataPerms(data); err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]os.FileMode{".": 0o711, "config.db": 0o640, "certs": 0o750, "sites": 0o755, "apps": 0o711} {
			fi, err := os.Stat(filepath.Join(data, name))
			if err != nil {
				t.Fatal(err)
			}
			if got := fi.Mode().Perm(); got != want {
				t.Errorf("%s: mode %o, want %o", name, got, want)
			}
		}
	})
}

func TestProcHidepid(t *testing.T) {
	const other = "22 1 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw\n"
	for line, want := range map[string]bool{
		"609 600 0:65 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw,hidepid=2\n":         true,
		"609 600 0:65 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw,hidepid=invisible\n": true,
		"609 600 0:65 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n":                   false,
	} {
		if got := procHidepid([]byte(other + line)); got != want {
			t.Errorf("%q: got %v, want %v", line, got, want)
		}
	}
}
