package proxy_test

import (
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/blocknet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
)

// serveUnix answers HTTP on a unix socket at path until the test ends.
func serveUnix(t *testing.T, path string, h http.HandlerFunc) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
}

// TestCrowdSecRangeCaptchaAppSec runs the range file, the captcha rewrite and the AppSec auth_request through a real
// nginx: an AppSec 403 blocks, a captcha marker sends every request (also of an AppSec host) to the captcha socket
// with the original URI, and a range in the range file closes connections after a reload.
func TestCrowdSecRangeCaptchaAppSec(t *testing.T) {
	var nets *blocknet.File
	var appsecMethod, appsecIP atomic.Value
	n := startNginx(t, "", func(n *realNginx) {
		sock := filepath.Dir(n.ctl.Options.AdminSocket) // short: unix socket path limit
		run := n.ctl.Options.RunDir
		n.ctl.Options.BlockNetFile = filepath.Join(run, "blocks-net.conf")
		n.ctl.Options.CaptchaDir, n.ctl.Options.CaptchaSocket = filepath.Join(run, "blocks-captcha"), filepath.Join(sock, "c.sock")
		n.ctl.Options.AppSecSocket = filepath.Join(sock, "a.sock")
		if err := os.MkdirAll(n.ctl.Options.CaptchaDir, 0o700); err != nil {
			t.Fatal(err)
		}
		nets = blocknet.New(n.ctl.Options.BlockNetFile, n.ctl.Supervisor.Reload, nil)
		if err := nets.Load(); err != nil { // like the server: the file exists before nginx starts
			t.Fatal(err)
		}
		serveUnix(t, n.ctl.Options.CaptchaSocket, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "captcha "+r.Method+" "+r.URL.Path+" "+r.Header.Get("X-NPME-URI"))
		})
		serveUnix(t, n.ctl.Options.AppSecSocket, func(w http.ResponseWriter, r *http.Request) {
			appsecMethod.Store(r.Header.Get("X-NPME-Method"))
			appsecIP.Store(r.Header.Get("X-Real-IP"))
			if strings.HasPrefix(r.Header.Get("X-NPME-URI"), "/evil") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
		})
	})
	h := n.proxyHost(t, "appsec.example.test", "")
	h.CrowdSecAppSec = true
	n.createHost(t, h)
	n.createHost(t, n.proxyHost(t, "plain.example.test", ""))

	// AppSec: allowed requests reach the upstream, rejected ones get 403; a host without AppSec is not checked
	n.expectAnswer(t, "http", "appsec.example.test", "/ok", nil, answer{status: http.StatusOK, body: "upstream"})
	if m, ip := appsecMethod.Load(), appsecIP.Load(); m != "GET" || ip != "127.0.0.1" {
		t.Errorf("AppSec request: method %v, address %v; want GET and 127.0.0.1", m, ip)
	}
	n.expectAnswer(t, "http", "appsec.example.test", "/evil?x=1", nil, answer{status: http.StatusForbidden})
	n.expectAnswer(t, "http", "plain.example.test", "/evil", nil, answer{status: http.StatusOK, body: "upstream"})

	// captcha: a marker for the client address sends every request to the captcha socket, without reload
	marker := filepath.Join(n.ctl.Options.CaptchaDir, nginx.AddrNames(netip.MustParseAddr("127.0.0.1"))[0])
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	n.expectAnswer(t, "http", "plain.example.test", "/shop?a=1", nil, answer{status: http.StatusOK, body: "captcha GET /.npme-captcha /shop?a=1"})
	n.expectAnswer(t, "http", "appsec.example.test", "/evil", nil, answer{status: http.StatusOK, body: "captcha GET /.npme-captcha /evil"})
	// the internal location cannot be asked for directly
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if a := n.do(t, "http", "plain.example.test", "/.npme-captcha", nil); a.status != http.StatusNotFound {
		t.Errorf("direct /.npme-captcha: %d, want 404", a.status)
	}
	n.expectAnswer(t, "http", "plain.example.test", "/shop", nil, answer{status: http.StatusOK, body: "upstream"})

	// range blocks: a range that holds the client closes its connections after the batched write and reload
	nets.Set(blocknet.SourceScanner, []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	if err := nets.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := n.ctl.Supervisor.Reload(); err != nil {
		t.Fatal(err)
	}
	n.expectAnswer(t, "http", "plain.example.test", "/", nil, answer{status: 0})
	nets.Set(blocknet.SourceScanner, nil)
	if err := nets.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := n.ctl.Supervisor.Reload(); err != nil {
		t.Fatal(err)
	}
	n.expectAnswer(t, "http", "plain.example.test", "/", nil, answer{status: http.StatusOK, body: "upstream"})
}
