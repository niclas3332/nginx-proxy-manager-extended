package proxy_test

import (
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/crowdsec"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
)

// The access log field blk names an AppSec refusal (the socket's X-NPME-AppSec header) and the captcha page.
func TestThreatClassesInAccessLog(t *testing.T) {
	var accessLines <-chan []byte
	n := startNginx(t, "", func(n *realNginx) {
		sock := filepath.Dir(n.ctl.Options.AdminSocket) // short: unix socket path limit
		run := n.ctl.Options.RunDir
		n.ctl.Options.AccessLogSocket = filepath.Join(sock, "access.sock")
		n.ctl.Options.CaptchaDir, n.ctl.Options.CaptchaSocket = filepath.Join(run, "blocks-captcha"), filepath.Join(sock, "c.sock")
		n.ctl.Options.AppSecSocket = filepath.Join(sock, "a.sock")
		if err := os.MkdirAll(n.ctl.Options.CaptchaDir, 0o700); err != nil {
			t.Fatal(err)
		}
		accessLines = readDatagrams(t, n.ctl.Options.AccessLogSocket)
		serveUnix(t, n.ctl.Options.CaptchaSocket, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("captcha")) })
		serveUnix(t, n.ctl.Options.AppSecSocket, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.Header.Get("X-NPME-URI"), "/evil") {
				w.Header().Set(crowdsec.AppSecHeader, "appsec")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
		})
	})
	h := n.proxyHost(t, "appsec.example.test", "")
	h.CrowdSecAppSec = true
	n.createHost(t, h)
	waitLine := func(want string) string {
		t.Helper()
		for deadline := time.After(5 * time.Second); ; {
			select {
			case b := <-accessLines:
				if strings.Contains(string(b), want) {
					return string(b)
				}
			case <-deadline:
				t.Fatalf("no access log line with %s within 5 s", want)
			}
		}
	}
	n.expectAnswer(t, "http", "appsec.example.test", "/ok", nil, answer{status: http.StatusOK, body: "upstream"})
	if l := waitLine(`"uri":"/ok"`); !strings.Contains(l, `"blk":""`) {
		t.Fatalf("an allowed AppSec request has a block class: %s", l)
	}
	n.expectAnswer(t, "http", "appsec.example.test", "/evil", nil, answer{status: http.StatusForbidden})
	waitLine(`"blk":"appsec"`)

	marker := filepath.Join(n.ctl.Options.CaptchaDir, nginx.AddrNames(netip.MustParseAddr("127.0.0.1"))[0])
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	n.expectAnswer(t, "http", "appsec.example.test", "/shop", nil, answer{status: http.StatusOK, body: "captcha"})
	waitLine(`"blk":"captcha"`)
}
