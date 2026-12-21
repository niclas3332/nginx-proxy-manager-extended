package proxy_test

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// TestHoneypotServing: a honeypot host passes nginx -t, serves ACME challenges from the webroot, closes every other
// connection without an answer (response close) and logs the request with its host ID.
func TestHoneypotServing(t *testing.T) {
	var accessLines <-chan []byte
	n := startNginx(t, "", func(n *realNginx) {
		n.ctl.Options.AccessLogSocket = filepath.Join(filepath.Dir(n.opts.AdminSocket), "access.sock")
		n.ctl.Options.BlockDir = t.TempDir()
		accessLines = readDatagrams(t, n.ctl.Options.AccessLogSocket)
	})
	challenge := filepath.Join(n.opts.ACMEWebroot, ".well-known", "acme-challenge")
	if err := os.MkdirAll(challenge, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(challenge, "x"), []byte("x.key-authorization"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := n.createHost(t, hosts.Host{Name: "trap", Kind: hosts.KindHoneypot, Enabled: true, Domains: []string{"trap.example.test"},
		Network: hosts.NetworkPolicy{Mode: "everyone"}})
	n.expectAnswer(t, "http", "trap.example.test", "/.well-known/acme-challenge/x", nil,
		answer{status: http.StatusOK, body: "x.key-authorization"})
	if a := n.do(t, "http", "trap.example.test", "/", nil); a.status != 0 {
		t.Fatalf("honeypot answered %d, want a closed connection", a.status)
	}
	for deadline := time.After(5 * time.Second); ; {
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
			if r.Path == "/" && r.Status == 444 {
				if r.HostID != h.ID {
					t.Fatalf("honeypot line host %q, want %q", r.HostID, h.ID)
				}
				return
			}
		case <-deadline:
			t.Fatal("no 444 access line of the honeypot within 5 s")
		}
	}
}
