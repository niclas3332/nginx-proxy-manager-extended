package proxy_test

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uablock"
)

// Review Focus 2: a blocked user agent gets 444 on a proxy host and on the plain-HTTP default server, never on an ACME
// challenge, the deploy endpoint or the admin host; the access log names the block source and the pattern.
func TestUserAgentBlocks(t *testing.T) {
	ctx := context.Background()
	var accessLines <-chan []byte
	n := startNginx(t, "", func(n *realNginx) {
		dir := filepath.Dir(n.opts.AdminSocket) // short: unix socket path limit
		n.ctl.Options.AccessLogSocket = filepath.Join(dir, "access.sock")
		n.ctl.Options.BlockDir = t.TempDir()
		n.ctl.Options.DeploySocket = filepath.Join(dir, "deploy.sock")
		n.ctl.Options.UABlockFile = filepath.Join(n.ctl.Options.RunDir, "blocks-ua.conf")
		f := uablock.New(n.ctl.Options.UABlockFile, nil, nil)
		f.Set([]string{"l9scan"})
		if err := f.Load(); err != nil { // like the server: the file exists before nginx starts
			t.Fatal(err)
		}
		accessLines = readDatagrams(t, n.ctl.Options.AccessLogSocket)
	})
	// a certificate without PEM: the host renders HTTP-only with the deploy location (403 over plain HTTP)
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	cert := certs.Certificate{Name: "c", Source: certs.SourceACME, Domains: []string{"ua.example.test"}, Challenge: "http", KeyType: "ec256", Status: "pending"}
	if err := certs.NewRepo(n.store, box, time.Now).CreateCertificate(ctx, n.store.DB, &cert); err != nil {
		t.Fatal(err)
	}
	h := n.proxyHost(t, "ua.example.test", "")
	h.CertificateID, h.DeployEndpoint = cert.ID, true
	n.createHost(t, h)
	// the admin host with a certificate without PEM: HTTP-only, it answers 503 (no admin socket behind it)
	adminCert := certs.Certificate{Name: "a", Source: certs.SourceACME, Domains: []string{"admin.example.test"}, Challenge: "http", KeyType: "ec256", Status: "pending"}
	if err := certs.NewRepo(n.store, box, time.Now).CreateCertificate(ctx, n.store.DB, &adminCert); err != nil {
		t.Fatal(err)
	}
	n.createHost(t, hosts.Host{Name: "admin", Kind: hosts.KindAdmin, Enabled: true, Domains: []string{"admin.example.test"},
		CertificateID: adminCert.ID, Network: hosts.NetworkPolicy{Mode: "everyone"}})

	bad := map[string]string{"User-Agent": "Mozilla l9scan"}
	n.expectAnswer(t, "http", "ua.example.test", "/x", bad, answer{status: 0})
	n.expectAnswer(t, "http", "unknown.example.test", "/x", bad, answer{status: 0})
	n.expectAnswer(t, "http", "ua.example.test", "/x", map[string]string{"User-Agent": "Mozilla"}, answer{status: http.StatusOK, body: "upstream"})
	n.expectAnswer(t, "http", "ua.example.test", "/.well-known/acme-challenge/abc", bad, answer{status: http.StatusNotFound})
	n.expectAnswer(t, "http", "admin.example.test", "/x", bad, answer{status: http.StatusServiceUnavailable})
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/api/deploy", n.port), strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "ua.example.test"
	req.Header.Set("User-Agent", "Mozilla l9scan")
	resp, err := n.client.Do(req)
	if err != nil {
		t.Fatalf("POST /api/deploy with a blocked user agent: %v (want 403, not a closed connection)", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /api/deploy with a blocked user agent: %d, want 403", resp.StatusCode)
	}

	// the access log names the block source: ua with the pattern, scanner for a marker file
	waitLine := func(want string) {
		t.Helper()
		for deadline := time.After(5 * time.Second); ; {
			select {
			case b := <-accessLines:
				if strings.Contains(string(b), want) {
					return
				}
			case <-deadline:
				t.Fatalf("no access log line with %s within 5 s", want)
			}
		}
	}
	waitLine(`"blk":"ua","uab":"l9scan"`)
	marker := filepath.Join(n.ctl.Options.BlockDir, nginx.AddrNames(netip.MustParseAddr("127.0.0.1"))[0])
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if a := n.do(t, "http", "ua.example.test", "/", nil); a.status != 0 {
		t.Fatalf("request with a scanner marker: status %d, want no response", a.status)
	}
	waitLine(`"blk":"scanner","uab":""`)
}
