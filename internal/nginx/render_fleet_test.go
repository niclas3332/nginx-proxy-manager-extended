package nginx

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// The admin host's network policy must not block /api/fleet/{pair,connect}: the deny map of an admin host with the
// fleet socket gets the $npme_fleet column; other hosts keep the plain map.
func TestRenderAdminNetworkExemptsFleet(t *testing.T) {
	admin := hosts.Host{
		ID: idA, Name: "admin", Kind: hosts.KindAdmin, Enabled: true, Domains: []string{"npme.example.com"},
		CertificateID: "cert-1", Network: hosts.NetworkPolicy{Mode: "local", Deny: "403"},
	}
	px := proxyHost(idB, "10.0.0.5")
	px.Network = hosts.NetworkPolicy{Mode: "local", Deny: "403"}
	st := hosts.State{Hosts: []hosts.Host{admin, px}, ReadyCerts: map[string]bool{"cert-1": true}}
	o := opts()
	o.AdminSocket = "/tmp/npme/admin.sock"
	o.FleetSocket = "/tmp/npme/fleet.sock"
	f := mustRender(t, st, o)
	conf := string(f["nginx.conf"])
	mustContain(t, "nginx.conf", conf,
		`map $uri $npme_fleet { ~^/api/fleet/(?:pair|connect)$ 1; default 0; }`,
		`map "$npme_net_0190ab12_0000_7000_8000_00000000000a$npme_acme$npme_fleet" $npme_deny_0190ab12_0000_7000_8000_00000000000a {`,
		`"000" 1;`,
		`map "$npme_net_0190ab12_0000_7000_8000_00000000000b$npme_acme" $npme_deny_0190ab12_0000_7000_8000_00000000000b {`)
	if strings.Contains(conf, "$npme_net_0190ab12_0000_7000_8000_00000000000b$npme_acme$npme_fleet") {
		t.Errorf("a proxy host must not exempt the fleet paths:\n%s", conf)
	}
	text := string(f["http/"+idA+".conf"])
	mustContain(t, "admin host", text, "if ($npme_deny_0190ab12_0000_7000_8000_00000000000a) {",
		"location ~ ^/api/fleet/(?:pair|connect)$ {", "auth_basic off;", "allow all;")

	// without the fleet socket nothing changes
	o.FleetSocket = ""
	conf = string(mustRender(t, st, o)["nginx.conf"])
	if strings.Contains(conf, "npme_fleet") {
		t.Errorf("fleet map without FleetSocket:\n%s", conf)
	}
}

// TestRenderedFleetExemptionPasses runs "nginx -t" on an admin host limited to the local network with the fleet
// socket (the deny map with the $npme_fleet column). It skips when nginx is not on PATH, unless NPME_TEST_NGINX=1.
func TestRenderedFleetExemptionPasses(t *testing.T) {
	bin, err := exec.LookPath("nginx")
	if err != nil {
		if os.Getenv("NPME_TEST_NGINX") == "1" {
			t.Fatalf("NPME_TEST_NGINX=1 but nginx is not on PATH: %v", err)
		}
		t.Skip("nginx is not on PATH (set NPME_TEST_NGINX=1 to require it)")
	}
	dir := t.TempDir()
	certDir := filepath.Join(dir, "certs", "cert-1")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "npme.example.com"}, DNSNames: []string{"npme.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}, &x509.Certificate{}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"fullchain.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"privkey.pem":   pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(filepath.Join(certDir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	o := Options{
		GenDir: filepath.Join(dir, "gen"), RunDir: filepath.Join(dir, "run"), HTTPPort: 8080, HTTPSPort: 8443,
		CertsDir: filepath.Join(dir, "certs"), ACMEWebroot: filepath.Join(dir, "acme"), AdminSocket: filepath.Join(dir, "run", "admin.sock"),
		FleetSocket: filepath.Join(dir, "run", "fleet", "fleet.sock"),
	}
	admin := hosts.Host{
		ID: idA, Name: "admin", Kind: hosts.KindAdmin, Enabled: true, Domains: []string{"npme.example.com"},
		CertificateID: "cert-1", Network: hosts.NetworkPolicy{Mode: "local", Deny: "close"},
	}
	files, err := Render(hosts.State{Hosts: []hosts.Host{admin}, ReadyCerts: map[string]bool{"cert-1": true}}, o)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		path := filepath.Join(o.GenDir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tester := &ExecTester{Bin: bin, RunDir: o.RunDir}
	if err := tester.Test(context.Background(), filepath.Join(o.GenDir, "nginx.conf")); err != nil {
		t.Fatalf("nginx -t: %v", err)
	}
}

// Uploads through the fleet proxy get locations with exactly the body of the local upload locations (body size,
// no request buffering, read timeout, headers, ClearAuth), matching only the literal proxy form.
func TestRenderAdminProxiedUploads(t *testing.T) {
	admin := hosts.Host{
		ID: idA, Name: "admin", Kind: hosts.KindAdmin, Enabled: true, Domains: []string{"npme.example.com"}, CertificateID: "cert-1",
		Network: hosts.NetworkPolicy{Mode: "everyone"},
	}
	st := hosts.State{Hosts: []hosts.Host{admin}, ReadyCerts: map[string]bool{"cert-1": true}}
	o := opts()
	o.AdminSocket = "/tmp/npme/admin.sock"
	o.FleetSocket = "/tmp/npme/fleet.sock"
	text := string(mustRender(t, st, o)["http/"+idA+".conf"])
	block := func(head string) string {
		t.Helper()
		_, rest, ok := strings.Cut(text, "\n    "+head+"\n")
		if !ok {
			t.Fatalf("no %q in:\n%s", head, text)
		}
		body, _, _ := strings.Cut(rest, "\n    }\n")
		return body
	}
	pairs := [][2]string{
		{"location ~ ^/api/v1/(?:import/npm/upload|sites/[^/]+/versions|site-uploads|apps/[^/]+/versions|app-uploads)$ {",
			"location ~ ^/api/v1/fleet/instances/[^/]+/api/v1/(?:import/npm/upload|sites/[^/]+/versions|site-uploads|apps/[^/]+/versions|app-uploads)$ {"},
		{"location = /api/v1/backups/upload {", "location ~ ^/api/v1/fleet/instances/[^/]+/api/v1/backups/upload$ {"},
	}
	for _, p := range pairs {
		local, proxied := block(p[0]), block(p[1])
		if local != proxied {
			t.Errorf("%s differs from the local upload location:\n%s\n--- local:\n%s", p[1], proxied, local)
		}
	}
	mustContain(t, "admin host", block(pairs[0][1]), "client_max_body_size 256m;", "proxy_request_buffering off;", "proxy_read_timeout 600s;")
	mustContain(t, "admin host", block(pairs[1][1]), "client_max_body_size 8g;", "proxy_request_buffering off;", "proxy_read_timeout 3600s;")

	// without the fleet socket there is no proxied upload location
	o.FleetSocket = ""
	if text := string(mustRender(t, st, o)["http/"+idA+".conf"]); strings.Contains(text, "fleet/instances") {
		t.Errorf("proxied upload location without FleetSocket:\n%s", text)
	}
}
