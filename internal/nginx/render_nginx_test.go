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

// TestRenderedTLSConfigPasses runs "nginx -t" on a rendered config with TLS hosts (and the admin, status, site, app and
// preview hosts), the access and error log sockets set to paths that do not exist yet and the block check on. It skips
// when nginx is not on PATH, unless NPME_TEST_NGINX=1 (then it fails).
func TestRenderedTLSConfigPasses(t *testing.T) {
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
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "app.example.com"}, DNSNames: []string{"app.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}, &x509.Certificate{}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writePEM := func(name, typ string, b []byte) {
		if err := os.WriteFile(filepath.Join(certDir, name), pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writePEM("fullchain.pem", "CERTIFICATE", der)
	writePEM("privkey.pem", "EC PRIVATE KEY", keyDER)

	o := Options{
		GenDir: filepath.Join(dir, "gen"), RunDir: filepath.Join(dir, "run"), HTTPPort: 8080, HTTPSPort: 8443, IPv6: true,
		CertsDir: filepath.Join(dir, "certs"), ACMEWebroot: filepath.Join(dir, "acme"), AdminSocket: filepath.Join(dir, "run", "admin.sock"),
		StatusSocket: filepath.Join(dir, "run", "status", "status.sock"), AccessLogSocket: filepath.Join(dir, "run", "log", "access.sock"), // does not exist
		ErrorLogSocket: filepath.Join(dir, "run", "log", "error.sock"), BlockDir: filepath.Join(dir, "run", "blocks"),
		SitesDir: filepath.Join(dir, "sites"), DeploySocket: filepath.Join(dir, "run", "deploy", "deploy.sock"),
		AppsDir: filepath.Join(dir, "apps"), AppMarkerDir: filepath.Join(dir, "run", "apps"), CrowdSecBlockDir: filepath.Join(dir, "run", "blocks-cs"),
	}
	if o.HTTP3, err = HasHTTP3(context.Background(), bin); err != nil { // quic listens and the Alt-Svc maps
		t.Fatal(err)
	}
	t.Logf("HTTP/3 module: %v", o.HTTP3)
	if stub, err := HasStubStatus(context.Background(), bin); err != nil { // the status server of the System page
		t.Fatal(err)
	} else if stub {
		o.StubStatusSocket = StubStatusSocket(o.RunDir)
	}
	if _, err := os.Stat("/usr/lib/nginx/modules/ngx_stream_module.so"); err == nil { // checks the stream error_log line too
		o.StreamModule = "/usr/lib/nginx/modules/ngx_stream_module.so"
	}
	proxy := proxyHost(idA, "10.0.0.5")
	proxy.CertificateID = "cert-1"
	proxy.TLS = hosts.TLSOptions{ForceHTTPS: true, HTTP2: true, HSTS: true, HSTSSubdomains: true}
	proxy.Network = hosts.NetworkPolicy{Mode: "local", Deny: "404"}
	// caching renders "^~ /api" next to the "^~ /api/hooks/git/" block of the deploy endpoint
	proxy.Proxy.Caching, proxy.Proxy.Locations, proxy.DeployEndpoint = true, []hosts.Location{{Path: "/api"}}, true
	redirect := proxyHost(idB, "")
	redirect.Kind, redirect.Proxy, redirect.Domains = hosts.KindRedirect, nil, []string{"old.example.com"}
	redirect.Redirect = &hosts.RedirectConfig{Scheme: "auto", Domain: "example.org", Code: 301}
	redirect.CertificateID = "cert-1"
	redirect.TLS = hosts.TLSOptions{ForceHTTPS: true}
	dead := proxyHost("0190ab12-0000-7000-8000-00000000000c", "")
	dead.Kind, dead.Proxy, dead.Domains = hosts.KindDead, nil, []string{"dead.example.com", strings.Repeat("a", 63) + "." + strings.Repeat("b", 24) + ".example.com"} // 100 characters
	dead.CertificateID = "cert-1"
	dead.TLS = hosts.TLSOptions{HTTP2: true}
	admin := proxyHost("0190ab12-0000-7000-8000-00000000000d", "")
	admin.Kind, admin.Proxy, admin.Domains, admin.CertificateID = hosts.KindAdmin, nil, []string{"npme.example.com"}, "cert-1"
	status := proxyHost("0190ab12-0000-7000-8000-00000000000e", "")
	status.Kind, status.Proxy, status.Domains, status.CertificateID = hosts.KindStatus, nil, []string{"status.example.com"}, "cert-1"
	status.TLS = hosts.TLSOptions{ForceHTTPS: true, HTTP2: true}
	site := proxyHost("0190ab12-0000-7000-8000-00000000000f", "")
	site.Kind, site.Proxy, site.Domains, site.CertificateID = hosts.KindSite, nil, []string{"site.example.com"}, "cert-1"
	site.Site = &hosts.SiteConfig{SiteID: "0190ab12-0000-7000-8000-000000000051", SPA: true, CacheAssets: true}
	site.TLS, site.DeployEndpoint = hosts.TLSOptions{ForceHTTPS: true, HTTP2: true, HSTS: true}, true
	const nodeID, phpID = "0190ab12-0000-7000-8000-0000000000a1", "0190ab12-0000-7000-8000-0000000000a2"
	node := proxyHost("0190ab12-0000-7000-8000-000000000010", "")
	node.Kind, node.Proxy, node.Domains, node.CertificateID = hosts.KindApp, nil, []string{"node.example.com"}, "cert-1"
	node.App, node.DeployEndpoint = &hosts.AppConfig{AppID: nodeID, Websockets: true}, true
	node.AccessListID = "acl-1"
	php := proxyHost("0190ab12-0000-7000-8000-000000000011", "")
	php.Kind, php.Proxy, php.Domains, php.CertificateID = hosts.KindApp, nil, []string{"php.example.com"}, "cert-1"
	php.App, php.TLS, php.Snippet = &hosts.AppConfig{AppID: phpID}, hosts.TLSOptions{ForceHTTPS: true, HSTS: true}, `add_header X-Test 1;`
	php.AccessListID = "acl-1"
	// preview hosts: one per target, each with its own label map (the maps share the capture name)
	sitePv := proxyHost("0190ab12-0000-7000-8000-000000000012", "")
	sitePv.Kind, sitePv.Proxy, sitePv.Domains, sitePv.CertificateID = hosts.KindSite, nil, []string{"*.preview.example.com"}, "cert-1"
	sitePv.Site, sitePv.Network = &hosts.SiteConfig{SiteID: site.Site.SiteID, CacheAssets: true, Previews: true}, hosts.NetworkPolicy{Mode: "local", Deny: "403"}
	nodePv := proxyHost("0190ab12-0000-7000-8000-000000000013", "")
	nodePv.Kind, nodePv.Proxy, nodePv.Domains = hosts.KindApp, nil, []string{"*.node-preview.example.com"}
	nodePv.App = &hosts.AppConfig{AppID: nodeID, Websockets: true, Previews: true}
	phpPv := proxyHost("0190ab12-0000-7000-8000-000000000014", "")
	phpPv.Kind, phpPv.Proxy, phpPv.Domains, phpPv.CertificateID = hosts.KindApp, nil, []string{"*.php-preview.example.com"}, "cert-1"
	phpPv.App, phpPv.AccessListID = &hosts.AppConfig{AppID: phpID, Previews: true}, "acl-1"
	// strict security headers next to HSTS, the snippet's add_header and the proxy's locations
	proxyStrict := proxyHost("0190ab12-0000-7000-8000-000000000015", "10.0.0.6")
	proxyStrict.Domains, proxyStrict.CertificateID, proxyStrict.SecurityHeaders = []string{"strict.example.com"}, "cert-1", "strict"
	proxyStrict.TLS, proxyStrict.Proxy.Caching, proxyStrict.Proxy.Locations = hosts.TLSOptions{HSTS: true}, true, []hosts.Location{{Path: "/api"}}
	siteStrict := proxyHost("0190ab12-0000-7000-8000-000000000016", "")
	siteStrict.Kind, siteStrict.Proxy, siteStrict.Domains, siteStrict.CertificateID = hosts.KindSite, nil, []string{"site-strict.example.com"}, "cert-1"
	siteStrict.Site, siteStrict.SecurityHeaders = &hosts.SiteConfig{SiteID: site.Site.SiteID, CacheAssets: true}, "strict"
	siteStrict.TLS, siteStrict.Snippet = hosts.TLSOptions{HSTS: true}, `add_header X-Test 1;`
	previews := []hosts.AppPreview{{Slug: "feat", Port: 20011, VersionID: "0190ab12-0000-7000-8000-0000000000f3"}, {Slug: "fix-a", Port: 20012, VersionID: "0190ab12-0000-7000-8000-0000000000f4"}}
	st := hosts.State{
		Hosts: []hosts.Host{proxy, redirect, dead, admin, status, site, node, php, sitePv, nodePv, phpPv, proxyStrict, siteStrict},
		AccessLists: []hosts.AccessList{{ID: "acl-1", Name: "acl", Satisfy: "any",
			Users: []hosts.BasicUser{{Username: "u", PasswordHash: "$2a$05$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"}}, Rules: []hosts.IPRule{{Action: "allow", CIDR: "10.0.0.0/8"}}}},
		Apps: map[string]hosts.AppTarget{
			nodeID: {Port: 20001, Runtime: "node", VersionID: "0190ab12-0000-7000-8000-0000000000f1", Previews: previews},
			phpID:  {Port: 20002, Runtime: "php", VersionID: "0190ab12-0000-7000-8000-0000000000f2", DocumentRoot: "public", UploadMaxMB: 32, Previews: previews},
		},
		Profiles:   []hosts.ProxyProfile{{ID: "p1", Name: "p1", Kind: "custom", Header: "X-Forwarded-For", CIDRs: []string{"10.1.0.0/16", "fd00::/8"}, Enabled: true}},
		ReadyCerts: map[string]bool{"cert-1": true},
	}
	files, err := Render(st, o)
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

// TestRenderedLimitsConfigPasses runs "nginx -t" on a config with every DoS limit in use: the shared rate, an own rate,
// the total, connections per address and the upstream concurrency (proxy and Node/PHP app hosts), with the exempt file.
func TestRenderedLimitsConfigPasses(t *testing.T) {
	bin, err := exec.LookPath("nginx")
	if err != nil {
		if os.Getenv("NPME_TEST_NGINX") == "1" {
			t.Fatalf("NPME_TEST_NGINX=1 but nginx is not on PATH: %v", err)
		}
		t.Skip("nginx is not on PATH (set NPME_TEST_NGINX=1 to require it)")
	}
	dir := t.TempDir()
	o := Options{
		GenDir: filepath.Join(dir, "gen"), RunDir: filepath.Join(dir, "run"), HTTPPort: 8080, HTTPSPort: 8443,
		CertsDir: filepath.Join(dir, "certs"), ACMEWebroot: filepath.Join(dir, "acme"), SitesDir: filepath.Join(dir, "sites"),
		AppsDir: filepath.Join(dir, "apps"), AppMarkerDir: filepath.Join(dir, "run", "apps"),
		DeploySocket: filepath.Join(dir, "run", "deploy.sock"), RateExemptFile: filepath.Join(dir, "run", "ratelimit-exempt.conf"),
	}
	if err := os.MkdirAll(o.RunDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(o.RateExemptFile, []byte("geo $npme_rl_exempt {\n    default 0;\n    127.0.0.0/8 1;\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	px := proxyHost(idA, "10.0.0.5")
	px.Proxy.Caching, px.Proxy.Locations = true, []hosts.Location{{Path: "/api"}}
	px.Limits = hosts.HostLimits{Rate: hosts.LimitSetting{Mode: hosts.LimitOwn, Value: 5, Burst: 10},
		ConnPerAddress: hosts.LimitSetting{Mode: hosts.LimitOwn, Value: 20}}
	site := proxyHost(idB, "")
	site.Kind, site.Proxy, site.Domains = hosts.KindSite, nil, []string{"site.example.com"}
	site.Site, site.Limits.Rate = &hosts.SiteConfig{SiteID: "0190ab12-0000-7000-8000-000000000051"}, hosts.LimitSetting{Mode: hosts.LimitOff}
	const nodeID, phpID = "0190ab12-0000-7000-8000-0000000000a1", "0190ab12-0000-7000-8000-0000000000a2"
	node := proxyHost("0190ab12-0000-7000-8000-000000000010", "")
	node.Kind, node.Proxy, node.Domains, node.App = hosts.KindApp, nil, []string{"node.example.com"}, &hosts.AppConfig{AppID: nodeID}
	php := proxyHost("0190ab12-0000-7000-8000-000000000011", "")
	php.Kind, php.Proxy, php.Domains, php.App = hosts.KindApp, nil, []string{"php.example.com"}, &hosts.AppConfig{AppID: phpID}
	php.Limits.Rate = hosts.LimitSetting{Mode: hosts.LimitOwn, Value: 7} // burst 0: nginx refuses "burst=0"
	st := hosts.State{
		Hosts: []hosts.Host{px, site, node, php},
		Apps: map[string]hosts.AppTarget{
			nodeID: {Port: 20001, Runtime: "node", VersionID: "0190ab12-0000-7000-8000-0000000000f1"},
			phpID:  {Port: 20002, Runtime: "php", VersionID: "0190ab12-0000-7000-8000-0000000000f2", UploadMaxMB: 32},
		},
		Limits: Limits{Enabled: true, Rate: 50, Burst: 1000, UpstreamConcurrency: 20, ConnPerAddress: 100, Total: true, TotalRate: 200, TotalBurst: 2000},
	}
	files, err := Render(st, o)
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
	if err := (&ExecTester{Bin: bin, RunDir: o.RunDir}).Test(context.Background(), filepath.Join(o.GenDir, "nginx.conf")); err != nil {
		t.Fatalf("nginx -t: %v", err)
	}
}
