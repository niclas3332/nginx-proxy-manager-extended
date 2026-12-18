package nginx

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/blocknet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// crowdsecState has a proxy, a site, a Node and a PHP app host with CrowdSec AppSec (all with a deploy endpoint, the
// proxy also with an access list that needs every rule), a proxy without AppSec and the admin host.
func crowdsecState() hosts.State {
	const nodeID, phpID = "0190ab12-0000-7000-8000-0000000000a1", "0190ab12-0000-7000-8000-0000000000a2"
	proxy := proxyHost(idA, "10.0.0.5")
	proxy.CertificateID, proxy.DeployEndpoint, proxy.CrowdSecAppSec, proxy.AccessListID = "cert-1", true, true, "acl-all"
	proxy.TLS = hosts.TLSOptions{ForceHTTPS: true, HTTP2: true}
	plain := proxyHost(idB, "10.0.0.6")
	plain.Domains = []string{"plain.example.com"}
	site := proxyHost("0190ab12-0000-7000-8000-00000000000f", "")
	site.Kind, site.Proxy, site.Domains, site.CertificateID = hosts.KindSite, nil, []string{"site.example.com"}, "cert-1"
	site.Site, site.DeployEndpoint, site.CrowdSecAppSec = &hosts.SiteConfig{SiteID: "0190ab12-0000-7000-8000-000000000051", SPA: true}, true, true
	node := proxyHost("0190ab12-0000-7000-8000-000000000010", "")
	node.Kind, node.Proxy, node.Domains, node.CertificateID = hosts.KindApp, nil, []string{"node.example.com"}, "cert-1"
	node.App, node.DeployEndpoint, node.CrowdSecAppSec = &hosts.AppConfig{AppID: nodeID, Websockets: true}, true, true
	php := proxyHost("0190ab12-0000-7000-8000-000000000011", "")
	php.Kind, php.Proxy, php.Domains, php.CertificateID = hosts.KindApp, nil, []string{"php.example.com"}, "cert-1"
	php.App, php.CrowdSecAppSec = &hosts.AppConfig{AppID: phpID}, true
	admin := proxyHost("0190ab12-0000-7000-8000-00000000000d", "")
	admin.Kind, admin.Proxy, admin.Domains, admin.CertificateID = hosts.KindAdmin, nil, []string{"npme.example.com"}, "cert-1"
	return hosts.State{
		Hosts: []hosts.Host{proxy, plain, site, node, php, admin},
		AccessLists: []hosts.AccessList{{ID: "acl-all", Name: "all", Satisfy: "all",
			Users: []hosts.BasicUser{{Username: "u", PasswordHash: "$2a$05$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"}},
			Rules: []hosts.IPRule{{Action: "allow", CIDR: "10.0.0.0/8"}}}},
		Apps: map[string]hosts.AppTarget{
			nodeID: {Port: 20001, Runtime: "node", VersionID: "0190ab12-0000-7000-8000-0000000000f1"},
			phpID:  {Port: 20002, Runtime: "php", VersionID: "0190ab12-0000-7000-8000-0000000000f2", DocumentRoot: "public", UploadMaxMB: 32},
		},
		ReadyCerts: map[string]bool{"cert-1": true},
	}
}

func crowdsecOptions(o Options, run string) Options {
	o.BlockDir, o.CrowdSecBlockDir = filepath.Join(run, "blocks"), filepath.Join(run, "blocks-cs")
	o.BlockNetFile = filepath.Join(run, "blocks-net.conf")
	o.CaptchaDir, o.CaptchaSocket = filepath.Join(run, "blocks-captcha"), filepath.Join(run, "captcha", "captcha.sock")
	o.AppSecSocket = filepath.Join(run, "appsec", "appsec.sock")
	o.DeploySocket = filepath.Join(run, "deploy", "deploy.sock")
	o.AdminSocket, o.SitesDir = filepath.Join(run, "admin.sock"), "/data/sites"
	o.AppsDir, o.AppMarkerDir = "/data/apps", filepath.Join(run, "apps")
	return o
}

// The range check, the captcha rewrite and the AppSec auth_request land where they belong: never on the admin host,
// captcha and AppSec only on proxy, site and app hosts, and the ACME, deploy and captcha locations skip AppSec.
func TestRenderCrowdSecParts(t *testing.T) {
	o := crowdsecOptions(opts(), "/tmp/npme")
	f := mustRender(t, crowdsecState(), o)
	mustContain(t, "nginx.conf", string(f["nginx.conf"]), "include /tmp/npme/blocks-net.conf;", "if ($npme_block_net) {")

	proxy := string(f["http/"+idA+".conf"])
	mustContain(t, "proxy", proxy, "if ($npme_block_net) {", "if (-f /tmp/npme/blocks-captcha/$remote_addr) {",
		"rewrite ^ /.npme-captcha last;", "auth_request /.npme-appsec;", "location = /.npme-appsec {",
		"proxy_pass http://unix:/tmp/npme/appsec/appsec.sock:;", "location = /.npme-captcha {",
		"proxy_pass http://unix:/tmp/npme/captcha/captcha.sock:;", "satisfy all;")
	// ACME, the deploy location, the git hook location, the AppSec and the captcha location: auth_request off
	if n := strings.Count(proxy, "auth_request off;"); n != 5 {
		t.Errorf("proxy: %d times auth_request off, want 5:\n%s", n, proxy)
	}
	plain := string(f["http/"+idB+".conf"])
	mustContain(t, "plain", plain, "if ($npme_block_net) {", "rewrite ^ /.npme-captcha last;")
	if strings.Contains(plain, "auth_request") || strings.Contains(plain, ".npme-appsec") {
		t.Errorf("a host without AppSec has an AppSec check:\n%s", plain)
	}
	for _, id := range []string{"0190ab12-0000-7000-8000-00000000000f", "0190ab12-0000-7000-8000-000000000010", "0190ab12-0000-7000-8000-000000000011"} {
		mustContain(t, id, string(f["http/"+id+".conf"]), "auth_request /.npme-appsec;", "rewrite ^ /.npme-captcha last;", "if ($npme_block_net) {")
	}
	admin := string(f["http/0190ab12-0000-7000-8000-00000000000d.conf"])
	for _, s := range []string{"npme_block_net", "npme-captcha", "auth_request"} {
		if strings.Contains(admin, s) {
			t.Errorf("the admin host contains %q:\n%s", s, admin)
		}
	}

	// AppSec with an access list that any rule satisfies is refused (an allowed AppSec check would grant access)
	st := crowdsecState()
	st.AccessLists[0].Satisfy = "any"
	var verr *hosts.ValidationError
	if _, err := Render(st, o); !errors.As(err, &verr) || verr.Field != "crowdsec_appsec" {
		t.Fatalf("AppSec with satisfy any: %v, want a validation error on crowdsec_appsec", err)
	}
	// without the options nothing is rendered
	plainOpts := opts()
	plainOpts.DeploySocket, plainOpts.AppSecSocket, plainOpts.SitesDir = "/tmp/npme/deploy/deploy.sock", "/tmp/npme/appsec/appsec.sock", "/data/sites"
	plainOpts.AdminSocket, plainOpts.AppsDir, plainOpts.AppMarkerDir = "/tmp/npme/admin.sock", "/data/apps", "/tmp/npme/apps"
	g := all(mustRender(t, crowdsecState(), plainOpts))
	if strings.Contains(g, "npme_block_net") || strings.Contains(g, "npme-captcha") {
		t.Errorf("range or captcha check without the options:\n%s", g)
	}
}

// TestRenderedCrowdSecConfigPasses runs "nginx -t" on a config with the range file (IPv4 and IPv6 ranges written by
// blocknet), the captcha rewrite and AppSec on every host kind that takes it. It skips when nginx is not on PATH,
// unless NPME_TEST_NGINX=1.
func TestRenderedCrowdSecConfigPasses(t *testing.T) {
	bin, err := exec.LookPath("nginx")
	if err != nil {
		if os.Getenv("NPME_TEST_NGINX") == "1" {
			t.Fatalf("NPME_TEST_NGINX=1 but nginx is not on PATH: %v", err)
		}
		t.Skip("nginx is not on PATH (set NPME_TEST_NGINX=1 to require it)")
	}
	dir := t.TempDir()
	writeTestCert(t, filepath.Join(dir, "certs", "cert-1"))
	o := crowdsecOptions(Options{GenDir: filepath.Join(dir, "gen"), RunDir: filepath.Join(dir, "run"), HTTPPort: 8080,
		HTTPSPort: 8443, IPv6: true, CertsDir: filepath.Join(dir, "certs"), ACMEWebroot: filepath.Join(dir, "acme")}, filepath.Join(dir, "run"))
	o.SitesDir, o.AppsDir = filepath.Join(dir, "sites"), filepath.Join(dir, "apps")

	nets := blocknet.New(o.BlockNetFile, nil, nil)
	if err := nets.Load(); err != nil {
		t.Fatal(err)
	}
	nets.Set(blocknet.SourceScanner, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:1::/64")})
	nets.Set(blocknet.SourceCrowdSec, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("198.51.100.0/24")})
	if err := nets.Flush(); err != nil {
		t.Fatal(err)
	}

	files, err := Render(crowdsecState(), o)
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

// writeTestCert writes a self-signed fullchain.pem and privkey.pem into dir.
func writeTestCert(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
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
	for name, b := range map[string]*pem.Block{"fullchain.pem": {Type: "CERTIFICATE", Bytes: der}, "privkey.pem": {Type: "EC PRIVATE KEY", Bytes: keyDER}} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
