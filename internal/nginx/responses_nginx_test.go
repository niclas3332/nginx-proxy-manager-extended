package nginx

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// TestResponsesRealNginx starts a real nginx with a rendered config and checks the answers to a blocked address and to
// limited requests: close (no answer), a status with the built-in page, a static site with its status (the requested
// file, else index.html, never a dotfile, also for POST), the 429 page with Retry-After and a site with 503. The
// access log shows the answered status and the block check (blk) of every request, also after the internal redirect
// of a site page; a blocked address is never rate limited. Skips without nginx unless NPME_TEST_NGINX=1.
func TestResponsesRealNginx(t *testing.T) {
	bin, err := exec.LookPath("nginx")
	if err != nil {
		if os.Getenv("NPME_TEST_NGINX") == "1" {
			t.Fatalf("NPME_TEST_NGINX=1 but nginx is not on PATH: %v", err)
		}
		t.Skip("nginx is not on PATH (set NPME_TEST_NGINX=1 to require it)")
	}
	dir, err := os.MkdirTemp("", "npmebr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	freePort := func() int {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
	o := Options{
		GenDir: filepath.Join(dir, "gen"), RunDir: filepath.Join(dir, "run"), HTTPPort: freePort(), HTTPSPort: freePort(),
		CertsDir: filepath.Join(dir, "certs"), ACMEWebroot: filepath.Join(dir, "acme"), SitesDir: filepath.Join(dir, "sites"),
		BlockDir: filepath.Join(dir, "run", "blocks"),
	}
	const siteID = "0190ab12-0000-7000-8000-000000000051"
	ver := filepath.Join(o.SitesDir, siteID, "versions", "v1")
	for _, d := range []string{filepath.Join(o.RunDir, "nginx"), o.BlockDir, filepath.Join(ver, "css")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"index.html": "<p>the response site</p>", "css/app.css": "p{color:red}", ".secret": "secret"} {
		if err := os.WriteFile(filepath.Join(ver, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("versions/v1", filepath.Join(o.SitesDir, siteID, "current")); err != nil {
		t.Fatal(err)
	}

	host := func(id, domain string, kind hosts.Kind) hosts.Host {
		h := hosts.Host{ID: id, Name: domain, Kind: kind, Enabled: true, Domains: []string{domain}, Network: hosts.NetworkPolicy{Mode: "everyone", Deny: "403"}}
		if kind == hosts.KindSite {
			h.Site = &hosts.SiteConfig{SiteID: siteID}
		}
		return h
	}
	page := host("0190ab12-0000-7000-8000-0000000000b1", "page.test", hosts.KindDead)
	page.BlockResponse = &hosts.Response{Kind: hosts.ResponseStatus, Status: 451, Body: hosts.ResponseBodyPage}
	empty := host("0190ab12-0000-7000-8000-0000000000b2", "empty.test", hosts.KindDead)
	empty.BlockResponse = &hosts.Response{Kind: hosts.ResponseStatus, Status: 403, Body: hosts.ResponseBodyEmpty}
	site := host("0190ab12-0000-7000-8000-0000000000b3", "site.test", hosts.KindSite)
	site.BlockResponse = &hosts.Response{Kind: hosts.ResponseSite, Status: 403, SiteID: siteID}
	site.Limits.Rate = hosts.LimitSetting{Mode: hosts.LimitOwn, Value: 1}                // a blocked address is never limited
	closed := host("0190ab12-0000-7000-8000-0000000000b4", "close.test", hosts.KindDead) // the instance setting: close
	limited := host("0190ab12-0000-7000-8000-0000000000b5", "limited.test", hosts.KindSite)
	limited.Limits.Rate = hosts.LimitSetting{Mode: hosts.LimitOwn, Value: 1}
	limitedSite := host("0190ab12-0000-7000-8000-0000000000b6", "limited-site.test", hosts.KindSite)
	limitedSite.Limits.Rate = hosts.LimitSetting{Mode: hosts.LimitOwn, Value: 1}
	limitedSite.LimitResponse = &hosts.Response{Kind: hosts.ResponseSite, Status: 503, SiteID: siteID}
	trap := host("0190ab12-0000-7000-8000-0000000000b7", "trap.test", hosts.KindHoneypot)
	trap.Honeypot = &hosts.HoneypotConfig{Response: hosts.HoneypotSite, Ban: hosts.HoneypotBanRule, Status: 418, SiteID: siteID}
	st := hosts.State{Hosts: []hosts.Host{page, empty, site, closed, limited, limitedSite, trap}, Sites: map[string]string{siteID: "blocked"}}

	files, err := Render(st, o)
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "access.log")
	conf := strings.Replace(string(files["nginx.conf"]), "access_log off;", "access_log "+logPath+" npme_json;", 1)
	files["nginx.conf"] = []byte(conf)
	for name, content := range files {
		path := filepath.Join(o.GenDir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// stderr goes to a file: a pipe would stay open in the workers and block Wait
	errFile, err := os.Create(filepath.Join(dir, "stderr.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer errFile.Close()
	stderr := func() string { b, _ := os.ReadFile(errFile.Name()); return string(b) }
	cmd := exec.Command(bin, "-c", filepath.Join(o.GenDir, "nginx.conf"), "-g", "daemon off;")
	cmd.Env, cmd.Stderr = minimalEnv(), errFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Signal(syscall.SIGTERM); _ = cmd.Wait() }) // TERM: the master stops its workers
	base := fmt.Sprintf("http://127.0.0.1:%d", o.HTTPPort)
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	do := func(method, domain, path string) (*http.Response, string, error) {
		t.Helper()
		req, err := http.NewRequest(method, base+path, strings.NewReader("a=1"))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = domain
		res, err := client.Do(req)
		if err != nil {
			return nil, "", err
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b), nil
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, _, err := do("GET", "close.test", "/"); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("nginx does not answer: %v\n%s", err, stderr())
		}
		time.Sleep(50 * time.Millisecond)
	}
	expect := func(method, domain, path string, status int, body string) {
		t.Helper()
		res, got, err := do(method, domain, path)
		if err != nil {
			t.Errorf("%s %s%s: %v", method, domain, path, err)
			return
		}
		if res.StatusCode != status || !strings.Contains(got, body) || (body == "" && got != "") {
			t.Errorf("%s %s%s: %d %q, want %d with %q", method, domain, path, res.StatusCode, got, status, body)
		}
	}

	// not blocked yet: the limits. The first request passes, the second within the second is refused.
	expect("GET", "limited.test", "/", 200, "the response site")
	res, body, err := do("GET", "limited.test", "/x")
	if err != nil || res.StatusCode != 429 || !strings.Contains(body, "Too many requests") || res.Header.Get("Retry-After") != "1" ||
		!strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") {
		t.Errorf("limited request: %v %v %q, want 429 with the built-in page, Retry-After 1 and text/html", err, res, body)
	}
	expect("GET", "limited-site.test", "/", 200, "the response site")
	expect("GET", "limited-site.test", "/css/app.css", 503, "p{color:red}")

	// blocked: the marker file of 127.0.0.1
	if err := os.WriteFile(filepath.Join(o.BlockDir, "127.0.0.1"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := do("GET", "close.test", "/"); err == nil {
		t.Errorf("close: the blocked address got an answer")
	}
	expect("GET", "page.test", "/wp-login.php", 451, "Requests from your address are blocked.")
	res, _, err = do("GET", "page.test", "/a.php")
	if err != nil || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") {
		t.Errorf("the built-in page is not text/html: %v %v", err, res)
	}
	expect("GET", "empty.test", "/", 403, "")
	for range 3 { // own rate 1/s: a blocked address is never limited
		expect("GET", "site.test", "/deep/path", 403, "the response site")
	}
	expect("POST", "site.test", "/xmlrpc.php", 403, "the response site")
	expect("GET", "site.test", "/css/app.css", 403, "p{color:red}")
	expect("GET", "site.test", "/.secret", 403, "the response site")
	expect("GET", "site.test", "/.npme-page-blocked", 403, "the response site") // the path of the page skips no check
	expect("GET", "page.test", "/.npme-page-blocked", 451, "Requests from your address are blocked.")
	if err := os.Remove(filepath.Join(o.BlockDir, "127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	expect("GET", "trap.test", "/admin", 418, "the response site")
	expect("GET", "site.test", "/.npme-page-blocked", 404, "404 Not Found") // the internal location itself

	// the access log: status and blk of every request
	time.Sleep(200 * time.Millisecond)
	f, err := os.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	type line struct{ Host, URI, Status, Blk string }
	var lines []line
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var l line
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatalf("access log line %q: %v", sc.Text(), err)
		}
		lines = append(lines, l)
	}
	want := map[string]string{ // host + uri → status:blk
		"limited.test /x":                "429:rate",
		"limited-site.test /css/app.css": "503:rate",
		"page.test /wp-login.php":        "451:scanner",
		"empty.test /":                   "403:scanner",
		"site.test /deep/path":           "403:scanner",
		"site.test /xmlrpc.php":          "403:scanner",
		"site.test /css/app.css":         "403:scanner",
		"trap.test /admin":               "418:",
		"close.test /":                   "",
		"site.test /.npme-page-blocked":  "",
	}
	found := map[string]bool{}
	for _, l := range lines {
		key := l.Host + " " + l.URI
		w, ok := want[key]
		if !ok || w == "" {
			continue
		}
		found[key] = true
		if got := l.Status + ":" + l.Blk; got != w {
			t.Errorf("access log %s: %s, want %s", key, got, w)
		}
	}
	for k, w := range want {
		if w != "" && !found[k] {
			t.Errorf("access log has no line for %s", k)
		}
	}
	closed444 := false
	for _, l := range lines {
		closed444 = closed444 || (l.Host == "close.test" && l.Status == "444" && l.Blk == "scanner")
	}
	if !closed444 {
		t.Errorf("close: no 444 with blk scanner in the access log:\n%v", lines)
	}
	if strings.Contains(stderr(), "uninitialized") || strings.Contains(stderr(), "cycle") {
		t.Errorf("nginx warnings:\n%s", stderr())
	}
}
