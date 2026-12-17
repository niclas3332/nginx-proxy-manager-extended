package api

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// appTarGz is a tar.gz of a Node.js app folder; link adds a symlink "link" to that target.
func appTarGz(t *testing.T, label, link string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range []struct{ name, body string }{{"package.json", `{"name":"shop"}`}, {"server.js", "// " + label}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(f.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(f.body)); err != nil {
			t.Fatal(err)
		}
	}
	if link != "" {
		if err := tw.WriteHeader(&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: link, Mode: 0o777}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// appToken creates a token with the given grants on the app with ID appID and returns its Authorization header.
func appToken(t *testing.T, f *fixture, appID string, scopes ...authz.Scope) map[string]string {
	t.Helper()
	grants := make([]authz.Grant, 0, len(scopes))
	for _, s := range scopes {
		grants = append(grants, authz.Grant{Scope: s, Kind: authz.KindApp, ID: appID})
	}
	plain, _, err := f.deps.Tokens.Create(context.Background(), authz.SessionPrincipal(f.userID, "admin"), "app", grants, nil)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"Authorization": "Bearer " + plain}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// createShop creates the app "shop" on the fixture's Node.js runtime and returns its ID.
func createShop(t *testing.T, f *fixture, cookie string) string {
	t.Helper()
	rec := f.do("POST", "/api/v1/apps", `{"name":"shop","runtime":{"kind":"node","version":"`+fixtureNode+`"}}`,
		map[string]string{"X-NPME-Request": "1"}, cookie)
	if rec.Code != 201 {
		t.Fatalf("create app: %d %s", rec.Code, rec.Body)
	}
	return decode(t, rec)["app"].(map[string]any)["id"].(string)
}

func TestAppEndpoints(t *testing.T) {
	f := newFixture(t)
	f.runApps(t)
	ctx := context.Background()
	cookie := f.sessionCookie(t)
	csrf := map[string]string{"X-NPME-Request": "1"}
	getApp := func(ref string) map[string]any {
		t.Helper()
		rec := f.do("GET", "/api/v1/apps/"+ref, "", nil, cookie)
		if rec.Code != 200 {
			t.Fatalf("get app: %d %s", rec.Code, rec.Body)
		}
		return decode(t, rec)["app"].(map[string]any)
	}

	// Create: defaults for an omitted config, missing runtime, taken name.
	id := createShop(t, f, cookie)
	if cfg := getApp("shop")["config"].(map[string]any); cfg["start_command"] != "npm start" || cfg["keep_versions"] != float64(5) {
		t.Fatalf("config defaults: %v", cfg)
	}
	wantProblem(t, "missing runtime", f.do("POST", "/api/v1/apps", `{"name":"old","runtime":{"kind":"node","version":"99.0.0"}}`, csrf, cookie),
		422, "runtime_not_installed")
	wantProblem(t, "name taken", f.do("POST", "/api/v1/apps", `{"name":"shop","runtime":{"kind":"node","version":"`+fixtureNode+`"}}`, csrf, cookie),
		409, "name_taken")
	// An omitted php.document_root stays "public" (decoded onto the defaults), never the whole app folder.
	rec := f.do("POST", "/api/v1/apps?dry_run=true", `{"name":"cms","runtime":{"kind":"php","version":"8.4.1"},"config":{"php":{"max_children":3}}}`, csrf, cookie)
	wantProblem(t, "php runtime missing", rec, 422, "runtime_not_installed")
	cfg, err := appConfigInput{raw: json.RawMessage(`{"php":{"max_children":3}}`)}.config(apps.RuntimePHP)
	if err != nil || cfg.PHP.DocumentRoot != "public" || cfg.PHP.MaxChildren != 3 {
		t.Fatalf("php config: %+v %v", cfg.PHP, err)
	}

	// Upload: ready, then running; a symlink out of the archive is refused.
	rec = sendRaw(f.handler, "POST", "/api/v1/apps/shop/versions?label=v1", appTarGz(t, "v1", ""), csrf, cookie)
	if rec.Code != 201 {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	v1 := decode(t, rec)["version"].(map[string]any)
	if v1["status"] != "ready" || v1["source"] != "upload" {
		t.Fatalf("upload: %s", rec.Body)
	}
	waitFor(t, "shop running", func() bool { return getApp("shop")["state"] == "running" })
	waitFor(t, "deploy done", func() bool {
		d, _ := getApp("shop")["deploy"].(map[string]any)
		return d != nil && d["stage"] == "done"
	})
	if av, _ := getApp("shop")["active_version"].(map[string]any); av == nil || av["id"] != v1["id"] || av["active"] != true {
		t.Fatalf("active version: %v", getApp("shop")["active_version"])
	}
	wantProblem(t, "symlink to /etc/passwd", sendRaw(f.handler, "POST", "/api/v1/apps/shop/versions", appTarGz(t, "bad", "/etc/passwd"), csrf, cookie),
		422, "app_archive_invalid")

	// Environment: secret values are write-only and never audited or logged.
	rec = f.do("PUT", "/api/v1/apps/shop/env", `{"vars":[{"name":"API_KEY","value":"fake-api-key","secret":true},{"name":"MODE","value":"x"}]}`, csrf, cookie)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "fake-api-key") || !strings.Contains(rec.Body.String(), `"value":"x"`) {
		t.Fatalf("put env: %d %s", rec.Code, rec.Body)
	}
	if body := f.do("GET", "/api/v1/apps/shop", "", nil, cookie).Body.String(); strings.Contains(body, "fake-api-key") ||
		!strings.Contains(body, `"API_KEY"`) || !strings.Contains(body, `{"name":"MODE","value":"x","secret":false}`) {
		t.Fatalf("get app with env: %s", body)
	}
	wantProblem(t, "reserved env name", f.do("PUT", "/api/v1/apps/shop/env", `{"vars":[{"name":"PORT","value":"1"}]}`, csrf, cookie), 422, "invalid_input")

	// Grants: other app → not found; deploy only → no stop, upload works; write only → no version delete.
	otherApp := appToken(t, f, "0190f000-0000-7000-8000-000000000000", authz.ScopeAppsRead)
	wantProblem(t, "token of another app", f.do("GET", "/api/v1/apps/shop", "", otherApp, ""), 404, "app_not_found")
	deployOnly := appToken(t, f, id, authz.ScopeAppsDeploy)
	wantProblem(t, "stop without apps:write", f.do("POST", "/api/v1/apps/shop/stop", "", deployOnly, ""), 403, "missing_scope")
	rec = sendRaw(f.handler, "POST", "/api/v1/apps/shop/versions?activate=false&label=v2", appTarGz(t, "v2", ""), deployOnly, "")
	if rec.Code != 201 {
		t.Fatalf("upload with apps:deploy: %d %s", rec.Code, rec.Body)
	}
	writeOnly := appToken(t, f, id, authz.ScopeAppsWrite)
	wantProblem(t, "delete version without apps:delete", f.do("DELETE", "/api/v1/apps/shop/versions/1", "", writeOnly, ""), 403, "missing_scope")

	// Dry run restart, active version delete.
	rec = f.do("POST", "/api/v1/apps/shop/restart?dry_run=true", "", csrf, cookie)
	if rec.Code != 202 || decode(t, rec)["dry_run"] != true {
		t.Fatalf("restart dry run: %d %s", rec.Code, rec.Body)
	}
	if d := getApp("shop")["deploy"].(map[string]any); d["stage"] != "done" {
		t.Fatalf("dry run restarted: %v", d)
	}
	wantProblem(t, "delete active version", f.do("DELETE", "/api/v1/apps/shop/versions/"+v1["id"].(string), "", csrf, cookie), 409, "version_active")

	// Runtimes: unknown version; the used runtime cannot be deleted.
	wantProblem(t, "install unknown", f.do("POST", "/api/v1/runtimes", `{"kind":"node","version":"1.0.0"}`, csrf, cookie), 404, "runtime_not_found")
	wantProblem(t, "delete used runtime", f.do("DELETE", "/api/v1/runtimes/node/"+fixtureNode, "", csrf, cookie), 409, "in_use")
	rec = f.do("GET", "/api/v1/runtimes", "", nil, cookie)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"used_by":["shop"]`) || !strings.Contains(rec.Body.String(), `"available":[{"kind":"node","version":"`+fixtureNode+`"`) {
		t.Fatalf("list runtimes: %d %s", rec.Code, rec.Body)
	}

	// A host serves the app: the app cannot be deleted.
	rec = f.do("POST", "/api/v1/hosts", `{"name":"shop","kind":"app","domains":["shop.example.com"],"app":{"app_id":"`+id+`"},"network":{"mode":"everyone"}}`, csrf, cookie)
	if rec.Code != 201 {
		t.Fatalf("create app host: %d %s", rec.Code, rec.Body)
	}
	if h := decode(t, rec)["host"].(map[string]any)["app"].(map[string]any); h["websockets"] != true {
		t.Fatalf("app host: %v", h)
	}
	if hl := getApp("shop")["hosts"].([]any); len(hl) != 1 {
		t.Fatalf("app hosts: %v", hl)
	}
	wantProblem(t, "delete served app", f.do("DELETE", "/api/v1/apps/shop", "", csrf, cookie), 409, "in_use")

	// Upload URL of an apps:deploy token: redeemed on app-uploads; on site-uploads it is not used up (410).
	newURL := func() string {
		t.Helper()
		rec := f.do("POST", "/api/v1/apps/shop/upload-urls", `{"activate":false,"label":"url"}`, deployOnly, "")
		if rec.Code != 201 {
			t.Fatalf("create upload URL: %d %s", rec.Code, rec.Body)
		}
		u := decode(t, rec)["url"].(string)
		return u[strings.Index(u, "?"):]
	}
	query := newURL()
	wantProblem(t, "app URL on site-uploads", sendRaw(f.handler, "POST", SiteUploadsPath+query, siteZip(t, "<h1>x</h1>"), csrf, ""), 410, "upload_url_invalid")
	rec = sendRaw(f.handler, "POST", AppUploadsPath+query, appTarGz(t, "v3", ""), csrf, "")
	if rec.Code != 201 || decode(t, rec)["version"].(map[string]any)["source"] != "upload_url" {
		t.Fatalf("upload with URL: %d %s", rec.Code, rec.Body)
	}
	wantProblem(t, "URL used twice", sendRaw(f.handler, "POST", AppUploadsPath+query, appTarGz(t, "v4", ""), csrf, ""), 410, "upload_url_invalid")

	// System status.
	rec = f.do("GET", "/api/v1/system/apps", "", nil, cookie)
	if m := decode(t, rec); rec.Code != 200 || m["available"] != true || !strings.Contains(rec.Body.String(), `"id":"separate_user"`) {
		t.Fatalf("system: %d %s", rec.Code, rec.Body)
	}

	// Logs: the secret never reaches the audit log or the server log.
	entries, err := f.deps.Audit.List(ctx, 200, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if b, _ := json.Marshal(e); strings.Contains(string(b), "fake-api-key") {
			t.Fatalf("audit entry %s contains the secret value", e.Action)
		}
	}
	if strings.Contains(f.logs.String(), "fake-api-key") {
		t.Fatal("the server log contains the secret value")
	}

	// Apps turned on but unavailable: every change is apps_disabled with the reason as hint.
	o := f.appsOpt
	o.Available, o.Reason = false, "test reason: the kernel has no Landlock"
	d := f.deps
	d.Apps = apps.New(o)
	h, _ := New(d)
	rec = sendRaw(h, "POST", "/api/v1/apps", []byte(`{"name":"blog","runtime":{"kind":"node","version":"`+fixtureNode+`"}}`),
		map[string]string{"X-NPME-Request": "1", "Content-Type": "application/json"}, cookie)
	if m := wantProblem(t, "unavailable", rec, 409, "apps_disabled"); m["hint"] != o.Reason {
		t.Fatalf("hint %v", m["hint"])
	}
	wantProblem(t, "runtimes while unavailable", sendRaw(h, "GET", "/api/v1/runtimes", nil, nil, cookie), 409, "apps_disabled")
}

func TestAppLogStream(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	id := createShop(t, f, cookie)
	srv := httptest.NewServer(f.handler)
	t.Cleanup(srv.Close)
	t.Cleanup(f.deps.Apps.Logs().Close) // runs before srv.Close, which waits for the streams

	req, err := http.NewRequest("GET", srv.URL+"/api/v1/apps/shop/logs/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("stream: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	sc := bufio.NewScanner(resp.Body)
	if !sc.Scan() || sc.Text() != "retry: 5000" {
		t.Fatalf("first line %q", sc.Text())
	}
	w := f.deps.Apps.Logs().Writer(id, "i1", "stdout")
	if _, err := w.Write([]byte("hello from shop\n")); err != nil {
		t.Fatal(err)
	}
	for sc.Scan() && sc.Text() != "event: line" {
	}
	if !sc.Scan() || !strings.HasPrefix(sc.Text(), "data: ") || !strings.Contains(sc.Text(), `"text":"hello from shop"`) {
		t.Fatalf("event data %q", sc.Text())
	}
	rec := f.do("GET", "/api/v1/apps/shop/logs?lines=10&stream=stdout", "", nil, cookie)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "hello from shop") {
		t.Fatalf("logs: %d %s", rec.Code, rec.Body)
	}
}
