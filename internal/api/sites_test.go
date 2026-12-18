package api

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/oauth"
)

// siteZip is a zip with index.html at the top.
func siteZip(t *testing.T, html string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range map[string]string{"index.html": html, "assets/app-BXk2a9Zq.js": "console.log(1)"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// sendRaw sends a binary body to h (Content-Type application/octet-stream unless hdr sets one).
func sendRaw(h http.Handler, method, path string, body []byte, hdr map[string]string, cookie string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/octet-stream")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// presetToken creates a deploy-site token for siteID and returns its Authorization header and its ID.
func presetToken(t *testing.T, f *fixture, cookie, siteID string) (map[string]string, string) {
	t.Helper()
	rec := f.do("POST", "/api/v1/tokens", `{"name":"ci","preset":"deploy-site","preset_resource_id":"`+siteID+`"}`,
		map[string]string{"X-NPME-Request": "1"}, cookie)
	if rec.Code != 201 {
		t.Fatalf("create token: %d %s", rec.Code, rec.Body)
	}
	m := decode(t, rec)
	return map[string]string{"Authorization": "Bearer " + m["token"].(string)}, m["id"].(string)
}

func wantProblem(t *testing.T, what string, rec *httptest.ResponseRecorder, status int, code string) map[string]any {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("%s: %d %s, want %d %s", what, rec.Code, rec.Body, status, code)
	}
	m := decode(t, rec)
	if m["code"] != code {
		t.Fatalf("%s: code %v, want %s (%s)", what, m["code"], code, rec.Body)
	}
	return m
}

func TestSiteEndpoints(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cookie := f.sessionCookie(t)
	csrf := map[string]string{"X-NPME-Request": "1"}
	archive := siteZip(t, "<h1>shop</h1>")

	// Sites.
	rec := f.do("POST", "/api/v1/sites", `{"name":"shop"}`, csrf, cookie)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	siteID := decode(t, rec)["site"].(map[string]any)["id"].(string)
	wantProblem(t, "create again", f.do("POST", "/api/v1/sites", `{"name":"shop"}`, csrf, cookie), 409, "name_taken")
	rec = f.do("POST", "/api/v1/sites?dry_run=true", `{"name":"x"}`, csrf, cookie)
	if rec.Code != 201 || decode(t, rec)["dry_run"] != true {
		t.Fatalf("dry run: %d %s", rec.Code, rec.Body)
	}
	if n := len(decode(t, f.do("GET", "/api/v1/sites", "", nil, cookie))["sites"].([]any)); n != 1 {
		t.Fatalf("list after dry run: %d sites", n)
	}

	// Upload with the session.
	rec = sendRaw(f.handler, "POST", "/api/v1/sites/shop/versions?label=first", archive, csrf, cookie)
	if rec.Code != 201 {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	if m := decode(t, rec); m["activated"] != true || m["version"].(map[string]any)["number"] != 1.0 {
		t.Fatalf("upload: %s", rec.Body)
	}
	rec = f.do("GET", "/api/v1/sites/shop", "", nil, cookie)
	if av, _ := decode(t, rec)["site"].(map[string]any)["active_version"].(map[string]any); av["label"] != "first" {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	garbage := bytes.Repeat([]byte("not an archive "), 140)
	wantProblem(t, "garbage upload", sendRaw(f.handler, "POST", "/api/v1/sites/shop/versions", garbage, csrf, cookie), 422, "site_archive_invalid")

	// The deploy-site preset.
	bearer, tokenID := presetToken(t, f, cookie, siteID)
	if n := len(decode(t, f.do("GET", "/api/v1/sites", "", bearer, ""))["sites"].([]any)); n != 1 {
		t.Fatalf("token lists %d sites", n)
	}
	wantProblem(t, "token create", f.do("POST", "/api/v1/sites", `{"name":"blog"}`, bearer, ""), 403, "missing_scope")
	if rec := sendRaw(f.handler, "POST", "/api/v1/sites/shop/versions", archive, bearer, ""); rec.Code != 201 {
		t.Fatalf("token upload: %d %s", rec.Code, rec.Body)
	}
	wantProblem(t, "token delete version", f.do("DELETE", "/api/v1/sites/shop/versions/1", "", bearer, ""), 403, "missing_scope")
	other, _ := presetToken(t, f, cookie, "01900000-0000-7000-8000-000000000001")
	wantProblem(t, "other site", f.do("GET", "/api/v1/sites/shop", "", other, ""), 404, "site_not_found")

	// Rollback.
	rec = f.do("POST", "/api/v1/sites/shop/rollback", "", csrf, cookie)
	if rec.Code != 200 || decode(t, rec)["version"].(map[string]any)["number"] != 1.0 {
		t.Fatalf("rollback: %d %s", rec.Code, rec.Body)
	}
	wantProblem(t, "delete live version", f.do("DELETE", "/api/v1/sites/shop/versions/1", "", csrf, cookie), 409, "version_active")

	// One-time upload URLs.
	const base = "https://npme.example.test:8081"
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.handler.ServeHTTP(w, r.WithContext(WithBaseURL(r.Context(), base)))
	})
	newURL := func() string {
		t.Helper()
		hdr := map[string]string{"Content-Type": "application/json", "Authorization": bearer["Authorization"]}
		rec := sendRaw(h, "POST", "/api/v1/sites/shop/upload-urls", []byte(`{}`), hdr, "")
		if rec.Code != 201 {
			t.Fatalf("upload URL: %d %s", rec.Code, rec.Body)
		}
		u, _ := decode(t, rec)["url"].(string)
		if !strings.HasPrefix(u, base+"/api/v1/site-uploads?token=") {
			t.Fatalf("upload URL %q", u)
		}
		return strings.TrimPrefix(u, base)
	}
	path := newURL()
	rec = sendRaw(h, "POST", path+"&dry_run=true", archive, csrf, "")
	if rec.Code != 201 || decode(t, rec)["dry_run"] != true {
		t.Fatalf("dry run with URL: %d %s", rec.Code, rec.Body)
	}
	wantProblem(t, "URL without header", sendRaw(h, "POST", path, archive, nil, ""), 403, "csrf_header_missing")
	rec = sendRaw(h, "POST", path, archive, csrf, "")
	if rec.Code != 201 || decode(t, rec)["version"].(map[string]any)["source"] != "upload_url" {
		t.Fatalf("upload with URL: %d %s", rec.Code, rec.Body)
	}
	wantProblem(t, "URL used twice", sendRaw(h, "POST", path, archive, csrf, ""), 410, "upload_url_invalid")
	path = newURL()
	if err := f.deps.Tokens.Revoke(ctx, tokenID); err != nil {
		t.Fatal(err)
	}
	wantProblem(t, "URL of a revoked token", sendRaw(h, "POST", path, archive, csrf, ""), 410, "upload_url_invalid")
	secret := path[strings.Index(path, "token=")+len("token="):]
	entries, err := f.deps.Audit.List(ctx, 100, nil)
	if err != nil {
		t.Fatal(err)
	}
	created := 0
	for _, e := range entries {
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), secret) {
			t.Fatalf("audit entry %s contains the upload secret", e.Action)
		}
		if e.Action == "site.upload_url_created" {
			created++
		}
	}
	if created != 2 {
		t.Fatalf("site.upload_url_created entries: %d", created)
	}

	// Site hosts.
	siteHost := func(id string) string {
		return `{"name":"shop","kind":"site","domains":["shop.example.com"],"site":{"site_id":"` + id + `"},"network":{"mode":"everyone"}}`
	}
	m := wantProblem(t, "host of a missing site", f.do("POST", "/api/v1/hosts", siteHost("01900000-0000-7000-8000-000000000002"), csrf, cookie), 422, "invalid_input")
	if d, _ := m["detail"].(string); !strings.HasPrefix(d, "site.site_id") {
		t.Fatalf("detail %q", d)
	}
	rec = f.do("POST", "/api/v1/hosts", siteHost(siteID), csrf, cookie)
	if rec.Code != 201 {
		t.Fatalf("site host: %d %s", rec.Code, rec.Body)
	}
	siteHostID := decode(t, rec)["host"].(map[string]any)["id"].(string)
	wantProblem(t, "delete a served site", f.do("DELETE", "/api/v1/sites/shop", "", csrf, cookie), 409, "in_use")

	// Analytics of the site's hosts.
	ts := time.Now().Add(-time.Hour).UnixMilli()
	ids, _ := analyticsHosts(t, f, func(ids []string) []analytics.Row {
		var rows []analytics.Row
		for _, r := range []struct{ host, domain string }{{ids[0], "a.example.com"}, {ids[1], "b.example.com"}, {siteHostID, "shop.example.com"}} {
			rows = append(rows, analytics.Row{Request: analytics.Request{TS: ts, HostID: r.host, Domain: r.domain, Method: "GET", Path: "/", Status: 200}})
		}
		return rows
	})
	bearer, _ = presetToken(t, f, cookie, siteID)
	if rec := f.do("GET", "/api/v1/analytics/summary", "", bearer, ""); rec.Code != 200 {
		t.Fatalf("summary with the preset: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("GET", "/api/v1/analytics/top/domains", "", bearer, "")
	if items, _ := decode(t, rec)["items"].([]any); rec.Code != 200 || len(items) != 1 ||
		items[0].(map[string]any)["key"] != "shop.example.com" {
		t.Fatalf("top domains with the preset: %d %s", rec.Code, rec.Body)
	}
	wantProblem(t, "summary of another host", f.do("GET", "/api/v1/analytics/summary?host="+ids[0], "", bearer, ""), 403, "missing_scope")

	// Release source.
	rec = f.do("PUT", "/api/v1/sites/shop/release-source",
		`{"repo":"octo-org/octo-site","token":"ghp_x","interval_minutes":5,"enabled":true}`, csrf, cookie)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "ghp_x") ||
		decode(t, rec)["release_source"].(map[string]any)["token_set"] != true {
		t.Fatalf("release source: %d %s", rec.Code, rec.Body)
	}
	wantProblem(t, "interval 1", f.do("PUT", "/api/v1/sites/shop/release-source",
		`{"repo":"octo-org/octo-site","interval_minutes":1,"enabled":true}`, csrf, cookie), 422, "invalid_input")

	// Workflow.
	rec = f.do("GET", "/api/v1/sites/shop/workflow?variant=pull", "", nil, cookie)
	if m := decode(t, rec); rec.Code != 200 || m["filename"] != ".github/workflows/npme-deploy-shop.yml" ||
		!strings.Contains(m["yaml"].(string), "gh release create") {
		t.Fatalf("pull workflow: %d %s", rec.Code, rec.Body)
	}
	m = wantProblem(t, "push without a deploy host", f.do("GET", "/api/v1/sites/shop/workflow?variant=push", "", nil, cookie), 422, "invalid_input")
	if d, _ := m["detail"].(string); !strings.HasPrefix(d, "host_id") {
		t.Fatalf("detail %q", d)
	}
}

// TestUploadURLSessionEnded: an upload URL dies with the session that created it and, for an OAuth grant, with
// OAuth; a busy site does not use a URL up.
func TestUploadURLSessionEnded(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	csrf := map[string]string{"X-NPME-Request": "1"}
	archive := siteZip(t, "<h1>shop</h1>")
	admin := f.sessionCookie(t)
	rec := f.do("POST", "/api/v1/sites", `{"name":"shop"}`, csrf, admin)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	siteID := decode(t, rec)["site"].(map[string]any)["id"].(string)
	urlOf := func(h http.Handler, hdr map[string]string, cookie string) string {
		t.Helper()
		hdr["Content-Type"], hdr["X-NPME-Request"] = "application/json", "1"
		rec := sendRaw(h, "POST", "/api/v1/sites/shop/upload-urls", []byte(`{}`), hdr, cookie)
		if rec.Code != 201 {
			t.Fatalf("upload URL: %d %s", rec.Code, rec.Body)
		}
		return decode(t, rec)["url"].(string)
	}

	// Session: logout ends the URL.
	session := f.sessionCookie(t)
	path := urlOf(f.handler, map[string]string{}, session)
	if rec := f.do("POST", "/api/v1/auth/logout", "", csrf, session); rec.Code != 204 {
		t.Fatalf("logout: %d %s", rec.Code, rec.Body)
	}
	wantProblem(t, "URL of an ended session", sendRaw(f.handler, "POST", path, archive, csrf, ""), 410, "upload_url_invalid")

	// OAuth grant: turning OAuth off ends the URL.
	f.deps.OAuth = oauth.New(oauth.Options{Store: f.deps.Store, Tokens: f.deps.Tokens, Events: f.deps.Events, Now: f.deps.Now,
		Log: f.deps.Log, Version: "test"})
	inner, _ := New(f.deps)
	bearer, _ := presetToken(t, f, admin, siteID)
	p, err := f.deps.Tokens.Authenticate(ctx, strings.TrimPrefix(bearer["Authorization"], "Bearer "), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	viaMCP := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, r.WithContext(WithInProcessPrincipal(r.Context(), p)))
	})
	path = urlOf(viaMCP, map[string]string{}, "")
	if _, err := f.deps.OAuth.SetSettings(ctx, oauth.Settings{}); err != nil {
		t.Fatal(err)
	}
	wantProblem(t, "URL of an OAuth grant with OAuth off", sendRaw(inner, "POST", path, archive, csrf, ""), 410, "upload_url_invalid")

	// A busy site answers 409 and leaves the URL valid.
	path = urlOf(inner, map[string]string{}, admin)
	pr, pw := io.Pipe()
	first := make(chan *httptest.ResponseRecorder)
	go func() {
		req := httptest.NewRequest("POST", "/api/v1/sites/shop/versions", pr)
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("X-NPME-Request", "1")
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: admin})
		rec := httptest.NewRecorder()
		inner.ServeHTTP(rec, req)
		first <- rec
	}()
	if _, err := pw.Write(archive[:16]); err != nil { // read by the deploy, which holds the site now
		t.Fatal(err)
	}
	wantProblem(t, "URL while a deploy runs", sendRaw(inner, "POST", path, archive, csrf, ""), 409, "deploy_in_progress")
	_, _ = pw.Write(archive[16:])
	_ = pw.Close()
	if rec := <-first; rec.Code != 201 {
		t.Fatalf("first deploy: %d %s", rec.Code, rec.Body)
	}
	if rec := sendRaw(inner, "POST", path, archive, csrf, ""); rec.Code != 201 {
		t.Fatalf("URL after the deploy: %d %s", rec.Code, rec.Body)
	}
}
