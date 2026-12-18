package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// siteTarGz is a tar.gz with index.html at the top, as the push workflow packs it (tar -czf … -C dist .).
func siteTarGz(t *testing.T, html string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "./index.html", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(html))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(html)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDeployEndpoint(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	csrf := map[string]string{"X-NPME-Request": "1"}
	h := DeployHandler(f.deps, auth.NewLoginLimiter(f.deps.Now))
	send := func(remoteAddr, method, path string, body []byte, hdr map[string]string, cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.RemoteAddr = remoteAddr // as socketClientIP sets it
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
	const ip = "192.0.2.5:0"

	for _, name := range []string{"shop", "blog"} {
		if rec := f.do("POST", "/api/v1/sites", `{"name":"`+name+`"}`, csrf, cookie); rec.Code != 201 {
			t.Fatalf("create %s: %d %s", name, rec.Code, rec.Body)
		}
	}
	shop := decode(t, f.do("GET", "/api/v1/sites/shop", "", nil, cookie))["site"].(map[string]any)["id"].(string)
	blog := decode(t, f.do("GET", "/api/v1/sites/blog", "", nil, cookie))["site"].(map[string]any)["id"].(string)
	bearer, _ := presetToken(t, f, cookie, shop)
	other, _ := presetToken(t, f, cookie, blog)
	archive := siteTarGz(t, "<h1>shop</h1>")

	rec := send(ip, "GET", "/api/deploy?site=shop", nil, bearer, "")
	wantProblem(t, "GET", rec, 405, "method_not_allowed")
	if rec.Header().Get("Allow") != "POST" {
		t.Fatalf("Allow %q", rec.Header().Get("Allow"))
	}
	wantProblem(t, "other path", send(ip, "POST", "/api/v1/sites", nil, bearer, ""), 404, "not_found")
	wantProblem(t, "no auth", send(ip, "POST", "/api/deploy?site=shop", archive, nil, ""), 401, "unauthenticated")
	wantProblem(t, "cookie only", send(ip, "POST", "/api/deploy?site=shop", archive, csrf, cookie), 401, "unauthenticated")

	rec = send(ip, "POST", "/api/deploy?site=shop&label=0123abcd", archive, bearer, "")
	if rec.Code != 201 {
		t.Fatalf("deploy: %d %s", rec.Code, rec.Body)
	}
	m := decode(t, rec)
	if v := m["version"].(map[string]any); v["source"] != "push" || v["label"] != "0123abcd" || m["activated"] != true {
		t.Fatalf("deploy: %s", rec.Body)
	}
	// Ruling 2: a site the token has no grant on is not found (no existence leak); without sites:deploy at all
	// the scope is missing, as for upload-site-version.
	wantProblem(t, "token of another site", send(ip, "POST", "/api/deploy?site=shop", archive, other, ""), 404, "site_not_found")
	noDeploy := map[string]string{"Authorization": "Bearer " + f.token(t, authz.ScopeHostsRead)}
	wantProblem(t, "token without sites:deploy", send(ip, "POST", "/api/deploy?site=shop", archive, noDeploy, ""), 403, "missing_scope")
	wantProblem(t, "unknown site", send(ip, "POST", "/api/deploy?site=nope", archive, bearer, ""), 404, "site_not_found")

	wrong := map[string]string{"Authorization": "Bearer npme_00000000000000000000000000000000_wrong"}
	for range 5 { // the limiter allows 5 failures per address in 15 minutes
		wantProblem(t, "wrong token", send("192.0.2.7:1000", "POST", "/api/deploy?site=shop", archive, wrong, ""), 401, "unauthenticated")
	}
	rec = send("192.0.2.7:1000", "POST", "/api/deploy?site=shop", archive, bearer, "")
	wantProblem(t, "after the limit", rec, 429, "too_many_attempts")
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("429 without Retry-After")
	}
	rec = send("192.0.2.8:1000", "POST", "/api/deploy?site=shop", siteZip(t, "<h1>v2</h1>"), bearer, "")
	if rec.Code != 201 {
		t.Fatalf("deploy from another address: %d %s", rec.Code, rec.Body)
	}

	// Apps: apps:deploy on the app; wait=true answers when the deploy has finished.
	f.runApps(t)
	appID := createShop(t, f, cookie)
	appBearer := appToken(t, f, appID, authz.ScopeAppsDeploy)
	const ip2 = "192.0.2.9:0"
	wantProblem(t, "site and app", send(ip2, "POST", "/api/deploy?site=shop&app=shop", archive, appBearer, ""), 422, "invalid_input")
	wantProblem(t, "site token on an app", send(ip2, "POST", "/api/deploy?app=shop", archive, bearer, ""), 403, "missing_scope")
	otherApp := appToken(t, f, "0190f000-0000-7000-8000-000000000000", authz.ScopeAppsDeploy)
	wantProblem(t, "token of another app", send(ip2, "POST", "/api/deploy?app=shop", archive, otherApp, ""), 404, "app_not_found")
	rec = send(ip2, "POST", "/api/deploy?app=shop&wait=true&label=abc", appTarGz(t, "push", ""), appBearer, "")
	if rec.Code != 201 {
		t.Fatalf("app deploy: %d %s", rec.Code, rec.Body)
	}
	m = decode(t, rec)
	v, _ := m["version"].(map[string]any)
	dp, _ := m["deploy"].(map[string]any)
	if v["source"] != "push" || v["label"] != "abc" || dp["stage"] != "done" || dp["version_id"] != v["id"] {
		t.Fatalf("app deploy: %s", rec.Body)
	}
}

func TestWebhookEndpoint(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cookie := f.sessionCookie(t)
	csrf := map[string]string{"X-NPME-Request": "1"}
	if rec := f.do("POST", "/api/v1/sites", `{"name":"shop"}`, csrf, cookie); rec.Code != 201 {
		t.Fatalf("create site: %d %s", rec.Code, rec.Body)
	}
	rec := f.do("POST", "/api/v1/git-sources", `{"target_kind":"site","target_id":"shop",`+
		`"repo_url":"https://git.example.test/octo-org/octo-site.git","auth":{"kind":"none"},"webhook":true}`, csrf, cookie)
	if rec.Code != 201 {
		t.Fatalf("create source: %d %s", rec.Code, rec.Body)
	}
	m := decode(t, rec)
	secret, _ := m["webhook"].(map[string]any)["secret"].(string)
	srcID := m["source"].(map[string]any)["id"].(string)
	src, err := f.deps.Builds.Get(ctx, srcID)
	if err != nil || len(src.WebhookID) != 22 || src.PollNow {
		t.Fatalf("source: %+v %v", src.Source, err)
	}
	path := "/api/hooks/git/" + src.WebhookID

	h := DeployHandler(f.deps, auth.NewLoginLimiter(f.deps.Now))
	body := []byte(`{"ref":"refs/heads/main","after":"0123456789abcdef0123456789abcdef01234567"}`)
	sign := func(b []byte) string {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(b)
		return "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	send := func(remoteAddr, path string, b []byte, sig string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, bytes.NewReader(b))
		req.RemoteAddr = remoteAddr // as socketClientIP sets it
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-GitHub-Event", "push")
		req.Header.Set("X-Hub-Signature-256", sig)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	accepted := 0
	push := func(name, remoteAddr string) {
		t.Helper()
		rec := send(remoteAddr, path, body, sign(body))
		if rec.Code != 202 || strings.TrimSpace(rec.Body.String()) != `{"accepted":true}` {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
		accepted++
	}

	// A signed push only asks for a poll.
	push("signed push", "192.0.2.5:0")
	if src, err = f.deps.Builds.Get(ctx, srcID); err != nil || !src.PollNow {
		t.Fatalf("after the push: poll_now %v, %v", src.PollNow, err)
	}
	wrong := sign([]byte("another body"))
	wantProblem(t, "wrong signature", send("192.0.2.5:0", path, body, wrong), 401, "webhook_signature_invalid")

	// Wrong signatures count on the deploy limiter (5 per address); other addresses are not affected.
	for range 4 {
		wantProblem(t, "wrong signature", send("192.0.2.7:1000", path, body, wrong), 401, "webhook_signature_invalid")
	}
	wantProblem(t, "unknown id", send("192.0.2.7:1000", "/api/hooks/git/AAAAAAAAAAAAAAAAAAAAAA", body, sign(body)), 404, "not_found")
	rec = send("192.0.2.7:1000", path, body, sign(body))
	wantProblem(t, "after the limit", rec, 429, "too_many_attempts")
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("429 without Retry-After")
	}
	push("another address", "192.0.2.8:1000")

	big := bytes.Repeat([]byte(" "), 6<<20)
	wantProblem(t, "6 MiB body", send("192.0.2.9:0", path, big, sign(big)), 413, "body_too_large")

	// At most 30 accepted deliveries per source and minute.
	for accepted < 30 {
		push("push within the limit", "192.0.2.10:0")
	}
	wantProblem(t, "31st push", send("192.0.2.10:0", path, body, sign(body)), 429, "rate_limited")
}
