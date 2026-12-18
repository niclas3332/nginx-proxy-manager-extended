package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/builds"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/gitsrc"
)

func TestGitSourceEndpoints(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cookie := f.sessionCookie(t)
	csrf := map[string]string{"X-NPME-Request": "1"}
	create := func(path, body string) map[string]any {
		t.Helper()
		rec := f.do("POST", path, body, csrf, cookie)
		if rec.Code != 201 {
			t.Fatalf("POST %s: %d %s", path, rec.Code, rec.Body)
		}
		return decode(t, rec)
	}
	shopID := create("/api/v1/sites", `{"name":"shop"}`)["site"].(map[string]any)["id"].(string)
	create("/api/v1/sites", `{"name":"blog"}`)
	create("/api/v1/apps", `{"name":"api","runtime":{"kind":"node","version":"`+fixtureNode+`"}}`)

	// A token source with a webhook: the secret is shown once; token and secret are never returned or audited.
	m := create("/api/v1/git-sources", `{"target_kind":"site","target_id":"shop","repo_url":"https://git.example.test/octo-org/octo-site.git",`+
		`"auth":{"kind":"token","token":"fake-token-123"},"webhook":true}`)
	secret, _ := m["webhook"].(map[string]any)["secret"].(string)
	src := m["source"].(map[string]any)
	if len(secret) != 43 || src["token_set"] != true {
		t.Fatalf("create: secret %q, source %v", secret, src)
	}
	shopSrc := src["id"].(string)
	rec := f.do("GET", "/api/v1/git-sources/"+shopSrc, "", nil, cookie)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), secret) || strings.Contains(rec.Body.String(), "fake-token-123") {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	entries, err := f.deps.Audit.List(ctx, 200, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if b, _ := json.Marshal(e); strings.Contains(string(b), secret) || strings.Contains(string(b), "fake-token-123") {
			t.Fatalf("audit entry %s contains a secret: %s", e.Action, b)
		}
	}
	wantProblem(t, "second source", f.do("POST", "/api/v1/git-sources", `{"target_kind":"site","target_id":"shop",`+
		`"repo_url":"https://git.example.test/octo-org/octo-site.git","auth":{"kind":"none"}}`, csrf, cookie), 409, "source_exists")

	// A deploy key: the public key is returned, never the private key.
	m = create("/api/v1/git-sources", `{"target_kind":"app","target_id":"api","repo_url":"git@git.example.test:octo-org/octo-site.git","auth":{"kind":"ssh_key"}}`)
	pub, _ := m["public_key"].(string)
	if !strings.HasPrefix(pub, "ssh-ed25519 ") {
		t.Fatalf("public key %q", pub)
	}
	apiSrc := m["source"].(map[string]any)["id"].(string)
	rec = f.do("GET", "/api/v1/git-sources/"+apiSrc, "", nil, cookie)
	got := decode(t, rec)["source"].(map[string]any)
	if got["public_key"] != pub || got["key_fingerprint"] == "" || strings.Contains(rec.Body.String(), "PRIVATE") {
		t.Fatalf("get ssh source: %s", rec.Body)
	}

	// URL rules.
	m = wantProblem(t, "token over http", f.do("POST", "/api/v1/git-sources", `{"target_kind":"site","target_id":"blog",`+
		`"repo_url":"http://git.example.test/octo-org/octo-site.git","auth":{"kind":"token","token":"fake-token-123"}}`, csrf, cookie), 422, "invalid_input")
	if d, _ := m["detail"].(string); !strings.Contains(d, "auth.kind") {
		t.Fatalf("token over http: detail %q", d)
	}
	m = wantProblem(t, "userinfo", f.do("POST", "/api/v1/git-sources", `{"target_kind":"site","target_id":"blog",`+
		`"repo_url":"https://u:p@git.example.test/octo-org/octo-site.git","auth":{"kind":"none"}}`, csrf, cookie), 422, "invalid_input")
	if d, _ := m["detail"].(string); !strings.Contains(d, "repo_url") {
		t.Fatalf("userinfo: detail %q", d)
	}

	// Grants follow the target.
	plain, _, err := f.deps.Tokens.Create(ctx, authz.SessionPrincipal(f.userID, "admin"), "reader",
		[]authz.Grant{{Scope: authz.ScopeSitesRead, Kind: authz.KindSite, ID: shopID}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	reader := map[string]string{"Authorization": "Bearer " + plain}
	if n := len(decode(t, f.do("GET", "/api/v1/git-sources?target_kind=site", "", reader, ""))["sources"].([]any)); n != 1 {
		t.Fatalf("reader lists %d sources", n)
	}
	wantProblem(t, "reader gets the app source", f.do("GET", "/api/v1/git-sources/"+apiSrc, "", reader, ""), 404, "git_source_not_found")
	wantProblem(t, "reader triggers", f.do("POST", "/api/v1/git-sources/"+shopSrc+"/builds", "", reader, ""), 403, "missing_scope")
	deployer, _ := presetToken(t, f, cookie, shopID)
	rec = f.do("POST", "/api/v1/git-sources/"+shopSrc+"/builds", "", deployer, "")
	if rec.Code != 202 || decode(t, rec)["build"].(map[string]any)["status"] != "queued" {
		t.Fatalf("deployer triggers: %d %s", rec.Code, rec.Body)
	}
	wantProblem(t, "deployer deletes", f.do("DELETE", "/api/v1/git-sources/"+shopSrc, "", deployer, ""), 403, "missing_scope")
	wantProblem(t, "trust with a token", f.do("POST", "/api/v1/git-sources/"+apiSrc+"/host-key", `{"fingerprint":"SHA256:x"}`,
		map[string]string{"Authorization": "Bearer " + f.token(t, authz.ScopeAppsWrite)}, ""), 403, "session_required")

	// Git errors.
	f.git.set(nil, gitsrc.ErrAuth, nil)
	wantProblem(t, "detect with bad credentials", f.do("POST", "/api/v1/git-sources/"+shopSrc+"/detect", "", csrf, cookie), 422, "git_auth_failed")
	f.git.set(nil, nil, nil)
	rec = f.do("POST", "/api/v1/git-sources/"+apiSrc+"/test", "", csrf, cookie)
	m = decode(t, rec)
	hk, _ := m["host_key"].(map[string]any)
	if rec.Code != 200 || m["ok"] != false || hk["status"] != "unknown" || hk["fingerprint"] == "" {
		t.Fatalf("test with an unknown host key: %d %s", rec.Code, rec.Body)
	}

	// Without the app sandbox a plan that runs repository code cannot be built.
	o := f.appsOpt
	o.Available, o.Reason = false, "test reason: apps mode is off"
	d := f.deps
	d.Apps = apps.New(o)
	bo := f.buildsOpt
	bo.Targets = &fixtureTargets{sites: d.Sites, apps: d.Apps}
	d.Builds = builds.New(bo)
	h, _ := New(d)
	f.git.set(nil, nil, fstest.MapFS{"package.json": {Data: []byte(`{"scripts":{"build":"vite build"},"devDependencies":{"vite":"^7.0.0"}}`)}})
	req := httptest.NewRequest("POST", "/api/v1/git-sources/"+shopSrc+"/builds", nil)
	req.Header.Set("X-NPME-Request", "1")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	m = wantProblem(t, "build without sandbox", rec, 409, "apps_disabled")
	if m["hint"] != builds.NeedsSandboxText {
		t.Fatalf("hint %v", m["hint"])
	}

	// Build settings.
	wantProblem(t, "timeout 0", f.do("PUT", "/api/v1/settings/builds",
		`{"timeout_minutes":0,"workspace_max_mb":4096,"cache_max_mb":2048,"repo_max_mb":1024}`, csrf, cookie), 422, "validation_failed")
	wantProblem(t, "settings without settings:write", f.do("PUT", "/api/v1/settings/builds",
		`{"timeout_minutes":30,"workspace_max_mb":4096,"cache_max_mb":2048,"repo_max_mb":1024}`,
		map[string]string{"Authorization": "Bearer " + f.token(t, authz.ScopeSitesWrite)}, ""), 403, "missing_scope")
}
