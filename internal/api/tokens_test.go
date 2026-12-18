package api

import (
	"context"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

func (f *fixture) sessionCookie(t *testing.T) string {
	t.Helper()
	cookie, _, err := f.deps.Sessions.Create(context.Background(), f.userID, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	return cookie
}

func TestCreateTokenFromPreset(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	hdr := map[string]string{"X-NPME-Request": "1"}

	rec := f.do("POST", "/api/v1/tokens", `{"name":"ci","preset":"deploy-site","preset_resource_id":"shop"}`, hdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	m := decode(t, rec)
	plain, _ := m["token"].(string)
	if !strings.HasPrefix(plain, "npme_") || m["warning"] == "" {
		t.Fatalf("body %s", rec.Body)
	}
	grants, _ := m["grants"].([]any)
	if len(grants) != 3 {
		t.Fatalf("grants %v", m["grants"])
	}
	for _, g := range grants {
		gm := g.(map[string]any)
		if gm["kind"] != "site" || gm["id"] != "shop" {
			t.Fatalf("grant %v", gm)
		}
	}

	rec = f.do("GET", "/api/v1/tokens", "", nil, cookie)
	if rec.Code != 200 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), plain) || strings.Contains(rec.Body.String(), strings.SplitN(plain, "_", 3)[2]) {
		t.Fatalf("list leaks the secret: %s", rec.Body)
	}
	if !strings.Contains(rec.Body.String(), m["id"].(string)) {
		t.Fatalf("created token missing from list: %s", rec.Body)
	}
}

func TestCreateTokenDeployAppPreset(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	const appID = "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"
	rec := f.do("POST", "/api/v1/tokens", `{"name":"ci","preset":"deploy-app","preset_resource_id":"`+appID+`"}`,
		map[string]string{"X-NPME-Request": "1"}, cookie)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	grants, _ := decode(t, rec)["grants"].([]any)
	if len(grants) != 3 {
		t.Fatalf("grants %v", grants)
	}
	for _, g := range grants {
		if gm := g.(map[string]any); gm["kind"] != "app" || gm["id"] != appID {
			t.Fatalf("grant %v", gm)
		}
	}
}

func TestCreateTokenExceedingOwnGrants(t *testing.T) {
	f := newFixture(t)
	plain, _, err := f.deps.Tokens.Create(context.Background(), authz.SessionPrincipal(f.userID, "admin"), "mgr",
		[]authz.Grant{{Scope: authz.ScopeTokensWrite, Kind: authz.KindAll, ID: "*"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := f.do("POST", "/api/v1/tokens", `{"name":"x","grants":[{"scope":"hosts:read","kind":"*","id":"*"}]}`,
		map[string]string{"Authorization": "Bearer " + plain}, "")
	if rec.Code != 403 || decode(t, rec)["code"] != "grant_exceeds_own" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestRevokedTokenGets401(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	hdr := map[string]string{"X-NPME-Request": "1"}
	rec := f.do("POST", "/api/v1/tokens", `{"name":"tmp","grants":[{"scope":"tokens:read","kind":"*","id":"*"}]}`, hdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	m := decode(t, rec)
	bearer := map[string]string{"Authorization": "Bearer " + m["token"].(string)}
	if rec := f.do("GET", "/api/v1/tokens", "", bearer, ""); rec.Code != 200 {
		t.Fatalf("before revoke: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("DELETE", "/api/v1/tokens/"+m["id"].(string), "", hdr, cookie); rec.Code != 204 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("GET", "/api/v1/tokens", "", bearer, ""); rec.Code != 401 {
		t.Fatalf("after revoke: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("DELETE", "/api/v1/tokens/doesnotexist", "", hdr, cookie)
	if rec.Code != 404 || decode(t, rec)["code"] != "token_not_found" {
		t.Fatalf("unknown: %d %s", rec.Code, rec.Body)
	}
}

func TestTokenScopes(t *testing.T) {
	f := newFixture(t)
	rec := f.do("GET", "/api/v1/tokens/scopes", "", nil, f.sessionCookie(t))
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	scopes, _ := decode(t, rec)["scopes"].([]any)
	if len(scopes) != len(authz.AllScopes) {
		t.Fatalf("got %d scopes, want %d", len(scopes), len(authz.AllScopes))
	}
	for i, s := range scopes {
		m := s.(map[string]any)
		if m["scope"] != string(authz.AllScopes[i]) || m["description"] == "" {
			t.Fatalf("scope %d: %v", i, m)
		}
		if m["scope"] == string(authz.ScopeHostsSnippets) && m["sensitive"] != true {
			t.Fatalf("hosts:snippets not sensitive: %v", m)
		}
	}
}

func TestRevokeTokenNeedsCoveringGrants(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	hdr := map[string]string{"X-NPME-Request": "1"}
	rec := f.do("POST", "/api/v1/tokens",
		`{"name":"a","grants":[{"scope":"tokens:write","kind":"*","id":"*"},{"scope":"tokens:read","kind":"*","id":"*"}]}`, hdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("create a: %d %s", rec.Code, rec.Body)
	}
	a := decode(t, rec)["token"].(string)
	rec = f.do("POST", "/api/v1/tokens", `{"name":"b","grants":[{"scope":"hosts:write","kind":"*","id":"*"}]}`, hdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("create b: %d %s", rec.Code, rec.Body)
	}
	bm := decode(t, rec)
	bID, bBearer := bm["id"].(string), map[string]string{"Authorization": "Bearer " + bm["token"].(string)}

	rec = f.do("DELETE", "/api/v1/tokens/"+bID, "", map[string]string{"Authorization": "Bearer " + a}, "")
	if rec.Code != 403 || decode(t, rec)["code"] != "grant_exceeds_own" {
		t.Fatalf("revoke by a: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("GET", "/api/v1/hosts", "", bBearer, ""); rec.Code == 401 {
		t.Fatalf("b was revoked: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("DELETE", "/api/v1/tokens/"+bID, "", hdr, cookie); rec.Code != 204 {
		t.Fatalf("revoke by session: %d %s", rec.Code, rec.Body)
	}
}
