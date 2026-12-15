package api

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
)

var csrfHdr = map[string]string{"X-NPME-Request": "1"}

func TestAccessListHidesHashes(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	rec := f.do("POST", "/api/v1/access-lists",
		`{"name":"staff","satisfy":"all","users":[{"username":"alice","password":"s3cret-pass"}]}`, csrfHdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec)["access_list"].(map[string]any)["id"].(string)
	for name, r := range map[string]string{"create": rec.Body.String(), "get": f.do("GET", "/api/v1/access-lists/"+id, "", nil, cookie).Body.String(),
		"list": f.do("GET", "/api/v1/access-lists", "", nil, cookie).Body.String()} {
		if !strings.Contains(r, "alice") || strings.Contains(r, "$2a$") || strings.Contains(r, "s3cret") || strings.Contains(r, "password") {
			t.Fatalf("%s leaks or misses data: %s", name, r)
		}
	}
	rec = f.do("POST", "/api/v1/access-lists",
		`{"name":"x","satisfy":"all","users":[{"username":"a","password_hash":"$2a$10$x"}]}`, csrfHdr, cookie)
	if rec.Code != 422 && rec.Code != 400 {
		t.Fatalf("password_hash accepted: %d %s", rec.Code, rec.Body)
	}
}

func TestDeleteInUseNetwork(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	rec := f.do("POST", "/api/v1/networks", `{"name":"office","cidrs":["10.1.0.0/16"]}`, csrfHdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("create network: %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec)["network"].(map[string]any)["id"].(string)
	rec = f.do("POST", "/api/v1/hosts",
		`{"name":"a","kind":"proxy","domains":["a.example.com"],"proxy":{"scheme":"http","forward_host":"app","forward_port":8080},`+
			`"network":{"mode":"custom","network_ids":["`+id+`"]}}`, csrfHdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("create host: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("DELETE", "/api/v1/networks/"+id, "", csrfHdr, cookie)
	if rec.Code != 409 || decode(t, rec)["code"] != "in_use" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestProxyProfileNeedsSettingsWrite(t *testing.T) {
	f := newFixture(t)
	bearer := tokenWith(t, f, authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindAll, ID: "*"})
	rec := f.do("POST", "/api/v1/proxy-profiles",
		`{"name":"p","kind":"generic","header":"X-Forwarded-For","cidrs":["10.0.0.0/8"],"enabled":true}`, bearer, "")
	if rec.Code != 403 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

// Grants on a single host must not pass the checks that need host "*".
func TestWildcardScopeChecks(t *testing.T) {
	f := newFixture(t)
	d := f.deps
	d.Nginx = &nginx.Controller{Manager: nginx.NewManager(filepath.Join(t.TempDir(), "nginx"), nil)}
	h, _ := New(d)
	f2 := *f
	f2.handler = h

	one := func(scope authz.Scope) map[string]string {
		return tokenWith(t, &f2, authz.Grant{Scope: scope, Kind: authz.KindHost, ID: "some-host"})
	}
	for _, c := range []struct {
		name, method, path, body string
		hdr                      map[string]string
	}{
		{"create access list", "POST", "/api/v1/access-lists", `{"name":"a","satisfy":"all"}`, one(authz.ScopeHostsWrite)},
		{"create network", "POST", "/api/v1/networks", `{"name":"n","cidrs":["10.0.0.0/8"]}`, one(authz.ScopeHostsWrite)},
		{"delete network", "DELETE", "/api/v1/networks/x", "", one(authz.ScopeHostsDelete)},
		{"nginx config", "GET", "/api/v1/nginx/config", "", one(authz.ScopeHostsSnippets)},
	} {
		rec := f2.do(c.method, c.path, c.body, c.hdr, "")
		if rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
			t.Errorf("%s: %d %s", c.name, rec.Code, rec.Body)
		}
	}
}
