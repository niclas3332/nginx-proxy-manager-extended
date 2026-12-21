package api

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/domainexp"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

type domainHosts []hosts.Host

func (d domainHosts) ListHosts(context.Context) ([]hosts.Host, error) { return d, nil }

func TestDomainExpiry(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	now := time.Now()
	f.deps.Domains = domainexp.New(domainexp.Options{Store: f.deps.Store, Audit: f.deps.Audit, Now: func() time.Time { return now },
		Hosts: domainHosts{{ID: "h1", Domains: []string{"www.example.com"}}, {ID: "h2", Domains: []string{"other.org", "a.example.com"}}}})
	f.handler, _ = New(f.deps)
	res := map[string]domainexp.Result{
		"example.com": {ExpiresAt: now.Add(10 * 24 * time.Hour).UnixMilli(), CheckedAt: now.UnixMilli(), State: "ok", Registrar: "R"},
		"other.org":   {CheckedAt: now.UnixMilli(), State: "unknown", Note: domainexp.NoExpiryNote},
	}
	b, _ := json.Marshal(res)
	if err := f.deps.Store.KVSet(ctx, "domains.expiry", string(b)); err != nil {
		t.Fatal(err)
	}
	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	do := func(method, path, body string, want int) map[string]any {
		t.Helper()
		rec := f.do(method, path, body, csrf, cookie)
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
		return decode(t, rec)
	}

	all := do("GET", "/api/v1/domains/expiry", "", 200)
	items := all["items"].([]any)
	if all["enabled"] != true || all["warn_days"] != 30.0 || len(items) != 2 {
		t.Fatalf("all = %v", all)
	}
	first := items[0].(map[string]any)
	if first["domain"] != "example.com" || first["days_left"] != 9.0 || len(first["hosts"].([]any)) != 2 {
		t.Fatalf("first = %v", first)
	}

	// a token for host h1 sees only its domain and only its host
	tok := tokenWith(t, f, authz.Grant{Scope: authz.ScopeHostsRead, Kind: authz.KindHost, ID: "h1"})
	rec := f.do("GET", "/api/v1/domains/expiry", "", tok, "")
	if rec.Code != 200 {
		t.Fatalf("scoped token: %d %s", rec.Code, rec.Body)
	}
	m := decode(t, rec)
	its := m["items"].([]any)
	if len(its) != 1 {
		t.Fatalf("scoped items = %v", its)
	}
	hs := its[0].(map[string]any)["hosts"].([]any)
	if len(hs) != 1 || hs[0].(map[string]any)["id"] != "h1" {
		t.Fatalf("scoped hosts = %v", hs)
	}
	if rec := f.do("GET", "/api/v1/settings/domains", "", tok, ""); rec.Code != 403 {
		t.Fatalf("settings with a host grant: %d", rec.Code)
	}

	// settings
	if s := do("GET", "/api/v1/settings/domains", "", 200); s["enabled"] != true || s["warn_days"] != 30.0 {
		t.Fatalf("settings = %v", s)
	}
	do("PUT", "/api/v1/settings/domains", `{"enabled":true,"warn_days":0}`, 422)
	if s := do("PUT", "/api/v1/settings/domains?dry_run=true", `{"enabled":false,"warn_days":60}`, 200); s["dry_run"] != true {
		t.Fatalf("dry run = %v", s)
	}
	if s := do("GET", "/api/v1/settings/domains", "", 200); s["enabled"] != true {
		t.Fatalf("dry run saved: %v", s)
	}
	do("PUT", "/api/v1/settings/domains", `{"enabled":true,"warn_days":45}`, 200)
	if s := do("GET", "/api/v1/settings/domains", "", 200); s["warn_days"] != 45.0 {
		t.Fatalf("settings after update = %v", s)
	}

	// manual check: 202, 2 per minute
	for i := 0; i < 2; i++ {
		if m := do("POST", "/api/v1/domains/expiry/check", "", 202); m["started"] != true {
			t.Fatalf("check %d: %v", i, m)
		}
	}
	do("POST", "/api/v1/domains/expiry/check", "", 429)
	do("PUT", "/api/v1/settings/domains", `{"enabled":false,"warn_days":45}`, 200)
	if off := do("GET", "/api/v1/domains/expiry", "", 200); off["enabled"] != false || len(off["items"].([]any)) != 0 {
		t.Fatalf("off = %v", off)
	}
}
