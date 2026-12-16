package api

import (
	"context"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

func TestAuditListNewestFirstWithLimit(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	hdr := map[string]string{"X-NPME-Request": "1"}
	for _, name := range []string{"one", "two"} {
		rec := f.do("POST", "/api/v1/tokens", `{"name":"`+name+`","grants":[{"scope":"tokens:read","kind":"*","id":"*"}]}`, hdr, cookie)
		if rec.Code != 201 {
			t.Fatalf("create: %d %s", rec.Code, rec.Body)
		}
	}

	rec := f.do("GET", "/api/v1/audit", "", nil, cookie)
	if rec.Code != 200 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	entries, _ := decode(t, rec)["entries"].([]any)
	if len(entries) != 2 {
		t.Fatalf("entries %v", entries)
	}
	first := entries[0].(map[string]any)
	if first["action"] != "token.created" || first["details"].(map[string]any)["name"] != "two" {
		t.Fatalf("not newest first: %v", entries)
	}

	rec = f.do("GET", "/api/v1/audit?limit=1", "", nil, cookie)
	if entries, _ := decode(t, rec)["entries"].([]any); rec.Code != 200 || len(entries) != 1 {
		t.Fatalf("limit=1: %d %s", rec.Code, rec.Body)
	}
}

func TestAuditRequiresScope(t *testing.T) {
	f := newFixture(t)
	tok := f.token(t, authz.ScopeTokensRead)
	rec := f.do("GET", "/api/v1/audit", "", map[string]string{"Authorization": "Bearer " + tok}, "")
	if rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestAuditFilters(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	admin := authz.SessionPrincipal(f.userID, "admin")
	for _, e := range [][3]string{{"host.created", "host", "h1"}, {"host.updated", "host", "h1"}, {"token.created", "token", "t1"}} {
		if err := f.deps.Audit.Record(ctx, admin, "127.0.0.1", e[0], e[1], e[2], nil); err != nil {
			t.Fatal(err)
		}
	}
	cookie := f.sessionCookie(t)
	for query, want := range map[string]int{
		"action=host.":                         2,
		"target_id=t1":                         1,
		"target_kind=host&action=host.updated": 1,
	} {
		rec := f.do("GET", "/api/v1/audit?"+query, "", nil, cookie)
		if entries, _ := decode(t, rec)["entries"].([]any); rec.Code != 200 || len(entries) != want {
			t.Fatalf("%s: want %d entries, got %d %s", query, want, rec.Code, rec.Body)
		}
	}
}
