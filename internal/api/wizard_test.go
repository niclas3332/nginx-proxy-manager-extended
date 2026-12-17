package api

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/wizard"
)

func TestSetupWizardEndpoints(t *testing.T) {
	ctx := context.Background()
	f := newFixtureWith(t, false)
	root := t.TempDir()
	lookups := 0
	d := f.deps
	d.Checker = &wizard.Checker{ACMERoot: root, Nginx: true, Lookup: func(context.Context, string) ([]netip.Addr, error) {
		lookups++
		return nil, errors.New("no such host")
	}}
	f.handler, _ = New(d)
	f.deps = d

	code, err := f.deps.Setup.RotateCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rec := f.do("POST", "/api/v1/setup/claim", claimBody(code, "admin", testPassword), reqHdr(), "")
	if rec.Code != 201 {
		t.Fatalf("claim: %d %s", rec.Code, rec.Body)
	}
	cookie := sessionCookieOf(t, rec)
	user, _, err := f.deps.Users.GetByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	f.userID = user.ID

	if rec := f.do("GET", "/api/v1/auth/me", "", nil, cookie); rec.Code != 200 || decode(t, rec)["setup_wizard"] != "in_progress" {
		t.Fatalf("me after claim: %d %s", rec.Code, rec.Body)
	}
	const path = "/api/v1/setup/wizard"
	rec = f.do("GET", path, "", nil, cookie)
	if rec.Code != 200 {
		t.Fatalf("get wizard: %d %s", rec.Code, rec.Body)
	}
	if m := decode(t, rec); m["status"] != "in_progress" || m["admin_host"] != nil || m["admin_port_access"] != "network" {
		t.Fatalf("get wizard: %s", rec.Body)
	}
	rec = f.do("PUT", path, `{"status":"in_progress","domain":"NPME.Example.Test"}`, csrfHdr, cookie)
	if rec.Code != 200 || decode(t, rec)["domain"] != "npme.example.test" {
		t.Fatalf("put domain: %d %s", rec.Code, rec.Body)
	}
	for _, domain := range []string{"*.example.test", "10.0.0.10", "example.test/x"} {
		rec := f.do("PUT", path, `{"status":"in_progress","domain":"`+domain+`"}`, csrfHdr, cookie)
		if rec.Code != 422 || decode(t, rec)["code"] != "invalid_input" {
			t.Errorf("put %q: %d %s", domain, rec.Code, rec.Body)
		}
	}
	for _, domain := range []string{"localhost", "npme.localhost", "10.0.0.10"} {
		rec := f.do("POST", path+"/domain-check", `{"domain":"`+domain+`"}`, csrfHdr, cookie)
		if rec.Code != 422 || decode(t, rec)["code"] != "invalid_input" {
			t.Errorf("domain check %q: %d %s", domain, rec.Code, rec.Body)
		}
	}
	if entries, _ := os.ReadDir(root); lookups != 0 || len(entries) != 0 {
		t.Fatalf("rejected domains reached the check: %d lookups, %v", lookups, entries)
	}

	if rec := f.do("PUT", path, `{"status":"skipped"}`, csrfHdr, cookie); rec.Code != 200 || decode(t, rec)["domain"] != "npme.example.test" {
		t.Fatalf("skip: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("GET", "/api/v1/auth/me", "", nil, cookie); decode(t, rec)["setup_wizard"] != "skipped" {
		t.Fatalf("me after skip: %s", rec.Body)
	}
	entries, err := f.deps.Audit.List(ctx, 1, nil)
	if err != nil || len(entries) != 1 || entries[0].Action != "setup.wizard_updated" || entries[0].Details["status"] != "skipped" {
		t.Fatalf("audit: %+v %v", entries, err)
	}

	bearer := tokenWith(t, f, authz.Grant{Scope: authz.ScopeSettingsWrite, Kind: authz.KindAll, ID: "*"})
	if rec := f.do("GET", path, "", bearer, ""); rec.Code != 403 || decode(t, rec)["code"] != "session_required" {
		t.Fatalf("token: %d %s", rec.Code, rec.Body)
	}

	// An instance claimed before the wizard existed has no state: completed, never sent into the wizard.
	pre := newFixture(t)
	if rec := pre.do("GET", "/api/v1/auth/me", "", nil, pre.sessionCookie(t)); decode(t, rec)["setup_wizard"] != "completed" {
		t.Fatalf("pre-P8 me: %s", rec.Body)
	}
}
