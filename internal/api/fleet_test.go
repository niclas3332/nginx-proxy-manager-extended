package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
)

func TestFleetRoleSwitchGuard(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cookie := f.sessionCookie(t)
	const path = "/api/v1/fleet/role"
	if rec := f.do("PUT", path, `{"role":"controller"}`, csrfHdr, cookie); rec.Code != 200 {
		t.Fatalf("set controller: %d %s", rec.Code, rec.Body)
	}
	repo := fleetstore.NewRepo(f.deps.Store, nil)
	inst := fleetstore.Instance{ID: "i1", Name: "one", URL: "https://one.example.com/api/fleet/connect", HostKey: "SHA256:x", Priority: 1}
	if err := repo.CreateInstance(ctx, &inst); err != nil {
		t.Fatal(err)
	}
	if rec := f.do("PUT", path, `{"role":"off"}`, csrfHdr, cookie); rec.Code != 409 || decode(t, rec)["code"] != "fleet_role_in_use" {
		t.Fatalf("off with an instance: %d %s", rec.Code, rec.Body)
	}
	if role, _ := repo.Role(ctx); role != "controller" {
		t.Fatalf("role changed to %q", role)
	}
	if rec := f.do("GET", "/api/v1/fleet", "", nil, cookie); rec.Code != 200 || decode(t, rec)["role"] != "controller" {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
}

func TestFleetConnTextNeedsAdminHost(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	const path = "/api/v1/fleet/connection-text"
	if rec := f.do("POST", path, `{}`, csrfHdr, cookie); rec.Code != 409 || decode(t, rec)["code"] != "admin_host_required" {
		t.Fatalf("without admin host: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("POST", path, `{"preset":"deploy-site"}`, csrfHdr, cookie); rec.Code != 422 || decode(t, rec)["code"] != "invalid_input" {
		t.Fatalf("placeholder preset: %d %s", rec.Code, rec.Body)
	}
}

func TestFleetPrincipalCannotUseFleetOperations(t *testing.T) {
	f := newFixture(t)
	p := authz.Principal{Kind: authz.PrincipalFleet, UserID: "u1", TokenID: "t1", Label: "ctl (alice)",
		Grants: []authz.Grant{{Scope: authz.ScopeSettingsWrite, Kind: authz.KindAll, ID: "*"}}}
	for _, c := range []struct{ method, path, body string }{
		{"PUT", "/api/v1/fleet/controller", `{"preset":"full-admin"}`},
		{"DELETE", "/api/v1/fleet/controller", ""},
		{"GET", "/api/v1/fleet", ""},
		{"PUT", "/api/v1/fleet/settings", `{"offline_delay_minutes":5}`},
	} {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-NPME-Request", "1")
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req.WithContext(WithInProcessPrincipal(req.Context(), p)))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s: %d %s", c.method, c.path, rec.Code, rec.Body)
		}
	}
}
