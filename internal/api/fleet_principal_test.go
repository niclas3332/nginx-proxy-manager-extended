package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

func TestSessionOnlyRejectsFleet(t *testing.T) {
	f := newFixture(t)
	p := authz.Principal{Kind: authz.PrincipalFleet, UserID: "u1", TokenID: "t1", Label: "ctl (alice)",
		Grants: []authz.Grant{{Scope: authz.ScopeSettingsWrite, Kind: authz.KindAll, ID: "*"}}}
	req := httptest.NewRequest("POST", "/api/v1/auth/totp/enroll", nil)
	req.Header.Set("X-NPME-Request", "1")
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req.WithContext(WithInProcessPrincipal(req.Context(), p)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
}

// A controller session user may trust a git host key through the fleet (FleetSession); other session-only operations
// and fleet principals without a controller session stay refused.
func TestFleetSessionOnlyFleetSessionOps(t *testing.T) {
	f := newFixture(t)
	p := authz.Principal{Kind: authz.PrincipalFleet, UserID: "u1", TokenID: "t1", Label: "ctl (alice)",
		Grants: []authz.Grant{{Scope: authz.ScopeAppsWrite, Kind: authz.KindAll, ID: "*"}, {Scope: authz.ScopeSettingsWrite, Kind: authz.KindAll, ID: "*"}}}
	call := func(p authz.Principal, path, body string) string {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		req.Header.Set("X-NPME-Request", "1")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req.WithContext(WithInProcessPrincipal(req.Context(), p)))
		return rec.Body.String()
	}
	trust := "/api/v1/git-sources/00000000-0000-7000-8000-000000000000/host-key"
	if b := call(p, trust, `{"fingerprint":"SHA256:x"}`); !strings.Contains(b, "session_required") {
		t.Fatalf("without a controller session: %s", b)
	}
	s := p
	s.ControllerSession = true
	if b := call(s, trust, `{"fingerprint":"SHA256:x"}`); strings.Contains(b, "session_required") {
		t.Fatalf("with a controller session: %s", b)
	}
	if b := call(s, "/api/v1/auth/totp/enroll", ""); !strings.Contains(b, "session_required") {
		t.Fatalf("another session-only operation: %s", b)
	}
}

// TestFleetSessionAccountAndRestore: the account, restore and wizard operations admit a controller session with their
// scope; pairing steps never.
func TestFleetSessionAccountAndRestore(t *testing.T) {
	f := newFixture(t)
	do := func(method, path string, p authz.Principal) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("X-NPME-Request", "1")
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req.WithContext(WithInProcessPrincipal(req.Context(), p)))
		return rec
	}
	sess := authz.Principal{Kind: authz.PrincipalFleet, UserID: "u1", TokenID: "t1", Label: "ctl (alice)",
		Grants: []authz.Grant{{Scope: authz.ScopeSettingsWrite, Kind: authz.KindAll, ID: "*"}}, ControllerSession: true}
	if rec := do("GET", "/api/v1/auth/passkeys", sess); rec.Code != http.StatusOK {
		t.Fatalf("passkeys with a controller session: %d %s", rec.Code, rec.Body)
	}
	for _, path := range []string{"/api/v1/auth/passkeys/registration", "/api/v1/auth/totp/confirm", "/api/v1/auth/logout"} {
		if rec := do("POST", path, sess); rec.Code != http.StatusForbidden || decode(t, rec)["code"] != "session_required" {
			t.Fatalf("%s with a controller session: %d %s", path, rec.Code, rec.Body)
		}
	}
	none := sess
	none.Grants = nil
	for _, c := range [][2]string{{"GET", "/api/v1/backups/restore"}, {"POST", "/api/v1/setup/wizard/domain-check"}} {
		if rec := do(c[0], c[1], none); rec.Code != http.StatusForbidden || decode(t, rec)["code"] != "missing_scope" {
			t.Fatalf("%s without settings:write: %d %s", c[1], rec.Code, rec.Body)
		}
	}
}
