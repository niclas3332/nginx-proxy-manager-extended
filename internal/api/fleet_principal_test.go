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
