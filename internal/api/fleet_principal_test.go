package api

import (
	"net/http"
	"net/http/httptest"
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
