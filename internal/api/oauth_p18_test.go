package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/oauth"
)

func TestOAuthClientsAndBrowserMode(t *testing.T) {
	f := newFixture(t)
	f.deps.OAuth = oauth.New(oauth.Options{Store: f.deps.Store, Tokens: f.deps.Tokens, Now: f.deps.Now, Log: f.deps.Log, Version: "test"})
	f.handler, _ = New(f.deps)
	session := f.sessionCookie(t)
	hdr := map[string]string{"X-NPME-Request": "1"}

	body := `{"name":"Team agent","redirect_uris":["https://agent.example.com/cb"]}`
	tok := f.token(t, authz.ScopeTokensWrite)
	if rec := f.do("POST", "/api/v1/oauth/clients", body, map[string]string{"Authorization": "Bearer " + tok}, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("without settings:write: %d %s", rec.Code, rec.Body)
	}
	rec := f.do("POST", "/api/v1/oauth/clients", body, hdr, session)
	m := decode(t, rec)
	secret, _ := m["client_secret"].(string)
	client, _ := m["client"].(map[string]any)
	if rec.Code != http.StatusCreated || !strings.HasPrefix(secret, "npmocs_") || client["kind"] != "confidential" {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("GET", "/api/v1/oauth/clients", "", hdr, session)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), secret) || !strings.Contains(rec.Body.String(), `"kind":"confidential"`) {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}

	put := func(origins string) *http.Response {
		return f.do("PUT", "/api/v1/settings/oauth", `{"enabled":true,"dynamic_registration":true,"client_metadata_documents":true,"mcp_cors_origins":`+origins+`}`,
			hdr, session).Result()
	}
	if res := put(`["https://example.com/path"]`); res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("origin with path: %d", res.StatusCode)
	}
	if res := put(`["HTTP://localhost:6274"]`); res.StatusCode != 200 {
		t.Fatalf("save origins: %d", res.StatusCode)
	}
	if got := f.deps.OAuth.CORSOrigins(t.Context()); len(got) != 1 || got[0] != "http://localhost:6274" {
		t.Fatalf("stored origins %v", got)
	}
}
