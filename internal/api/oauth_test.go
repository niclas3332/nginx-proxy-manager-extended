package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"golang.org/x/oauth2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/oauth"
)

func TestOAuthEndpoints(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	const issuer, resource, redirect = "https://npme.example.test", "https://npme.example.test/mcp", "https://app.example.com/cb"
	svc := oauth.New(oauth.Options{Store: f.deps.Store, Tokens: f.deps.Tokens, Events: f.deps.Events, Now: f.deps.Now,
		Log: f.deps.Log, Version: "test",
		Audit: func(ctx context.Context, actor authz.Principal, ip, action, kind, id string, details map[string]any) {
			f.deps.record(ctx, actor, ip, action, kind, id, details)
		}})
	f.deps.OAuth = svc
	inner, _ := New(f.deps)
	f.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Test-Admin") == "1" {
			r = r.WithContext(WithAdminRequest(r.Context(), "npme.example.test", issuer))
		}
		inner.ServeHTTP(w, r)
	})
	session := f.sessionCookie(t)
	do := func(method, path, body string, admin bool, cookie string, hdr map[string]string) *httptest.ResponseRecorder {
		h := map[string]string{"X-NPME-Request": "1"}
		if admin {
			h["X-Test-Admin"] = "1"
		}
		for k, v := range hdr {
			h[k] = v
		}
		return f.do(method, path, body, h, cookie)
	}
	wantProblem := func(rec *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		if rec.Code != status || decode(t, rec)["code"] != code {
			t.Fatalf("want %d %s, got %d %s", status, code, rec.Code, rec.Body)
		}
	}

	raw, oe := svc.Register(ctx, []byte(`{"client_name":"Example agent","redirect_uris":["`+redirect+`"]}`), "192.0.2.5")
	if oe != nil {
		t.Fatal(oe)
	}
	var reg struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(raw, &reg); err != nil {
		t.Fatal(err)
	}
	authorize := func(scope string) (id, verifier string) {
		t.Helper()
		verifier = oauth2.GenerateVerifier()
		q := url.Values{"response_type": {"code"}, "client_id": {reg.ClientID}, "redirect_uri": {redirect}, "state": {"st"},
			"code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}, "code_challenge_method": {"S256"}, "scope": {scope}}
		id, page := svc.Authorize(ctx, issuer, resource, q, "192.0.2.5")
		if page != nil {
			t.Fatalf("authorize: %+v", page)
		}
		return id, verifier
	}
	id, verifier := authorize("hosts:read tokens:write other:thing")
	reqPath := "/api/v1/oauth/requests/" + id
	approve := `{"scopes":["hosts:read"],"expires_in_days":30}`

	// Only a session through the admin host can see and decide a request.
	wantProblem(do("GET", reqPath, "", false, session, nil), 409, "oauth_unavailable")
	wantProblem(do("POST", reqPath+"/approve", approve, false, session, nil), 409, "oauth_unavailable")
	tok := f.token(t, authz.ScopeTokensWrite)
	wantProblem(do("POST", reqPath+"/approve", approve, true, "", map[string]string{"Authorization": "Bearer " + tok}), 403, "session_required")
	wantProblem(f.do("POST", reqPath+"/approve", approve, map[string]string{"X-Test-Admin": "1"}, session), 403, "csrf_header_missing")

	// The requested sensitive scope is listed but not ticked.
	rec := do("GET", reqPath, "", true, session, nil)
	m := decode(t, rec)
	str := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	if rec.Code != 200 || str(m["requested_scopes"]) != `["hosts:read","tokens:write"]` || str(m["preselected_scopes"]) != `["hosts:read"]` ||
		str(m["unknown_scopes"]) != `["other:thing"]` || m["resource"] != resource {
		t.Fatalf("request: %d %s", rec.Code, rec.Body)
	}
	if c := m["client"].(map[string]any); c["kind"] != "dcr" || c["verified_host"] != "" || c["redirect_host"] != "app.example.com" || c["localhost_only"] != false {
		t.Fatalf("client: %v", c)
	}

	// Approve, then the client exchanges the code for a grant.
	rec = do("POST", reqPath+"/approve", approve, true, session, nil)
	to, _ := decode(t, rec)["redirect_to"].(string)
	back, _ := url.Parse(to)
	if rec.Code != 200 || !strings.HasPrefix(to, redirect+"?") || back.Query().Get("iss") != issuer {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	wantProblem(do("POST", reqPath+"/approve", approve, true, session, nil), 404, "oauth_request_missing")
	tr, oe := svc.Token(ctx, resource, url.Values{"grant_type": {"authorization_code"}, "client_id": {reg.ClientID},
		"code": {back.Query().Get("code")}, "code_verifier": {verifier}, "redirect_uri": {redirect}}, oauth.Basic{}, "192.0.2.5")
	if oe != nil {
		t.Fatal(oe)
	}

	// Deny answers access_denied to the client.
	id, _ = authorize("")
	if m := decode(t, do("GET", "/api/v1/oauth/requests/"+id, "", true, session, nil)); len(m["preselected_scopes"].([]any)) == 0 ||
		slices.Contains(m["preselected_scopes"].([]any), any("tokens:write")) {
		t.Fatalf("preset preselection: %v", m["preselected_scopes"])
	}
	rec = do("POST", "/api/v1/oauth/requests/"+id+"/deny", "", true, session, nil)
	if to, _ := decode(t, rec)["redirect_to"].(string); rec.Code != 200 || !strings.Contains(to, "error=access_denied") {
		t.Fatalf("deny: %d %s", rec.Code, rec.Body)
	}

	// Settings and clients.
	m = decode(t, do("GET", "/api/v1/settings/oauth", "", true, session, nil))
	if m["enabled"] != true || m["issuer"] != issuer || m["mcp_url"] != resource {
		t.Fatalf("settings: %v", m)
	}
	rec = do("GET", "/api/v1/oauth/clients", "", false, session, nil)
	clients, _ := decode(t, rec)["clients"].([]any)
	if rec.Code != 200 || len(clients) != 1 || clients[0].(map[string]any)["active_grants"] != float64(1) {
		t.Fatalf("clients: %d %s", rec.Code, rec.Body)
	}

	// Deleting the client revokes its grant (dry run first); a caller without the grant's scopes cannot.
	clientPath := "/api/v1/oauth/clients/" + url.PathEscape(reg.ClientID)
	bearer := map[string]string{"Authorization": "Bearer " + tok}
	wantProblem(do("DELETE", clientPath+"?dry_run=true", "", false, "", bearer), 403, "grant_exceeds_own")
	wantProblem(do("DELETE", clientPath, "", false, "", bearer), 403, "grant_exceeds_own")
	if m := decode(t, do("DELETE", clientPath+"?dry_run=true", "", false, session, nil)); m["revoked_grants"] != float64(1) || m["dry_run"] != true {
		t.Fatalf("delete dry run: %v", m)
	}
	if _, err := svc.Authenticate(ctx, tr.AccessToken, resource, "192.0.2.5"); err != nil {
		t.Fatalf("dry run revoked the grant: %v", err)
	}
	if m := decode(t, do("DELETE", clientPath, "", false, session, nil)); m["revoked_grants"] != float64(1) {
		t.Fatalf("delete: %v", m)
	}
	if _, err := svc.Authenticate(ctx, tr.AccessToken, resource, "192.0.2.5"); err == nil {
		t.Fatal("grant still valid after the client was deleted")
	}
	wantProblem(do("DELETE", clientPath, "", false, session, nil), 404, "not_found")

	// Turning OAuth off closes the consent operations.
	rec = do("PUT", "/api/v1/settings/oauth", `{"enabled":false,"dynamic_registration":true,"client_metadata_documents":true}`, false, session, nil)
	if rec.Code != 200 || decode(t, rec)["enabled"] != false {
		t.Fatalf("update settings: %d %s", rec.Code, rec.Body)
	}
	wantProblem(do("GET", "/api/v1/oauth/requests/x", "", true, session, nil), 409, "oauth_unavailable")

	entries, err := f.deps.Audit.List(ctx, 200, nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Action] = true
	}
	for _, want := range []string{"oauth.client_registered", "oauth.grant_approved", "oauth.grant_denied", "oauth.client_deleted", "settings.oauth_updated"} {
		if !seen[want] {
			t.Errorf("audit %s missing", want)
		}
	}
}
