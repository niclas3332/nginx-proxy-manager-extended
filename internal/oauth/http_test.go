package oauth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

func TestOAuthHTTP(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(ctx, config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	svc := New(Options{Store: s, Tokens: authz.NewTokens(s, time.Now), Version: "test"})
	var admin atomic.Bool
	admin.Store(true)
	srv := httptest.NewTLSServer(svc.Handler(func(r *http.Request) (string, bool) {
		return "https://" + r.Host, admin.Load()
	}))
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	do := func(method, path, body, contentType string, hdr map[string]string) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, b
	}
	oauthErr := func(b []byte) string {
		var v struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &v)
		return v.Error
	}

	// Metadata passes the go-sdk client checks (resource and issuer match the URLs the client used).
	prm, err := oauthex.GetProtectedResourceMetadata(ctx, srv.URL+PathProtectedResource, srv.URL+"/mcp", client)
	if err != nil || !slices.Equal(prm.AuthorizationServers, []string{srv.URL}) || !slices.Contains(prm.ScopesSupported, "offline_access") ||
		!slices.Contains(prm.ScopesSupported, "hosts:read") {
		t.Fatalf("protected resource metadata: %+v %v", prm, err)
	}
	asm, err := oauthex.GetAuthServerMeta(ctx, srv.URL+PathAuthServer, srv.URL, client)
	if err != nil || asm == nil || !slices.Equal(asm.CodeChallengeMethodsSupported, []string{"S256"}) ||
		!asm.AuthorizationResponseIssParameterSupported || !asm.ClientIDMetadataDocumentSupported ||
		asm.RegistrationEndpoint != srv.URL+PathRegister || asm.TokenEndpoint != srv.URL+PathToken ||
		!slices.Equal(asm.TokenEndpointAuthMethodsSupported, []string{"none", "client_secret_basic", "client_secret_post"}) {
		t.Fatalf("authorization server metadata: %+v %v", asm, err)
	}
	res, b := do("GET", PathAuthServer, "", "", nil)
	if res.Header.Get("Access-Control-Allow-Origin") != "*" || !strings.Contains(string(b), `"revocation_endpoint":"`+srv.URL+PathRevoke+`"`) {
		t.Fatalf("metadata headers/body: %v %s", res.Header, b)
	}
	if res, _ := do("OPTIONS", PathToken, "", "", nil); res.StatusCode != 204 || res.Header.Get("Access-Control-Allow-Origin") != "*" ||
		!strings.Contains(res.Header.Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Fatalf("preflight: %d %v", res.StatusCode, res.Header)
	}
	if _, err := svc.SetSettings(ctx, Settings{Enabled: true, ClientMetadataDocuments: true}); err != nil {
		t.Fatal(err)
	}
	if _, b := do("GET", PathAuthServer, "", "", nil); strings.Contains(string(b), "registration_endpoint") {
		t.Fatalf("registration endpoint while DCR is off: %s", b)
	}
	if _, err := svc.SetSettings(ctx, defaultSettings()); err != nil {
		t.Fatal(err)
	}

	// Without the admin origin every endpoint is a 404 with OAuth error JSON.
	admin.Store(false)
	res, b = do("GET", PathAuthServer, "", "", nil)
	if res.StatusCode != 404 || oauthErr(b) != "invalid_request" || res.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("without admin request: %d %s", res.StatusCode, b)
	}
	admin.Store(true)

	// Authorize: an unknown client gets a text page, never a redirect; a valid request goes to the consent page.
	res, b = do("GET", PathAuthorize+"?response_type=code&client_id=nope&redirect_uri="+url.QueryEscape("https://evil.example.com/cb"), "", "", nil)
	if res.StatusCode != 400 || res.Header.Get("Location") != "" || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/plain") ||
		!strings.Contains(string(b), "invalid_client") {
		t.Fatalf("authorize unknown client: %d %v %s", res.StatusCode, res.Header, b)
	}
	res, b = do("POST", PathRegister, `{"client_name":"Example","redirect_uris":["https://app.example.com/cb"]}`, "application/json", nil)
	var reg struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(b, &reg); err != nil || res.StatusCode != 201 || res.Header.Get("Cache-Control") != "no-store" ||
		res.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("register: %d %v %s", res.StatusCode, res.Header, b)
	}
	verifier := oauth2.GenerateVerifier()
	q := url.Values{"response_type": {"code"}, "client_id": {reg.ClientID}, "redirect_uri": {"https://app.example.com/cb"},
		"state": {"st"}, "code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}, "code_challenge_method": {"S256"},
		"resource": {srv.URL + "/mcp"}, "scope": {"hosts:read"}}
	res, _ = do("GET", PathAuthorize+"?"+q.Encode(), "", "", nil)
	loc, _ := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != 303 || loc.Path != ConsentPath || loc.Query().Get("request") == "" {
		t.Fatalf("authorize: %d %v", res.StatusCode, res.Header)
	}
	to, err := svc.Approve(ctx, loc.Query().Get("request"), session, []authz.Scope{authz.ScopeHostsRead}, 30, "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	back, _ := url.Parse(to)
	if back.Query().Get("iss") != srv.URL {
		t.Fatalf("approve redirect %s", to)
	}

	// Token: client_id in HTTP Basic, answer not cached and readable cross-origin.
	form := url.Values{"grant_type": {"authorization_code"}, "code": {back.Query().Get("code")}, "code_verifier": {verifier},
		"redirect_uri": {"https://app.example.com/cb"}, "resource": {srv.URL + "/mcp"}}
	res, b = do("POST", PathToken, form.Encode(), "application/x-www-form-urlencoded",
		map[string]string{"Authorization": "Basic " + basicAuth(url.QueryEscape(reg.ClientID), "")})
	var tr TokenResponse
	if err := json.Unmarshal(b, &tr); err != nil || res.StatusCode != 200 || !IsAccessToken(tr.AccessToken) ||
		res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("token: %d %v %s", res.StatusCode, res.Header, b)
	}
	res, b = do("POST", PathToken, form.Encode(), "application/x-www-form-urlencoded", nil)
	if res.StatusCode != 400 || oauthErr(b) != "invalid_request" || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("token without client: %d %s", res.StatusCode, b)
	}
	if res, b := do("POST", PathToken, strings.Repeat("a", maxFormBytes+1), "application/x-www-form-urlencoded", nil); res.StatusCode != 400 || oauthErr(b) != "invalid_request" {
		t.Fatalf("token body over 16 KiB: %d %s", res.StatusCode, b)
	}
	if res, _ := do("POST", PathRevoke, url.Values{"token": {tr.RefreshToken}}.Encode(), "application/x-www-form-urlencoded", nil); res.StatusCode != 200 {
		t.Fatalf("revoke: %d", res.StatusCode)
	}
	if _, err := svc.Authenticate(ctx, tr.AccessToken, srv.URL+"/mcp", "192.0.2.10"); err == nil {
		t.Fatal("access token still valid after the refresh token was revoked")
	}

	// A client secret in HTTP Basic is refused with a Basic challenge.
	res, b = do("POST", PathToken, form.Encode(), "application/x-www-form-urlencoded",
		map[string]string{"Authorization": "Basic " + basicAuth(url.QueryEscape(reg.ClientID), "secret")})
	if res.StatusCode != 401 || oauthErr(b) != "invalid_client" || res.Header.Get("WWW-Authenticate") != `Basic realm="npme"` {
		t.Fatalf("token with a client secret: %d %v %s", res.StatusCode, res.Header, b)
	}

	// Registration needs a JSON body; the 11th registration of an hour gets 429 with Retry-After.
	regBody := `{"redirect_uris":["https://app.example.com/cb"]}`
	if res, b := do("POST", PathRegister, regBody, "text/plain", nil); res.StatusCode != 415 || oauthErr(b) != "invalid_client_metadata" {
		t.Fatalf("register as text/plain: %d %s", res.StatusCode, b)
	}
	for i := range 9 {
		if res, b := do("POST", PathRegister, regBody, "application/json", nil); res.StatusCode != 201 {
			t.Fatalf("register %d: %d %s", i, res.StatusCode, b)
		}
	}
	res, b = do("POST", PathRegister, regBody, "application/json", nil)
	if res.StatusCode != 429 || oauthErr(b) != "temporarily_unavailable" || res.Header.Get("Retry-After") == "" {
		t.Fatalf("11th registration: %d %v %s", res.StatusCode, res.Header, b)
	}
}

func basicAuth(user, pass string) string {
	req, _ := http.NewRequest("GET", "/", nil)
	req.SetBasicAuth(user, pass)
	return strings.TrimPrefix(req.Header.Get("Authorization"), "Basic ")
}
