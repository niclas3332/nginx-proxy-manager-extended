package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/oauth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// TestMCPOAuth runs the go-sdk OAuth client against the real chain: protected resource metadata, authorization
// server metadata, a client metadata document, the consent approval, the token exchange and /mcp.
func TestMCPOAuth(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(ctx, config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	now := time.Now
	users := auth.NewUsers(s)
	user, err := users.Create(ctx, "admin", "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	tokens := authz.NewTokens(s, now)
	sessions := auth.NewSessions(s, now)
	auditLog := audit.NewLogger(s, now)
	log := slog.New(slog.DiscardHandler)

	// The client metadata document; the CIMD client of the test trusts this server (the SSRF-safe client would
	// refuse its loopback address).
	cimd := httptest.NewTLSServer(nil)
	t.Cleanup(cimd.Close)
	const redirect = "http://127.0.0.1:5000/cb"
	cimdURL := cimd.URL + "/client.json"
	cimd.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"client_id":%q,"client_name":"Test agent","redirect_uris":[%q],"grant_types":["authorization_code","refresh_token"]}`,
			cimdURL, redirect)
	})

	oauthSvc := oauth.New(oauth.Options{Store: s, Tokens: tokens, CIMDClient: cimd.Client(), Now: now, Log: log, Version: "test"})
	deps := api.Deps{Store: s, Users: users, Sessions: sessions, Tokens: tokens, Audit: auditLog, OAuth: oauthSvc,
		Proxy: proxy.NewService(s, hosts.NewRepo(s, now), nil, auditLog, nil), Now: now, Log: log}
	apiHandler, humaAPI := api.New(deps)
	tools, err := BuildCatalog(humaAPI)
	if err != nil {
		t.Fatal(err)
	}
	origin := func(r *http.Request) (string, bool) { return api.AdminOrigin(r.Context()) }
	mux := http.NewServeMux()
	mux.Handle("/api/", apiHandler)
	mux.Handle("/mcp", NewHandler(Options{API: apiHandler, Tools: tools, Tokens: tokens, OAuth: oauthSvc, Origin: origin, Log: log}))
	for _, p := range oauth.Paths {
		mux.Handle(p, oauthSvc.Handler(origin))
	}
	// The admin request marker like server.adminRequest: origin "https://" + the Host the client used (G3).
	// X-Test-Host "none" sends no marker, another value marks that host; X-Test-IP sets the client address.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ip := r.Header.Get("X-Test-IP"); ip != "" {
			r.RemoteAddr = net.JoinHostPort(ip, "1")
		}
		switch h := r.Header.Get("X-Test-Host"); h {
		case "none":
		case "":
			host, _, _ := net.SplitHostPort(r.Host)
			r = r.WithContext(api.WithAdminRequest(r.Context(), host, "https://"+r.Host))
		default:
			r = r.WithContext(api.WithAdminRequest(r.Context(), h, "https://"+h))
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	cookie, _, err := sessions.Create(ctx, user.ID, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	noRedirect := &http.Client{Transport: srv.Client().Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// The fetcher plays the browser: authorize → consent page → approve with the admin's session.
	fetcher := func(ctx context.Context, args *mcpauth.AuthorizationArgs) (*mcpauth.AuthorizationResult, error) {
		res, err := noRedirect.Get(args.URL)
		if err != nil {
			return nil, err
		}
		res.Body.Close()
		loc, err := url.Parse(res.Header.Get("Location"))
		if err != nil || res.StatusCode != http.StatusSeeOther || loc.Path != oauth.ConsentPath {
			return nil, fmt.Errorf("authorize: %d %q", res.StatusCode, res.Header.Get("Location"))
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/api/v1/oauth/requests/"+loc.Query().Get("request")+"/approve",
			strings.NewReader(`{"scopes":["hosts:read"],"expires_in_days":30}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-NPME-Request", "1")
		req.AddCookie(&http.Cookie{Name: "__Host-npme_session", Value: cookie})
		res, err = noRedirect.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		var out struct {
			RedirectTo string `json:"redirect_to"`
		}
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil || res.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("approve: %d %v", res.StatusCode, err)
		}
		back, err := url.Parse(out.RedirectTo)
		if err != nil {
			return nil, err
		}
		q := back.Query()
		return &mcpauth.AuthorizationResult{Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss")}, nil
	}
	oauthClient, err := mcpauth.NewAuthorizationCodeHandler(&mcpauth.AuthorizationCodeHandlerConfig{
		ClientIDMetadataDocumentConfig: &mcpauth.ClientIDMetadataDocumentConfig{URL: cimdURL},
		RedirectURL:                    redirect, AuthorizationCodeFetcher: fetcher, RequestRefreshToken: true, Client: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: srv.URL + "/mcp", HTTPClient: srv.Client(), OAuthHandler: oauthClient, DisableStandaloneSSE: true, MaxRetries: -1,
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })

	// Only the tools of the approved scope; the REST call runs with the grant's scopes.
	list, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range list.Tools {
		names = append(names, tl.Name)
	}
	if !slices.Contains(names, "list_hosts") || slices.Contains(names, "create_host") {
		t.Fatalf("tools = %v", names)
	}
	if res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_hosts"}); err != nil || res.IsError {
		t.Fatalf("list_hosts: %+v %v", res, err)
	}
	if _, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "create_host", Arguments: map[string]any{}}); err == nil {
		t.Fatal("create_host (hosts:write) was callable")
	}
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "get_security_settings"})
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, `"missing_scope"`) {
		t.Fatalf("tool beyond the grant: %+v %v", res, err)
	}
	ts, err := oauthClient.TokenSource(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := ts.Token()
	if err != nil || !oauth.IsAccessToken(tok.AccessToken) || tok.RefreshToken == "" {
		t.Fatalf("token %v %v", tok, err)
	}

	send := func(method, path, bearer string, hdr map[string]string) (*http.Response, string) {
		t.Helper()
		body := io.Reader(nil)
		if method == http.MethodPost {
			body = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		}
		req, _ := http.NewRequest(method, srv.URL+path, body)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}

	// The access token is good for /mcp of this origin only.
	if res, b := send("GET", "/api/v1/hosts", tok.AccessToken, nil); res.StatusCode != 401 {
		t.Fatalf("OAuth token on /api/v1: %d %s", res.StatusCode, b)
	}
	if res, b := send("POST", "/mcp", tok.AccessToken, map[string]string{"X-Test-Host": "none"}); res.StatusCode != 401 ||
		strings.Contains(res.Header.Get("WWW-Authenticate"), "resource_metadata") {
		t.Fatalf("OAuth token without admin request: %d %v %s", res.StatusCode, res.Header, b)
	}
	res2, b := send("POST", "/mcp", tok.AccessToken, map[string]string{"X-Test-Host": "other.example.test"})
	if want := `Bearer realm="npme", error="invalid_token", resource_metadata="https://other.example.test/.well-known/oauth-protected-resource/mcp"`; res2.StatusCode != 401 ||
		res2.Header.Get("WWW-Authenticate") != want {
		t.Fatalf("OAuth token for another host: %d %q %s", res2.StatusCode, res2.Header.Get("WWW-Authenticate"), b)
	}

	// npme_ tokens keep working on both.
	plain, _, err := tokens.Create(ctx, authz.SessionPrincipal(user.ID, "admin"), "agent",
		[]authz.Grant{{Scope: authz.ScopeHostsRead, Kind: authz.KindAll, ID: "*"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res, b := send("POST", "/mcp", plain, nil); res.StatusCode != 200 || !strings.Contains(b, "list_hosts") {
		t.Fatalf("npme token on /mcp: %d %s", res.StatusCode, b)
	}
	if res, b := send("GET", "/api/v1/hosts", plain, nil); res.StatusCode != 200 {
		t.Fatalf("npme token on /api/v1: %d %s", res.StatusCode, b)
	}

	// 30 failed Bearer attempts from one address, then 429 for invalid values; a valid token is still served.
	bad := map[string]string{"X-Test-IP": "192.0.2.7"}
	for i := range 30 {
		if res, b := send("POST", "/mcp", "npme_garbage", bad); res.StatusCode != 401 ||
			!strings.Contains(res.Header.Get("WWW-Authenticate"), `error="invalid_token"`) {
			t.Fatalf("bad bearer %d: %d %v %s", i, res.StatusCode, res.Header, b)
		}
	}
	res3, b := send("POST", "/mcp", "npme_garbage", bad)
	if res3.StatusCode != 429 || !strings.Contains(b, `"too_many_attempts"`) || res3.Header.Get("Retry-After") == "" {
		t.Fatalf("31st bad attempt: %d %v %s", res3.StatusCode, res3.Header, b)
	}
	if res, b := send("POST", "/mcp", plain, bad); res.StatusCode != 200 {
		t.Fatalf("valid token from a throttled address: %d %s", res.StatusCode, b)
	}

	// The same at /oauth/token: after 20 failed requests a failing one gets 429, a valid refresh is served.
	tokenReq := func(refresh string) (*http.Response, string) {
		t.Helper()
		form := url.Values{"grant_type": {"refresh_token"}, "client_id": {cimdURL}, "refresh_token": {refresh},
			"resource": {srv.URL + "/mcp"}}
		req, _ := http.NewRequest(http.MethodPost, srv.URL+oauth.PathToken, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Test-IP", "192.0.2.8")
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}
	for i := range 20 {
		if res, b := tokenReq("npmor_garbage"); res.StatusCode != 400 || !strings.Contains(b, `"invalid_grant"`) {
			t.Fatalf("bad refresh %d: %d %s", i, res.StatusCode, b)
		}
	}
	if res, b := tokenReq("npmor_garbage"); res.StatusCode != 429 || !strings.Contains(b, `"temporarily_unavailable"`) ||
		res.Header.Get("Retry-After") == "" {
		t.Fatalf("21st bad refresh: %d %v %s", res.StatusCode, res.Header, b)
	}
	if res, b := tokenReq(tok.RefreshToken); res.StatusCode != 200 || !strings.Contains(b, `"access_token"`) {
		t.Fatalf("valid refresh from a throttled address: %d %s", res.StatusCode, b)
	}
}
