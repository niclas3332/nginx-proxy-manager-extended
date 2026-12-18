package mcpserver

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

func TestBrowserMode(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(ctx, config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	user, err := auth.NewUsers(s).Create(ctx, "admin", "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	tokens := authz.NewTokens(s, time.Now)
	token, _, err := tokens.Create(ctx, authz.SessionPrincipal(user.ID, "admin"), "agent",
		[]authz.Grant{{Scope: authz.ScopeHostsRead, Kind: authz.KindAll, ID: "*"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, h := api.New(api.Deps{})
	tools, err := BuildCatalog(h)
	if err != nil {
		t.Fatal(err)
	}
	origins := []string{"http://localhost:6274"}
	srv := httptest.NewServer(NewHandler(Options{API: http.NotFoundHandler(), Tools: tools, Tokens: tokens,
		CORSOrigins: func(context.Context) []string { return origins }}))
	t.Cleanup(srv.Close)
	do := func(method, origin string, hdr map[string]string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Origin", origin)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		return res
	}
	pre := map[string]string{"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization, content-type"}
	res := do(http.MethodOptions, "http://localhost:6274", pre)
	if res.StatusCode != 204 || res.Header.Get("Access-Control-Allow-Origin") != "http://localhost:6274" ||
		res.Header.Get("Access-Control-Allow-Headers") != corsAllowHeaders || res.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("preflight: %d %v", res.StatusCode, res.Header)
	}
	res = do(http.MethodPost, "http://localhost:6274", map[string]string{"Authorization": "Bearer " + token})
	if res.StatusCode != 200 || res.Header.Get("Access-Control-Allow-Origin") != "http://localhost:6274" {
		t.Fatalf("listed origin: %d %v", res.StatusCode, res.Header)
	}
	if res := do(http.MethodPost, "http://localhost:6274", nil); res.StatusCode != 401 || res.Header.Get("Access-Control-Allow-Origin") == "" {
		t.Fatalf("listed origin without token: %d %v", res.StatusCode, res.Header)
	}
	res = do(http.MethodPost, "https://evil.example", map[string]string{"Authorization": "Bearer " + token})
	if res.StatusCode != 403 || res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("other origin: %d %v", res.StatusCode, res.Header)
	}
	if res := do(http.MethodOptions, "https://evil.example", pre); res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("other origin preflight: %d %v", res.StatusCode, res.Header)
	}
	origins = nil
	if res := do(http.MethodPost, "http://localhost:6274", map[string]string{"Authorization": "Bearer " + token}); res.StatusCode != 403 {
		t.Fatalf("browser mode off: %d", res.StatusCode)
	}
}
