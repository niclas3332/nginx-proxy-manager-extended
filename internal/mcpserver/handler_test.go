package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// syncBuffer is a bytes.Buffer that is safe for the concurrent writes of the handler goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestHandlerGate(t *testing.T) {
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
	fake := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"hosts":[]}`))
	})
	m := metrics.New()
	logs := &syncBuffer{}
	srv := httptest.NewServer(NewHandler(Options{
		API:     fake,
		Tools:   tools,
		Tokens:  tokens,
		Metrics: m,
		Log:     slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Rate:    rate.Every(time.Hour),
		Burst:   3,
	}))
	t.Cleanup(srv.Close)

	post := func(body string, hdr map[string]string) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, b
	}
	problem := func(res *http.Response, b []byte, status int, code string) {
		t.Helper()
		var p struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(b, &p)
		if res.StatusCode != status || p.Code != code {
			t.Fatalf("got %d %s, want %d %s", res.StatusCode, b, status, code)
		}
	}
	bearer := map[string]string{"Authorization": "Bearer " + token}
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

	res, b := post(list, nil)
	problem(res, b, 401, "unauthenticated")
	if got := res.Header.Get("WWW-Authenticate"); got != `Bearer realm="npme"` {
		t.Fatalf("WWW-Authenticate = %q", got)
	}
	res, b = post(list, map[string]string{"Cookie": "__Host-npme_session=x"})
	problem(res, b, 401, "unauthenticated")
	res, b = post(list, map[string]string{"Authorization": "Bearer npme_garbage"})
	problem(res, b, 401, "unauthenticated")

	res, b = post(list, map[string]string{"Authorization": "Bearer " + token, "Origin": "https://evil.example"})
	problem(res, b, 403, "origin_not_allowed")

	res, b = post(`{"x":"`+strings.Repeat("a", 2<<20)+`"}`, bearer)
	problem(res, b, 413, "body_too_large")

	// Request 1: the tool list only has tools the token may call.
	res, b = post(list, bearer)
	if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("tools/list: %d %q %s", res.StatusCode, res.Header.Get("Cache-Control"), b)
	}
	var lr struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(b, &lr); err != nil {
		t.Fatalf("tools/list body %s: %v", b, err)
	}
	var names []string
	for _, tl := range lr.Result.Tools {
		names = append(names, tl.Name)
	}
	if !slices.Contains(names, "list_hosts") || !slices.Contains(names, "get_me") ||
		slices.Contains(names, "create_host") || slices.Contains(names, "delete_host") {
		t.Fatalf("tools = %v", names)
	}

	// Request 2: an unknown argument is a tool error; its value is never logged.
	res, b = post(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_hosts","arguments":{"x":"s3cr3t-marker"}}}`, bearer)
	var cr struct {
		Result struct {
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(b, &cr); err != nil || res.StatusCode != 200 || !cr.Result.IsError {
		t.Fatalf("tools/call: %d %s", res.StatusCode, b)
	}
	if strings.Contains(logs.String(), "s3cr3t-marker") {
		t.Fatalf("argument value in the log: %s", logs.String())
	}
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if want := `npme_mcp_tool_calls_total{outcome="error",tool="list_hosts"} 1`; !strings.Contains(rec.Body.String(), want) {
		t.Fatalf("metrics lack %q", want)
	}

	// subscriptions/listen and bodies that are not one valid JSON value are rejected before the SDK. Each
	// case has its own token, so the cases do not use up the first token's burst.
	listen := `{"jsonrpc":"2.0","id":3,"method":"subscriptions/listen","params":{}}`
	for i, c := range []struct{ body, header string }{
		{listen, "subscriptions/listen"},
		{listen, ""},
		{"[" + list + "," + listen + "]", ""},
		{listen + " x", ""},
		{"[" + listen + "] x", ""},
		{`{"jsonrpc":"2.0","id":3,"method":"subscriptions/listen","Method":"ping","params":{}}`, ""},
		{`{"jsonrpc":"2.0","id":3,"method":"subscriptions\u002flisten","params":{}}`, ""},
	} {
		tok, _, err := tokens.Create(ctx, authz.SessionPrincipal(user.ID, "admin"), "listen",
			[]authz.Grant{{Scope: authz.ScopeHostsRead, Kind: authz.KindAll, ID: "*"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hdr := map[string]string{"Authorization": "Bearer " + tok}
		if c.header != "" {
			hdr["Mcp-Method"] = c.header
		}
		res, b = post(c.body, hdr)
		if res.StatusCode != 400 || !strings.Contains(string(b), `"invalid_input"`) {
			t.Fatalf("listen case %d: %d %s", i, res.StatusCode, b)
		}
	}

	// GET (the SSE probe of clients) keeps the SDK's 405 with Allow: POST.
	getTok, _, err := tokens.Create(ctx, authz.SessionPrincipal(user.ID, "admin"), "get",
		[]authz.Grant{{Scope: authz.ScopeHostsRead, Kind: authz.KindAll, ID: "*"}}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// A batch is rejected: it would run its messages in parallel past the rate limit.
	res, b = post("["+list+"]", map[string]string{"Authorization": "Bearer " + getTok})
	problem(res, b, 400, "invalid_input")
	if !strings.Contains(string(b), "Batches are not supported.") {
		t.Fatalf("batch: %s", b)
	}
	greq, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	greq.Header.Set("Authorization", "Bearer "+getTok)
	greq.Header.Set("Accept", "text/event-stream")
	gres, err := srv.Client().Do(greq)
	if err != nil {
		t.Fatal(err)
	}
	gres.Body.Close()
	if gres.StatusCode != http.StatusMethodNotAllowed || gres.Header.Get("Allow") != "POST" {
		t.Fatalf("GET: %d, Allow %q", gres.StatusCode, gres.Header.Get("Allow"))
	}

	// Request 3 passes, request 4 is over the burst of 3.
	if res, b = post(list, bearer); res.StatusCode != 200 {
		t.Fatalf("request 3: %d %s", res.StatusCode, b)
	}
	res, b = post(list, bearer)
	problem(res, b, 429, "rate_limited")
	if res.Header.Get("Retry-After") != "1" {
		t.Fatalf("Retry-After = %q", res.Header.Get("Retry-After"))
	}
}
