package mcpserver

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestCall(t *testing.T) {
	var inner []*http.Request
	var bodies []string
	var answer func(w http.ResponseWriter, r *http.Request)
	fake := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		inner = append(inner, r)
		bodies = append(bodies, string(b))
		answer(w, r)
	})
	outer := httptest.NewRequest("POST", "/mcp", nil)
	outer.Header.Set("Authorization", "Bearer T")
	outer.Header.Set("User-Agent", "ua")
	outer.Header.Set("Cookie", "__Host-npme_session=s")
	outer.RemoteAddr = "203.0.113.7:1234"

	text := func(res *mcp.CallToolResult) string {
		if len(res.Content) != 1 {
			t.Fatalf("content = %d entries", len(res.Content))
		}
		return res.Content[0].(*mcp.TextContent).Text
	}

	get := Tool{Def: &mcp.Tool{Name: "get_host"}, Method: "GET", Path: "/api/v1/hosts/{id}", PathParams: []string{"id"}}
	post := Tool{Def: &mcp.Tool{Name: "create_host"}, Method: "POST", Path: "/api/v1/hosts", QueryParams: []string{"dry_run"}, HasBody: true}
	req := Tool{Def: &mcp.Tool{Name: "update_host"}, Method: "PUT", Path: "/api/v1/hosts", HasBody: true, Require: []string{"privacy"}}

	answer = func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }
	res, code := Call(context.Background(), fake, outer, get, json.RawMessage(`{"id":"a/b"}`), nil, nil)
	if res.IsError || code != "" || len(inner) != 1 {
		t.Fatalf("get: %+v %q", res, code)
	}
	r := inner[0]
	if r.URL.EscapedPath() != "/api/v1/hosts/a%2Fb" || r.Header.Get("Authorization") != "Bearer T" ||
		r.RemoteAddr != "203.0.113.7:1234" || r.Header.Get("Cookie") != "" || r.Header.Get("User-Agent") != "ua" {
		t.Fatalf("inner request: %s %v %s", r.URL.EscapedPath(), r.Header, r.RemoteAddr)
	}

	answer = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"$schema":"https://example.test/s.json","dry_run":true,"n":9007199254740993}`))
	}
	res, code = Call(context.Background(), fake, outer, post, json.RawMessage(`{"dry_run":true,"name":"x","domains":["a.example.test"]}`), nil, nil)
	if res.IsError || code != "" {
		t.Fatalf("post: %+v %q", res, code)
	}
	if inner[1].URL.RawQuery != "dry_run=true" || bodies[1] != `{"domains":["a.example.test"],"name":"x"}` ||
		inner[1].Header.Get("Content-Type") != "application/json" {
		t.Fatalf("post inner: %q %q", inner[1].URL.RawQuery, bodies[1])
	}
	sc, _ := json.Marshal(res.StructuredContent)
	if string(sc) != `{"dry_run":true,"n":9007199254740993}` || text(res) != string(sc) {
		t.Fatalf("structured %s, text %s", sc, text(res))
	}

	answer = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(403)
		w.Write([]byte(`{"status":403,"code":"missing_scope","detail":"Missing scope \"hosts:write\".","hint":"Ask for a token with hosts:write."}`))
	}
	res, code = Call(context.Background(), fake, outer, post, json.RawMessage(`{"name":"x"}`), nil, nil)
	if !res.IsError || code != "missing_scope" || res.StructuredContent != nil ||
		!strings.Contains(text(res), "missing_scope") || !strings.Contains(text(res), "Ask for a token") {
		t.Fatalf("problem: %+v %q", res, code)
	}

	before := len(inner)
	for _, c := range []struct {
		tool Tool
		args string
		want string
	}{
		{get, `[1]`, "arguments"},
		{get, `{"id":"a","x":1}`, "x"},
		{post, `{"dry_run":[true]}`, "dry_run"},
		{req, `{"name":"x"}`, "privacy"},
	} {
		res, code = Call(context.Background(), fake, outer, c.tool, json.RawMessage(c.args), nil, nil)
		if !res.IsError || code != "invalid_input" || !strings.Contains(text(res), c.want) {
			t.Fatalf("%s: %+v %q", c.args, res, code)
		}
	}
	if len(inner) != before {
		t.Fatalf("the API was called for invalid arguments")
	}

	// A panic in the REST handler becomes a tool error instead of ending the process.
	answer = func(w http.ResponseWriter, r *http.Request) { panic("boom") }
	res, code = Call(context.Background(), fake, outer, get, json.RawMessage(`{"id":"a"}`), slog.New(slog.DiscardHandler), nil)
	if !res.IsError || code != "internal_error" {
		t.Fatalf("panic: %+v %q", res, code)
	}
}
