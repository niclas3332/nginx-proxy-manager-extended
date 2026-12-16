package server

import (
	"context"
	"encoding/json"
	"maps"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// bearerTransport adds an Authorization header to every request.
type bearerTransport struct {
	base  http.RoundTripper
	token string
}

func (b bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(req)
}

func TestMCPEndToEnd(t *testing.T) {
	cfg := testConfig(t.TempDir(), testKey) // NPME_NGINX=off and NPME_ANALYTICS=off (zero values)
	cfg.RunDir = shortTempDir(t)
	cfg.HTTPPort, cfg.HTTPSPort = 8080, 8443 // rendered only: nginx does not run
	r := start(t, cfg)
	cookie := claim(t, r)
	ctx := context.Background()

	rest := func(method, path, body string) (int, string) {
		t.Helper()
		return r.do(t, method, path, body, map[string]string{
			"Cookie": cookie.Name + "=" + cookie.Value, "X-NPME-Request": "1", "Content-Type": "application/json"})
	}
	decode := func(body string, v any) {
		t.Helper()
		if err := json.Unmarshal([]byte(body), v); err != nil {
			t.Fatalf("decode %s: %v", body, err)
		}
	}

	proxyBody := `"proxy":{"scheme":"http","forward_host":"app","forward_port":8080},"network":{"mode":"everyone"},"privacy":""`
	code, body := rest("POST", "/api/v1/hosts", `{"name":"a","kind":"proxy","domains":["a.example.test"],`+proxyBody+`}`)
	if code != 201 {
		t.Fatalf("create host a: %d %s", code, body)
	}
	var hostA struct {
		Host struct {
			ID string `json:"id"`
		} `json:"host"`
	}
	decode(body, &hostA)

	type created struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	var agent, one created
	if code, body = rest("POST", "/api/v1/tokens", `{"name":"agent","preset":"ai-agent"}`); code != 201 {
		t.Fatalf("create token agent: %d %s", code, body)
	}
	decode(body, &agent)
	if code, body = rest("POST", "/api/v1/tokens",
		`{"name":"one","grants":[{"scope":"hosts:read","kind":"host","id":"`+hostA.Host.ID+`"}]}`); code != 201 {
		t.Fatalf("create token one: %d %s", code, body)
	}
	decode(body, &one)

	connect := func(token string) *mcp.ClientSession {
		t.Helper()
		transport := &mcp.StreamableClientTransport{
			Endpoint:             "https://" + r.addr + "/mcp",
			HTTPClient:           &http.Client{Timeout: 10 * time.Second, Transport: bearerTransport{base: r.client.Transport, token: token}},
			DisableStandaloneSSE: true,
		}
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, transport, nil)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		t.Cleanup(func() { _ = cs.Close() })
		return cs
	}
	tools := func(cs *mcp.ClientSession) map[string]*mcp.Tool {
		t.Helper()
		res, err := cs.ListTools(ctx, nil)
		if err != nil {
			t.Fatalf("list tools: %v", err)
		}
		out := map[string]*mcp.Tool{}
		for _, tl := range res.Tools {
			out[tl.Name] = tl
		}
		return out
	}
	call := func(cs *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
		t.Helper()
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("call %s: %v", name, err)
		}
		return res
	}
	text := func(res *mcp.CallToolResult) string {
		t.Helper()
		if len(res.Content) != 1 {
			t.Fatalf("content: %+v", res.Content)
		}
		tc, ok := res.Content[0].(*mcp.TextContent)
		if !ok {
			t.Fatalf("content is %T", res.Content[0])
		}
		return tc.Text
	}
	// validate checks the structured content against the tool's output schema.
	validate := func(tool *mcp.Tool, res *mcp.CallToolResult) {
		t.Helper()
		sb, err := json.Marshal(tool.OutputSchema)
		if err != nil {
			t.Fatal(err)
		}
		var s jsonschema.Schema
		if err := json.Unmarshal(sb, &s); err != nil {
			t.Fatalf("output schema of %s: %v", tool.Name, err)
		}
		rs, err := s.Resolve(nil)
		if err != nil {
			t.Fatalf("resolve output schema of %s: %v", tool.Name, err)
		}
		cb, err := json.Marshal(res.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := json.Unmarshal(cb, &v); err != nil {
			t.Fatal(err)
		}
		if err := rs.Validate(v); err != nil {
			t.Fatalf("%s structured content %s: %v", tool.Name, cb, err)
		}
	}
	hostDef := func(name, domain string) map[string]any {
		var m map[string]any
		decode(`{"name":"`+name+`","kind":"proxy","domains":["`+domain+`"],`+proxyBody+`}`, &m)
		return m
	}

	// agent: the tool list follows the ai-agent preset.
	ag := connect(agent.Token)
	agTools := tools(ag)
	for _, n := range []string{"list_hosts", "create_host", "get_analytics_summary", "get_me"} {
		if agTools[n] == nil {
			t.Errorf("agent lacks tool %s", n)
		}
	}
	for _, n := range []string{"delete_host", "nginx_config", "update_proxy_profile"} {
		if agTools[n] != nil {
			t.Errorf("agent has tool %s", n)
		}
	}

	res := call(ag, "list_hosts", nil)
	if res.IsError {
		t.Fatalf("list_hosts: %s", text(res))
	}
	var list struct {
		Hosts []struct {
			Name string `json:"name"`
		} `json:"hosts"`
	}
	decode(text(res), &list)
	if len(list.Hosts) != 1 || list.Hosts[0].Name != "a" {
		t.Fatalf("list_hosts: %s", text(res))
	}
	validate(agTools["list_hosts"], res)

	args := hostDef("b", "b.example.test")
	args["dry_run"] = true
	res = call(ag, "create_host", args)
	if res.IsError {
		t.Fatalf("create_host dry run: %s", text(res))
	}
	var change struct {
		DryRun bool   `json:"dry_run"`
		Diff   string `json:"diff"`
		Host   struct {
			ID string `json:"id"`
		} `json:"host"`
	}
	decode(text(res), &change)
	if !change.DryRun || !strings.Contains(change.Diff, "b.example.test") {
		t.Fatalf("create_host dry run: %s", text(res))
	}
	validate(agTools["create_host"], res)
	if code, body = rest("GET", "/api/v1/hosts", ""); code != 200 {
		t.Fatalf("list hosts: %d %s", code, body)
	}
	decode(body, &list)
	if len(list.Hosts) != 1 {
		t.Fatalf("dry run saved a host: %s", body)
	}

	res = call(ag, "create_host", hostDef("b", "b.example.test"))
	if res.IsError {
		t.Fatalf("create_host: %s", text(res))
	}
	decode(text(res), &change)
	hostB := change.Host.ID
	if code, body = rest("GET", "/api/v1/audit?action=host.created", ""); code != 200 {
		t.Fatalf("audit: %d %s", code, body)
	}
	type auditEntry struct {
		ActorKind string `json:"actor_kind"`
		ActorID   string `json:"actor_id"`
	}
	var audit struct {
		Entries []auditEntry `json:"entries"`
	}
	decode(body, &audit)
	if !slices.Contains(audit.Entries, auditEntry{ActorKind: "token", ActorID: agent.ID}) {
		t.Fatalf("no host.created entry by the agent token: %s", body)
	}

	// one: hosts:read on host A only.
	oc := connect(one.Token)
	oneTools := tools(oc)
	if oneTools["get_host"] == nil || oneTools["create_host"] != nil {
		t.Fatalf("one: tools %v", slices.Sorted(maps.Keys(oneTools)))
	}
	res = call(oc, "get_host", map[string]any{"id": hostB})
	var problem struct {
		Code string `json:"code"`
		Hint string `json:"hint"`
	}
	if !res.IsError {
		t.Fatalf("get_host b: %s", text(res))
	}
	decode(text(res), &problem)
	if problem.Code != "missing_scope" || problem.Hint == "" {
		t.Fatalf("get_host b: %s", text(res))
	}
	if res = call(oc, "get_host", map[string]any{"id": hostA.Host.ID}); res.IsError {
		t.Fatalf("get_host a: %s", text(res))
	}

	// A revoked token fails on the next call.
	if code, body = rest("DELETE", "/api/v1/tokens/"+one.ID, ""); code != 204 {
		t.Fatalf("revoke: %d %s", code, body)
	}
	if _, err := oc.CallTool(ctx, &mcp.CallToolParams{Name: "get_host", Arguments: map[string]any{"id": hostA.Host.ID}}); err == nil {
		t.Fatal("revoked token: call succeeded")
	}

	// Raw requests: through a proxy host, and through the admin socket without a token.
	initReq := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	mcpHdr := map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
	hdr := map[string]string{"Authorization": "Bearer " + agent.Token, "X-NPME-Proxied": "1"}
	for k, v := range mcpHdr {
		hdr[k] = v
	}
	if code, body = r.do(t, "POST", "/mcp", initReq, hdr); code != 403 || !strings.Contains(body, `"proxied_request"`) {
		t.Fatalf("proxied: %d %s", code, body)
	}
	sock := filepath.Join(cfg.RunDir, "admin", "admin.sock")
	sockClient := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}
	req, _ := http.NewRequest("POST", "http://npme/mcp", strings.NewReader(initReq))
	for k, v := range mcpHdr {
		req.Header.Set(k, v)
	}
	req.Header.Set("X-Real-IP", "203.0.113.9")
	resp, err := sockClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var sockProblem struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&sockProblem)
	resp.Body.Close()
	if resp.StatusCode != 401 || sockProblem.Code != "unauthenticated" {
		t.Fatalf("admin socket: %d %q", resp.StatusCode, sockProblem.Code)
	}

	if code, body = rest("GET", "/metrics", ""); code != 200 ||
		!strings.Contains(body, `npme_mcp_tool_calls_total{outcome="ok",tool="list_hosts"} 1`) {
		t.Fatalf("metrics: %d %.2000s", code, body)
	}
}
