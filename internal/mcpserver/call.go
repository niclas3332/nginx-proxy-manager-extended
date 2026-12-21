package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

const argHint = "Fix the argument named in the detail; the tool's input schema lists every argument."

// Call runs t as an in-process request to apiHandler with the credentials of outer (the /mcp HTTP request:
// Authorization, User-Agent, RemoteAddr) and its base URL (api.BaseURL) and returns the MCP result. It never returns a protocol error: every
// failure is a tool error (IsError, one text content = problem JSON). code is the problem code, "" on success.
// A panic in apiHandler is recovered and logged to log (nil: slog.Default()) and becomes internal_error.
// oauthPrincipal is the principal of an OAuth access token the /mcp handler checked: it is passed to the REST
// request with api.WithInProcessPrincipal and the Authorization header is not copied (/api/v1 never accepts OAuth
// access tokens). nil copies the header.
func Call(ctx context.Context, apiHandler http.Handler, outer *http.Request, t Tool, args json.RawMessage, log *slog.Logger, oauthPrincipal *authz.Principal) (res *mcp.CallToolResult, code string) {
	target, body, perr := buildRequest(t, args)
	if perr != "" {
		return toolError(api.Err(http.StatusUnprocessableEntity, "invalid_input", perr, argHint))
	}

	// The tool's request sees the address the client used for /mcp (one-time upload URLs are built from it).
	ctx = api.WithBaseURL(ctx, api.BaseURL(outer.Context()))
	if oauthPrincipal != nil {
		ctx = api.WithInProcessPrincipal(ctx, *oauthPrincipal)
	}
	var in *http.Request
	var err error
	if body != nil {
		in, err = http.NewRequestWithContext(ctx, t.Method, target, bytes.NewReader(body))
	} else {
		in, err = http.NewRequestWithContext(ctx, t.Method, target, http.NoBody)
	}
	if err != nil {
		return toolError(api.Err(http.StatusInternalServerError, "internal_error", "cannot build the API request", "Report this error."))
	}
	if v := outer.Header.Get("Authorization"); v != "" && oauthPrincipal == nil {
		in.Header.Set("Authorization", v)
	}
	if v := outer.Header.Get("User-Agent"); v != "" {
		in.Header.Set("User-Agent", v)
	}
	if body != nil {
		in.Header.Set("Content-Type", "application/json")
	}
	in.RemoteAddr = outer.RemoteAddr

	w := &memWriter{header: http.Header{}, status: http.StatusOK}
	if !serveRecovered(apiHandler, w, in, t.Def.Name, log) {
		return toolError(api.Err(http.StatusInternalServerError, "internal_error",
			"The request failed inside npme.", "Try again; if it keeps failing, check the npme log."))
	}

	raw := bytes.TrimSpace(w.body.Bytes())
	if w.status >= 200 && w.status < 300 {
		if len(raw) == 0 {
			return success(json.RawMessage(`{}`)), ""
		}
		obj, ok := decodeObject(raw)
		if !ok {
			return toolError(api.Err(http.StatusInternalServerError, "internal_error", "the API returned a body that is not a JSON object", "Report this error."))
		}
		delete(obj, "$schema")
		out, err := json.Marshal(obj)
		if err != nil {
			return toolError(api.Err(http.StatusInternalServerError, "internal_error", "cannot encode the API response", "Report this error."))
		}
		return success(out), ""
	}

	obj, ok := decodeObject(raw)
	if !ok {
		return toolError(api.Err(http.StatusInternalServerError, "internal_error",
			fmt.Sprintf("HTTP %d: the API returned an error that is not problem JSON", w.status), "Report this error."))
	}
	delete(obj, "$schema")
	out, err := json.Marshal(obj)
	if err != nil {
		return toolError(api.Err(http.StatusInternalServerError, "internal_error", "cannot encode the API response", "Report this error."))
	}
	if c, ok := obj["code"]; ok {
		_ = json.Unmarshal(c, &code)
	}
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: string(out)}}}, code
}

// serveRecovered runs h and reports false when it panicked. The SDK runs tool handlers in goroutines without
// recover, so a panic here would end the process. The log line has the stack, never arguments: a panic value
// that is not a runtime error is logged by its type only.
func serveRecovered(h http.Handler, w http.ResponseWriter, r *http.Request, tool string, log *slog.Logger) (ok bool) {
	defer func() {
		v := recover()
		if v == nil {
			return
		}
		ok = false
		if log == nil {
			log = slog.Default()
		}
		desc := fmt.Sprintf("%T", v)
		if re, isRuntime := v.(runtime.Error); isRuntime {
			desc = re.Error()
		}
		log.Error("mcp: tool call panicked", "tool", tool, "panic", desc, "stack", string(debug.Stack()))
	}()
	h.ServeHTTP(w, r)
	return true
}

func success(out json.RawMessage) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content:           []mcp.Content{&mcp.TextContent{Text: string(out)}},
		StructuredContent: out,
	}
}

func toolError(err error) (*mcp.CallToolResult, string) {
	p := err.(*api.Problem)
	out, _ := json.Marshal(p)
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: string(out)}}}, p.Code
}

func decodeObject(raw []byte) (map[string]json.RawMessage, bool) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

// buildRequest validates the arguments and returns the request target (path and query) and the body (nil
// without a body). A non-empty message means invalid arguments.
func buildRequest(t Tool, args json.RawMessage) (target string, body []byte, msg string) {
	trimmed := bytes.TrimSpace(args)
	var m map[string]json.RawMessage
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		m = map[string]json.RawMessage{}
	} else if err := json.Unmarshal(trimmed, &m); err != nil || m == nil {
		return "", nil, "arguments: must be a JSON object"
	}

	for _, n := range t.Require {
		if _, ok := m[n]; !ok {
			return "", nil, n + ": required by " + t.Def.Name
		}
	}

	path := t.Path
	for _, n := range t.PathParams {
		var s string
		if err := json.Unmarshal(m[n], &s); err != nil || s == "" {
			return "", nil, n + ": must be a non-empty string"
		}
		path = strings.ReplaceAll(path, "{"+n+"}", url.PathEscape(s))
		delete(m, n)
	}

	q := url.Values{}
	for _, n := range t.QueryParams {
		v, ok := m[n]
		if !ok {
			continue
		}
		delete(m, n)
		v = bytes.TrimSpace(v)
		switch {
		case bytes.Equal(v, []byte("null")):
		case v[0] == '"':
			var s string
			if err := json.Unmarshal(v, &s); err != nil {
				return "", nil, n + ": must be a string, number or boolean"
			}
			q.Set(n, s)
		case v[0] == '[':
			// a repeated query parameter (analytics filter conditions)
			var list []string
			if err := json.Unmarshal(v, &list); err != nil {
				return "", nil, n + ": must be a string, number, boolean or a list of strings"
			}
			q[n] = list
		case v[0] == '{':
			return "", nil, n + ": must be a string, number, boolean or a list of strings"
		default:
			q.Set(n, string(v))
		}
	}

	if t.HasBody {
		b, err := json.Marshal(m)
		if err != nil {
			return "", nil, "arguments: cannot encode the request body"
		}
		body = b
	} else if len(m) > 0 {
		names := make([]string, 0, len(m))
		for n := range m {
			names = append(names, n)
		}
		slices.Sort(names)
		return "", nil, names[0] + ": unknown argument"
	}

	target = path
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	return target, body, ""
}

// memWriter is an in-memory http.ResponseWriter.
type memWriter struct {
	header http.Header
	status int
	wrote  bool
	body   bytes.Buffer
}

func (w *memWriter) Header() http.Header { return w.header }

func (w *memWriter) WriteHeader(status int) {
	if !w.wrote {
		w.status = status
		w.wrote = true
	}
}

func (w *memWriter) Write(b []byte) (int, error) {
	w.wrote = true
	return w.body.Write(b)
}
