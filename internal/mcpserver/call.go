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
	"unicode"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

const argHint = "Fix the argument named in the detail; the tool's input schema lists every argument."

const (
	// maxInstanceRef is the longest value of the argument instance (the instance query of the fleet operations).
	maxInstanceRef = 100
	// localInstance is the value of the argument instance that means this instance.
	localInstance = "local"
	// fleetInstancesPath is list-fleet-instances; below it is the fleet proxy route /api/v1/fleet/instances/{id}/api/v1/...
	fleetInstancesPath = "/api/v1/fleet/instances"
)

// Call runs t as an in-process request to apiHandler with the credentials of outer (the /mcp HTTP request:
// Authorization, User-Agent, RemoteAddr) and its base URL (api.BaseURL) and returns the MCP result. It never returns a protocol error: every
// failure is a tool error (IsError, one text content = problem JSON). code is the problem code, "" on success.
// A panic in apiHandler is recovered and logged to log (nil: slog.Default()) and becomes internal_error.
// With t.Instance and the argument instance (an instance ID or name, not "local") the request goes to the fleet proxy
// /api/v1/fleet/instances/{id}/api/v1/... of apiHandler, so the proxy applies the same rules as for the web UI.
// oauthPrincipal is the principal of an OAuth access token the /mcp handler checked: it is passed to the REST
// request with api.WithInProcessPrincipal and the Authorization header is not copied (/api/v1 never accepts OAuth
// access tokens). nil copies the header.
func Call(ctx context.Context, apiHandler http.Handler, outer *http.Request, t Tool, args json.RawMessage, log *slog.Logger, oauthPrincipal *authz.Principal) (res *mcp.CallToolResult, code string) {
	target, body, instance, perr := buildRequest(t, args)
	if perr != "" {
		return toolError(api.Err(http.StatusUnprocessableEntity, "invalid_input", perr, argHint))
	}

	// The tool's request sees the address the client used for /mcp (one-time upload URLs are built from it).
	ctx = api.WithBaseURL(ctx, api.BaseURL(outer.Context()))
	if oauthPrincipal != nil {
		ctx = api.WithInProcessPrincipal(ctx, *oauthPrincipal)
	}
	id := ""
	if instance != "" {
		var res *mcp.CallToolResult
		var code string
		id, res, code = resolveInstance(ctx, apiHandler, outer, instance, t.Def.Name, log, oauthPrincipal != nil)
		if res != nil {
			return res, code
		}
		target = fleetInstancesPath + "/" + url.PathEscape(id) + target
	}

	w, ok := serveInProcess(ctx, apiHandler, outer, t.Method, target, body, t.Def.Name, log, oauthPrincipal != nil)
	if !ok {
		return toolError(api.Err(http.StatusInternalServerError, "internal_error",
			"The request failed inside npme.", "Try again; if it keeps failing, check the npme log."))
	}
	if id != "" && t.UploadURL && w.status/100 == 2 {
		_, viaAdminHost := api.AdminOrigin(ctx)
		proxiedUploadURL(w, api.BaseURL(ctx), id, instance, viaAdminHost)
	}
	return answer(w)
}

// Notes of an upload URL answer that depend on the address the URL is used on (see create-site-upload-url).
const (
	notePrefixAddress = "Prefix the address of the admin UI."
	noteSelfSigned    = "Through the admin port 8081 the certificate is self-signed: add --insecure to curl, or use the address of the admin host."
)

// proxiedUploadURL rewrites the answer of an upload URL tool that ran on the instance id (named ref by the caller):
// url and curl go to this controller's fleet proxy (base + /api/v1/fleet/instances/<id> + the instance's path), where
// the one-time URL works without other credentials, so the curl command uploads to that instance from wherever the
// MCP client reached this controller. The notes about the address are the controller's. An answer without the
// instance's upload path (a dry run has no URL) keeps its url and curl.
func proxiedUploadURL(w *memWriter, base, id, ref string, viaAdminHost bool) {
	obj, ok := decodeObject(bytes.TrimSpace(w.body.Bytes()))
	if !ok {
		return
	}
	var old, curl string
	var notes []string
	_ = json.Unmarshal(obj["url"], &old)
	_ = json.Unmarshal(obj["curl"], &curl)
	_ = json.Unmarshal(obj["notes"], &notes)
	kept := make([]string, 0, len(notes)+2)
	for _, n := range notes {
		if n != notePrefixAddress && n != noteSelfSigned {
			kept = append(kept, n)
		}
	}
	if u, err := url.Parse(old); err == nil && old != "" &&
		(u.EscapedPath() == api.SiteUploadsPath || u.EscapedPath() == api.AppUploadsPath) && u.Query().Get("token") != "" {
		next := base + fleetInstancesPath + "/" + url.PathEscape(id) + u.EscapedPath() + "?" + u.RawQuery
		obj["url"], _ = json.Marshal(next)
		obj["curl"], _ = json.Marshal(strings.ReplaceAll(curl, "'"+old+"'", "'"+next+"'"))
		kept = append(kept, "The URL goes through this controller to the instance "+ref+" and needs no token.")
		if base == "" {
			kept = append(kept, notePrefixAddress)
		}
	}
	if !viaAdminHost {
		kept = append(kept, noteSelfSigned)
	}
	obj["notes"], _ = json.Marshal(kept)
	if out, err := json.Marshal(obj); err == nil {
		w.body.Reset()
		w.body.Write(out)
	}
}

// serveInProcess runs one request to apiHandler with the credentials of outer: its Authorization header unless
// inProcess (the context carries the principal of an OAuth grant), its User-Agent and RemoteAddr. ok is false when
// the request could not be built or apiHandler panicked.
func serveInProcess(ctx context.Context, apiHandler http.Handler, outer *http.Request, method, target string, body []byte,
	tool string, log *slog.Logger, inProcess bool) (*memWriter, bool) {
	var in *http.Request
	var err error
	if body != nil {
		in, err = http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	} else {
		in, err = http.NewRequestWithContext(ctx, method, target, http.NoBody)
	}
	if err != nil {
		return nil, false
	}
	if v := outer.Header.Get("Authorization"); v != "" && !inProcess {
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
	if !serveRecovered(apiHandler, w, in, tool, log) {
		return nil, false
	}
	return w, true
}

// resolveInstance returns the instance ID for the argument instance (an ID or a name). It reads
// list-fleet-instances in process with the caller's credentials: an error of it is the tool's error, another role
// than controller is 409 fleet_wrong_role. A value that names no listed instance is returned as it is, so the
// fleet proxy decides (missing_scope for a caller without scopes on all resources, who sees no instances, else
// not_found). On failure res is the tool result.
func resolveInstance(ctx context.Context, apiHandler http.Handler, outer *http.Request, ref, tool string, log *slog.Logger,
	inProcess bool) (id string, res *mcp.CallToolResult, code string) {
	w, ok := serveInProcess(ctx, apiHandler, outer, http.MethodGet, fleetInstancesPath, nil, tool, log, inProcess)
	if !ok {
		res, code = toolError(api.Err(http.StatusInternalServerError, "internal_error",
			"The request failed inside npme.", "Try again; if it keeps failing, check the npme log."))
		return "", res, code
	}
	if w.status/100 != 2 {
		res, code = answer(w)
		return "", res, code
	}
	var list struct {
		Role      string `json:"role"`
		Instances []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"instances"`
	}
	if err := json.Unmarshal(w.body.Bytes(), &list); err != nil {
		res, code = toolError(api.Err(http.StatusInternalServerError, "internal_error", "cannot read the fleet instances", "Report this error."))
		return "", res, code
	}
	if list.Role != "controller" {
		res, code = toolError(api.Err(http.StatusConflict, "fleet_wrong_role", "instance needs this instance to be a fleet controller.",
			"Leave instance out (or send \"local\") to run the tool on this instance."))
		return "", res, code
	}
	for _, i := range list.Instances {
		if i.ID == ref {
			return i.ID, nil, ""
		}
	}
	found := ""
	for _, i := range list.Instances {
		if strings.EqualFold(i.Name, ref) {
			if found != "" {
				res, code = toolError(api.Err(http.StatusUnprocessableEntity, "invalid_input",
					"instance: more than one instance has this name", "Use the instance ID from list_fleet_instances."))
				return "", res, code
			}
			found = i.ID
		}
	}
	if found != "" {
		return found, nil, ""
	}
	return ref, nil, ""
}

// answer turns the in-process answer w into the tool result: a 2xx JSON object (or nothing) is the result, any
// other answer a tool error with the problem JSON; code is the problem code.
func answer(w *memWriter) (res *mcp.CallToolResult, code string) {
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

// buildRequest validates the arguments and returns the request target (path and query), the body (nil without a
// body) and the argument instance ("" = this instance; only with t.Instance). A non-empty message means invalid
// arguments.
func buildRequest(t Tool, args json.RawMessage) (target string, body []byte, instance string, msg string) {
	trimmed := bytes.TrimSpace(args)
	var m map[string]json.RawMessage
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		m = map[string]json.RawMessage{}
	} else if err := json.Unmarshal(trimmed, &m); err != nil || m == nil {
		return "", nil, "", "arguments: must be a JSON object"
	}

	if v, ok := m["instance"]; ok && t.Instance {
		if fleetPath(t.Path) || !strings.HasPrefix(t.Path, "/api/v1/") {
			return "", nil, "", "instance: " + t.Def.Name + " runs on this instance only"
		}
		delete(m, "instance")
		if !bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			if err := json.Unmarshal(v, &instance); err != nil {
				return "", nil, "", "instance: must be a string"
			}
			if instance == localInstance {
				instance = ""
			}
			if len(instance) > maxInstanceRef || !utf8.ValidString(instance) || strings.ContainsFunc(instance, unicode.IsControl) ||
				instance == "." || instance == ".." {
				return "", nil, "", "instance: must be an instance ID or name of at most 100 characters"
			}
		}
	}

	for _, n := range t.Require {
		if _, ok := m[n]; !ok {
			return "", nil, "", n + ": required by " + t.Def.Name
		}
	}

	path := t.Path
	for _, n := range t.PathParams {
		var s string
		if err := json.Unmarshal(m[n], &s); err != nil || s == "" {
			return "", nil, "", n + ": must be a non-empty string"
		}
		if instance != "" && (s == "." || s == "..") {
			// never a path that leaves the operation (the fleet proxy forwards any path below the instance's /api/v1/)
			return "", nil, "", n + ": must not be . or .."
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
		if msg := addQuery(q, n, n, v); msg != "" {
			return "", nil, "", msg
		}
	}
	if v, ok := m["query"]; ok && t.QueryArg {
		delete(m, "query")
		var extra map[string]json.RawMessage
		if !bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			if err := json.Unmarshal(v, &extra); err != nil || extra == nil {
				return "", nil, "", "query: must be an object"
			}
		}
		names := make([]string, 0, len(extra))
		for n := range extra {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			if n == "" {
				return "", nil, "", "query: a parameter name is empty"
			}
			if slices.Contains(t.QueryParams, n) || slices.Contains(t.PathParams, n) {
				return "", nil, "", "query." + n + ": use the argument " + n
			}
			if msg := addQuery(q, n, "query."+n, extra[n]); msg != "" {
				return "", nil, "", msg
			}
		}
	}

	if t.BodyArg {
		b := bytes.TrimSpace(m["body"])
		if len(b) == 0 || b[0] != '{' {
			return "", nil, "", "body: must be a JSON object"
		}
		delete(m, "body")
		body = b
	}
	if t.HasBody && !t.BodyArg {
		b, err := json.Marshal(m)
		if err != nil {
			return "", nil, "", "arguments: cannot encode the request body"
		}
		body = b
	} else if len(m) > 0 {
		names := make([]string, 0, len(m))
		for n := range m {
			names = append(names, n)
		}
		slices.Sort(names)
		return "", nil, "", names[0] + ": unknown argument"
	}

	target = path
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	return target, body, instance, ""
}

// addQuery adds the query argument v (a string, number, boolean, null or a list of strings) as the parameter n;
// label names the argument in the message. A non-empty message means an invalid value.
func addQuery(q url.Values, n, label string, v json.RawMessage) string {
	v = bytes.TrimSpace(v)
	switch {
	case len(v) == 0 || bytes.Equal(v, []byte("null")):
	case v[0] == '"':
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return label + ": must be a string, number or boolean"
		}
		q.Set(n, s)
	case v[0] == '[':
		// a repeated query parameter (analytics filter conditions)
		var list []string
		if err := json.Unmarshal(v, &list); err != nil {
			return label + ": must be a string, number, boolean or a list of strings"
		}
		q[n] = list
	case v[0] == '{':
		return label + ": must be a string, number, boolean or a list of strings"
	default:
		q.Set(n, string(v))
	}
	return ""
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
