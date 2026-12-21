package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/time/rate"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/oauth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/version"
)

// MaxBodyBytes is the largest request body /mcp accepts.
const MaxBodyBytes = 1 << 20

// Instructions are the server instructions every MCP client receives at initialize.
const Instructions = "npme manages an nginx reverse proxy: hosts, access lists, networks, proxy profiles, certificates, DNS credentials and request analytics. 1) Tools that change something accept dry_run: call them with dry_run=true first and show the user the result (for hosts the nginx config diff) before the real call. 2) update tools replace the whole object: read it with the matching get tool, change the fields, send every field back. 3) Errors are JSON with a machine-readable code and a hint that says what to do next; missing_scope means the API token lacks a permission that only a human can grant. 4) IDs come from the list tools. 5) On a fleet controller the tools take instance (an ID or name from list_fleet_instances) to run on another instance; get_fleet_list and get_fleet_live ask every instance at once."

const (
	defaultRate  rate.Limit = 5
	defaultBurst            = 30

	// maxLimiters is the size of the limiter map above which idle entries are dropped.
	maxLimiters = 1000
	// limiterIdle is how long an entry must be unused before it may be dropped.
	limiterIdle = 10 * time.Minute

	// requestTimeout bounds one /mcp request in the SDK (backstop against long-lived streams). It stays below
	// the admin server's WriteTimeout of 60 s.
	requestTimeout = 55 * time.Second

	// Failed Bearer attempts per client network (auth.IPKey): 30 in a fixed 15-minute window answer 429 until the
	// window ends; at most 4096 networks are tracked (P16b Ruling 21).
	maxBearerFailures  = 30
	bearerFailWindow   = 15 * time.Minute
	maxBearerFailHosts = 4096
)

// OAuthAuthenticator checks OAuth access tokens (oauth.Service).
type OAuthAuthenticator interface {
	// Authenticate returns the grant's principal for an access token issued for resource; authz.ErrTokenInvalid
	// when the token is unknown, expired, revoked, for another resource or OAuth is off.
	Authenticate(ctx context.Context, bearer, resource, ip string) (authz.Principal, error)
	// Enabled reports whether OAuth is on.
	Enabled(ctx context.Context) bool
}

// Options configure NewHandler.
type Options struct {
	API     http.Handler // REST handler from api.New
	Tools   []Tool       // from BuildCatalog
	Tokens  *authz.Tokens
	Metrics *metrics.Metrics // nil: not counted
	Log     *slog.Logger     // nil: slog.Default()
	Rate    rate.Limit       // per token; 0 means 5
	Burst   int              // 0 means 30
	// OAuth checks OAuth access tokens (npmoa_) on admin requests; nil refuses them.
	OAuth OAuthAuthenticator
	// Origin returns the admin origin of a request through the admin host (api.AdminOrigin); nil or false: the
	// request is no admin request, so OAuth access tokens are refused and 401 answers carry no resource_metadata.
	Origin func(*http.Request) (string, bool)
	// CORSOrigins returns the browser origins that may call /mcp cross-origin (setting mcp_cors_origins); nil or an
	// empty list: browser mode is off and the Origin check refuses every cross-origin request.
	CORSOrigins func(context.Context) []string
	// FleetController reports whether this instance is a fleet controller; then the tools with a FleetDef are listed
	// with the argument instance. nil: never.
	FleetController func(context.Context) bool
}

// corsAllowHeaders are the request headers a listed browser origin may send to /mcp.
const corsAllowHeaders = "Authorization, Content-Type, Mcp-Session-Id, Mcp-Protocol-Version"

type limiterEntry struct {
	lim  *rate.Limiter
	last time.Time
}

type handler struct {
	o   Options
	mcp *mcp.StreamableHTTPHandler

	mu       sync.Mutex
	limiters map[string]*limiterEntry // by token ID

	fails *failCounter
}

// viaOAuthKey marks the context of a request authenticated by an OAuth access token.
type viaOAuthKey struct{}

// NewHandler returns the /mcp handler: origin check, body limit, Bearer token, rate limit per token, then the
// SDK's stateless Streamable HTTP handler with a server per request that only has the tools the token may use.
func NewHandler(o Options) http.Handler {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Rate == 0 {
		o.Rate = defaultRate
	}
	if o.Burst == 0 {
		o.Burst = defaultBurst
	}
	checkTools(o.Tools)
	h := &handler{o: o, limiters: map[string]*limiterEntry{}, fails: &failCounter{windows: map[string]*failWindow{}}}
	h.mcp = mcp.NewStreamableHTTPHandler(h.server, &mcp.StreamableHTTPOptions{
		Stateless:           true,
		JSONResponse:        true,
		MaxRequestBodyBytes: MaxBodyBytes,
		// DNS rebinding needs a browser, which has no Bearer token; Origin is checked by CrossOriginProtection.
		DisableLocalhostProtection: true,
	})

	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		api.WriteProblem(w, api.Err(http.StatusForbidden, "origin_not_allowed",
			"Cross-origin requests to /mcp are not allowed.",
			"Use an MCP client that runs outside the browser, or call /mcp from the same origin."))
	}))
	gated := cop.Handler(http.HandlerFunc(h.serve))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if h.corsAllowed(r) {
			// Browser mode: a listed origin passes the Origin check and gets CORS headers, never credentials (the
			// Bearer token is the only credential, and the browser sends no cookie because Allow-Credentials is absent).
			hd := w.Header()
			hd.Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
			hd.Add("Vary", "Origin")
			hd.Set("Access-Control-Expose-Headers", "WWW-Authenticate, Mcp-Session-Id, Retry-After")
			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
				hd.Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
				hd.Set("Access-Control-Allow-Headers", corsAllowHeaders)
				hd.Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			h.serve(w, r)
			return
		}
		gated.ServeHTTP(w, r)
	})
}

// corsAllowed reports whether r carries an Origin listed in mcp_cors_origins (exact match).
func (h *handler) corsAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || h.o.CORSOrigins == nil {
		return false
	}
	return slices.Contains(h.o.CORSOrigins(r.Context()), origin)
}

func (h *handler) serve(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > MaxBodyBytes {
		api.WriteProblem(w, api.Err(http.StatusRequestEntityTooLarge, "body_too_large",
			"The request body is larger than 1 MiB.", "Send a smaller request."))
		return
	}

	token, ok := api.BearerToken(r.Header.Get("Authorization"))
	if !ok {
		h.writeUnauthenticated(w, r, false)
		return
	}
	// The token is checked first: a valid token is always served, so a broken client or an attacker sharing the
	// address cannot lock out working clients. Only invalid values are throttled.
	ip := hostOf(r.RemoteAddr)
	p, viaOAuth, err := h.authenticate(r, token, ip)
	if errors.Is(err, authz.ErrTokenInvalid) {
		now := time.Now()
		wait, blocked := h.fails.blocked(ip, now)
		h.fails.add(ip, now)
		if blocked {
			w.Header().Set("Retry-After", strconv.Itoa(max(int(math.Ceil(wait.Seconds())), 1)))
			api.WriteProblem(w, api.Err(http.StatusTooManyRequests, "too_many_attempts",
				"Too many failed token attempts from this address.", "Wait before trying again, and check the token the client sends."))
			return
		}
		h.writeUnauthenticated(w, r, true)
		return
	}
	if err != nil {
		h.o.Log.Error("mcp: authenticate token", "error", err)
		api.WriteProblem(w, api.Err(http.StatusInternalServerError, "internal_error",
			"Internal error.", "Try again later; if it persists, check the server logs."))
		return
	}

	if !h.allow(p.TokenID, time.Now()) {
		w.Header().Set("Retry-After", "1")
		api.WriteProblem(w, api.Err(http.StatusTooManyRequests, "rate_limited",
			"Too many MCP requests for this token.", "Wait a second and try again."))
		return
	}

	// Only POST carries a JSON-RPC body; the SDK answers other methods with 405 and Allow: POST.
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
				api.WriteProblem(w, api.Err(http.StatusRequestEntityTooLarge, "body_too_large",
					"The request body is larger than 1 MiB.", "Send a smaller request."))
				return
			}
			api.WriteProblem(w, api.Err(http.StatusBadRequest, "bad_request",
				"The request body cannot be read.", "Send the request again."))
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))

		listen, valid := bodyListen(body)
		if !valid {
			api.WriteProblem(w, api.Err(http.StatusBadRequest, "invalid_input",
				"The request body is not a single valid JSON value.", "Send one JSON-RPC message."))
			return
		}
		// A batch would run its messages in parallel past the per-token rate limit; MCP dropped batches in
		// 2025-06-18.
		if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 && trimmed[0] == '[' {
			api.WriteProblem(w, api.Err(http.StatusBadRequest, "invalid_input",
				"Batches are not supported.", "Send one JSON-RPC message per request."))
			return
		}
		if listen || isListen(r) {
			api.WriteProblem(w, api.Err(http.StatusBadRequest, "invalid_input",
				"Subscriptions are not supported.", "npme's MCP server is stateless; poll the list and get tools instead."))
			return
		}
	}

	ctx := authz.WithPrincipal(r.Context(), p)
	if viaOAuth {
		ctx = context.WithValue(ctx, viaOAuthKey{}, true)
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	h.mcp.ServeHTTP(&noStoreWriter{ResponseWriter: w}, r.WithContext(ctx))
}

// isListen reports whether the request is a subscriptions/listen call (Mcp-Method header), which would open
// an SSE stream that stays open.
func isListen(r *http.Request) bool {
	for _, v := range r.Header.Values("Mcp-Method") {
		if strings.TrimSpace(v) == "subscriptions/listen" {
			return true
		}
	}
	return false
}

// bodyListen reports whether the body asks for subscriptions/listen. It is stricter than the SDK's decoder:
// valid is false unless the body is exactly one valid JSON value, and a top-level key of the message (or of
// any element of a batch) that equals "method" case-insensitively counts, with every duplicate checked.
func bodyListen(body []byte) (listen, valid bool) {
	if !json.Valid(body) {
		return false, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber() // a number beyond float64 (1e400) is valid JSON
	first, err := dec.Token()
	if err != nil {
		return false, false
	}
	if first != json.Delim('[') {
		listen, err = valueListen(dec, first)
		return listen, err == nil
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return false, false
		}
		l, err := valueListen(dec, t)
		if err != nil {
			return false, false
		}
		listen = listen || l
	}
	return listen, true
}

// valueListen reads the rest of the value that starts with first. For an object it reports whether a top-level
// key equal to "method" (case-insensitive) has the value subscriptions/listen.
func valueListen(dec *json.Decoder, first json.Token) (bool, error) {
	if first != json.Delim('{') {
		return false, skipValue(dec, first)
	}
	listen := false
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return false, err
		}
		v, err := dec.Token()
		if err != nil {
			return false, err
		}
		if key, _ := k.(string); strings.EqualFold(key, "method") {
			if s, _ := v.(string); s == "subscriptions/listen" {
				listen = true
			}
		}
		if err := skipValue(dec, v); err != nil {
			return false, err
		}
	}
	_, err := dec.Token() // the closing '}'
	return listen, err
}

// skipValue reads the rest of the value that starts with first (nothing for a scalar).
func skipValue(dec *json.Decoder, first json.Token) error {
	if d, ok := first.(json.Delim); !ok || (d != '{' && d != '[') {
		return nil
	}
	for depth := 1; depth > 0; {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
	}
	return nil
}

// checkTools adds every tool (both definitions of a tool with a FleetDef) to a throw-away server, so a tool the SDK rejects panics at startup with a clear
// message instead of on the first request.
func checkTools(tools []Tool) {
	s := mcp.NewServer(&mcp.Implementation{Name: "npme", Version: version.Version}, nil)
	defs := make([]*mcp.Tool, 0, 2*len(tools))
	for _, t := range tools {
		defs = append(defs, t.Def)
		if t.FleetDef != nil { // the definition with the argument instance (controller)
			defs = append(defs, t.FleetDef)
		}
	}
	for _, d := range defs {
		func() {
			defer func() {
				if v := recover(); v != nil {
					panic(fmt.Sprintf("mcpserver: tool %q is not valid for the MCP SDK: %v", d.Name, v))
				}
			}()
			s.AddTool(d, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) { return nil, nil })
		}()
	}
}

// noStoreWriter sets Cache-Control: no-store again when the headers are sent: the SDK overwrites it with
// "no-cache, no-transform".
type noStoreWriter struct {
	http.ResponseWriter
	wrote bool
}

func (w *noStoreWriter) setHeader() {
	if !w.wrote {
		w.wrote = true
		w.Header().Set("Cache-Control", "no-store")
	}
}

func (w *noStoreWriter) WriteHeader(status int) {
	w.setHeader()
	w.ResponseWriter.WriteHeader(status)
}

func (w *noStoreWriter) Write(b []byte) (int, error) {
	w.setHeader()
	return w.ResponseWriter.Write(b)
}

// FlushError is used by http.NewResponseController; a flush also sends the headers.
func (w *noStoreWriter) FlushError() error {
	w.setHeader()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

// Unwrap lets http.NewResponseController reach the underlying writer.
func (w *noStoreWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// authenticate checks a Bearer value: an OAuth access token only on an admin request, for the resource
// <admin origin>/mcp of this request (audience binding); any other value as an npme API token. viaOAuth reports an
// OAuth access token. authz.ErrTokenInvalid when the value is not accepted.
func (h *handler) authenticate(r *http.Request, token, ip string) (p authz.Principal, viaOAuth bool, err error) {
	if oauth.IsAccessToken(token) {
		origin, ok := h.origin(r)
		if !ok || h.o.OAuth == nil {
			return authz.Principal{}, false, authz.ErrTokenInvalid
		}
		p, err := h.o.OAuth.Authenticate(r.Context(), token, origin+oauth.ResourcePath, ip)
		return p, err == nil, err
	}
	if h.o.Tokens == nil {
		return authz.Principal{}, false, authz.ErrTokenInvalid
	}
	p, err = h.o.Tokens.Authenticate(r.Context(), token, ip)
	return p, false, err
}

// origin returns the admin origin of r; false when r did not come through the admin host.
func (h *handler) origin(r *http.Request) (string, bool) {
	if h.o.Origin == nil {
		return "", false
	}
	return h.o.Origin(r)
}

// writeUnauthenticated answers 401. rejected: a Bearer value was sent and refused (error="invalid_token", RFC 6750
// §3.1). On an admin request with OAuth on, WWW-Authenticate names the protected resource metadata (RFC 9728 §5.1),
// so MCP clients can start the OAuth flow.
func (h *handler) writeUnauthenticated(w http.ResponseWriter, r *http.Request, rejected bool) {
	challenge := api.WWWAuthenticate
	if rejected {
		challenge += `, error="invalid_token"`
	}
	if origin, ok := h.origin(r); ok && !strings.ContainsAny(origin, "\"\\") && h.o.OAuth != nil && h.o.OAuth.Enabled(r.Context()) {
		challenge += `, resource_metadata="` + origin + oauth.PathProtectedResource + `"`
	}
	p := api.Err(http.StatusUnauthorized, "unauthenticated",
		"An API token is required.",
		"Send \"Authorization: Bearer <token>\". Create a token on the Tokens page, for example with the preset \"AI agent\", or connect an MCP client with OAuth through the admin domain. Session cookies are not accepted on /mcp.")
	w.Header().Set("WWW-Authenticate", challenge)
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(p)
}

type failWindow struct {
	start time.Time
	n     int
}

// failCounter counts failed Bearer attempts per client network in fixed windows.
type failCounter struct {
	mu      sync.Mutex
	windows map[string]*failWindow
}

// blocked reports whether ip reached the failure limit in its current window, and the time until the window ends.
func (c *failCounter) blocked(ip string, now time.Time) (time.Duration, bool) {
	key := auth.IPKey(ip)
	c.mu.Lock()
	defer c.mu.Unlock()
	fw := c.windows[key]
	if fw == nil {
		return 0, false
	}
	if end := fw.start.Add(bearerFailWindow); now.Before(end) {
		return end.Sub(now), fw.n >= maxBearerFailures
	}
	delete(c.windows, key)
	return 0, false
}

// add counts one failed attempt of ip. A new network in a full table drops the ended windows, then the oldest.
func (c *failCounter) add(ip string, now time.Time) {
	key := auth.IPKey(ip)
	c.mu.Lock()
	defer c.mu.Unlock()
	if fw := c.windows[key]; fw != nil && now.Before(fw.start.Add(bearerFailWindow)) {
		fw.n++
		return
	}
	delete(c.windows, key)
	if len(c.windows) >= maxBearerFailHosts {
		oldest := ""
		for k, fw := range c.windows {
			if !now.Before(fw.start.Add(bearerFailWindow)) {
				delete(c.windows, k)
			} else if oldest == "" || fw.start.Before(c.windows[oldest].start) {
				oldest = k
			}
		}
		if len(c.windows) >= maxBearerFailHosts {
			delete(c.windows, oldest)
		}
	}
	c.windows[key] = &failWindow{start: now, n: 1}
}

// allow reports whether the token may make one more request now. When the map holds more than maxLimiters
// entries, entries unused for longer than limiterIdle are dropped.
func (h *handler) allow(tokenID string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.limiters[tokenID]
	if !ok {
		e = &limiterEntry{lim: rate.NewLimiter(h.o.Rate, h.o.Burst)}
		h.limiters[tokenID] = e
		if len(h.limiters) > maxLimiters {
			for id, x := range h.limiters {
				if now.Sub(x.last) > limiterIdle && id != tokenID {
					delete(h.limiters, id)
				}
			}
		}
	}
	e.last = now
	return e.lim.AllowN(now, 1)
}

// server builds the MCP server of one request with the tools the request's principal may use.
func (h *handler) server(r *http.Request) *mcp.Server {
	p, ok := authz.FromContext(r.Context())
	if !ok {
		return nil // the SDK answers 400; serve always sets the principal
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "npme", Title: "nginx-proxy-manager-extended", Version: version.Version},
		// Only tools, without listChanged and logging: a stateless server cannot deliver notifications.
		&mcp.ServerOptions{Instructions: Instructions, Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}}})
	controller := h.o.FleetController != nil && h.o.FleetController(r.Context())
	for _, t := range h.o.Tools {
		if t.Scope != "" && !p.CanAny(t.Scope) {
			continue
		}
		if controller && t.FleetDef != nil {
			t.Def, t.Instance = t.FleetDef, true
		}
		s.AddTool(t.Def, h.toolHandler(r, p, t))
	}
	return s
}

// toolHandler runs t through the REST handler, counts the call and logs one debug line without arguments or
// results.
func (h *handler) toolHandler(r *http.Request, p authz.Principal, t Tool) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		start := time.Now()
		var args []byte
		if req.Params != nil {
			args = req.Params.Arguments
		}
		var oauthPrincipal *authz.Principal
		if via, _ := r.Context().Value(viaOAuthKey{}).(bool); via {
			oauthPrincipal = &p
		}
		res, code := Call(ctx, h.o.API, r, t, args, h.o.Log, oauthPrincipal)
		outcome := "ok"
		if res.IsError {
			outcome = "error"
		}
		if h.o.Metrics != nil {
			h.o.Metrics.MCPToolCall(t.Def.Name, outcome)
		}
		h.o.Log.Debug("mcp tool call", "tool", t.Def.Name, "token_id", p.TokenID, "outcome", outcome,
			"code", code, "duration_ms", time.Since(start).Milliseconds())
		return res, nil
	}
}

// hostOf returns the IP part of a remote address ("ip:port"), or addr itself.
func hostOf(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}
