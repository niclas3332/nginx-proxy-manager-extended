// Package api serves the REST API under /api/v1.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/adminnet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/backup"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/builds"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/crowdsec"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/dnsmgmt"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/domainexp"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/errorlog"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/histimport"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/notify"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/npmimport"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/oauth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/runtimes"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/security"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/segments"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sso"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sysstats"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/version"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/wizard"
)

const (
	sessionCookie = "__Host-npme_session"
	csrfHeader    = "X-NPME-Request"

	// WWWAuthenticate is the WWW-Authenticate header value of every 401 response.
	WWWAuthenticate = `Bearer realm="npme"`
)

// BearerToken returns the token of an "Authorization: <scheme> <token>" header
// value when the scheme is Bearer (case-insensitive) and the token is not empty.
func BearerToken(authorization string) (string, bool) {
	scheme, token, ok := strings.Cut(authorization, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

// Deps are the services the API uses. Any field may be nil (for example for
// the OpenAPI export); a nil service means its credential type never matches.
type Deps struct {
	Store    *store.Store
	Users    *auth.Users
	Setup    *auth.Setup
	Sessions *auth.Sessions
	Limiter  *auth.LoginLimiter
	TOTP     *auth.TOTP
	Passkeys *auth.Passkeys // nil: passkeys are unavailable
	SSO      *sso.Service   // OIDC relying party; nil: 409 oidc_unavailable
	OAuth    *oauth.Service // OAuth authorization server for /mcp; nil: 409 oauth_unavailable
	Tokens   *authz.Tokens
	Audit    *audit.Logger
	Proxy    *proxy.Service
	Certs    *certs.Service
	Nginx    *nginx.Controller // may be nil: /nginx/* answers 503
	// Analytics may be nil: the analytics endpoints answer 503 analytics_unavailable.
	Analytics *analytics.Service
	Import    *npmimport.Service
	// Events receives notification events; nil publishes nothing.
	Events events.Publisher
	// Notify serves the notification endpoints (channels, rules, history, settings, update status).
	Notify *notify.Service
	// Fleet serves the Fleet page operations; nil answers 503 fleet_unavailable.
	Fleet *fleet.Service
	// Uptime serves the uptime monitors, incidents, status pages and uptime settings.
	Uptime *uptime.Service
	// DNS serves the DNS management (zones and records of the DNS credentials used for it); nil answers 503.
	DNS *dnsmgmt.Service
	// Domains serves the domain registration expiry (RDAP).
	Domains *domainexp.Service
	// Segments serves the saved analytics filters; nil answers 503 segments_unavailable.
	Segments *segments.Service
	// Errors serves the error incidents and error settings; the error rows come from Analytics.
	Errors *errorlog.Service
	// Scanner serves the scanner blocker: status, blocks and settings.
	Scanner *scanner.Service
	// CrowdSec serves the CrowdSec bouncer: status, settings, decisions and sync; nil answers with 503 (OpenAPI export).
	CrowdSec *crowdsec.Service
	// AllowSources returns the fleet entries of the scanner allow list: fleet = the fleet list of this controller,
	// shared = the copy a controller shares with this instance, controller = that controller's name. nil = only the
	// local allow_cidrs.
	AllowSources func(ctx context.Context) (fleet []string, shared []string, controller string)
	// AllowHostSources returns the hostname entries of the fleet allow list (fleet, on a controller) and of the copy
	// a controller shares (shared). nil = none.
	AllowHostSources func(ctx context.Context) (fleet []string, shared []string)
	// CrowdSecAccessLogPath is the path of the access log file for CrowdSec (shown in the settings).
	CrowdSecAccessLogPath string
	// Sites serves the static sites, their versions, upload URLs, release sources and workflows.
	Sites *sites.Service
	// Apps serves the apps, their versions, logs and settings; outside apps mode it answers apps_disabled.
	Apps *apps.Service
	// Runtimes lists, installs and deletes the Node.js and PHP runtimes; nil without NPME_APPS=on.
	Runtimes *runtimes.Manager
	// Builds serves the git sources, builds and previews; nil answers git operations with 503 (OpenAPI export).
	Builds *builds.Service
	// Security serves the security scan overview, findings, packages and settings; nil answers with 503 (OpenAPI export).
	Security *security.Service
	// Backups serves the backups, the backup settings and the restore flow.
	Backups *backup.Service
	// History imports access log history from an accesslog-collector; nil (analytics storage off) answers 503.
	History *histimport.Service
	// BuildLogs holds the git build logs (the LogStore of Builds); nil: logs are empty.
	BuildLogs *builds.LogStore
	// Metrics counts the git webhook deliveries of the deploy socket (npme_git_webhooks_total); nil counts nothing.
	Metrics *metrics.Metrics
	// LoginIPs remembers the networks of successful logins; nil disables "login from a new address".
	LoginIPs *auth.LoginIPs
	// ProxyHints counts requests with a forwarding header from untrusted addresses; nil lists no suggestions.
	ProxyHints *analytics.ProxyHints
	// System samples the resources of this instance (System page); nil answers 503 system_unavailable.
	System *sysstats.Sampler
	// SystemStore holds the minute history; nil (analytics storage off) answers the history with 503 analytics_unavailable.
	SystemStore *sysstats.Store
	Now         func() time.Time
	Log         *slog.Logger // nil uses slog.Default()

	// AdminGate may be nil (tests, OpenAPI export): a changed admin port access then applies at the next re-read.
	AdminGate *adminnet.Gate
	// AdminAllow are the CIDRs of NPME_ADMIN_ALLOW (with loopback), for display only.
	AdminAllow []string

	// Checker runs the setup wizard checks; nil answers like NPME_NGINX=off.
	Checker *wizard.Checker
	// HTTPPort and HTTPSPort are nginx's ports inside the container (NPME_HTTP_PORT, NPME_HTTPS_PORT), for display.
	HTTPPort, HTTPSPort int
}

// New builds the API handler and the huma API that operations register on.
func New(d Deps) (http.Handler, huma.API) {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
	cfg := huma.DefaultConfig("nginx-proxy-manager-extended API", version.Version)
	cfg.OpenAPIPath = "/api/v1/openapi"
	cfg.DocsPath = "" // own page: registerDocs
	cfg.SchemasPath = "/api/v1/schemas"
	cfg.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		"bearer":  {Type: "http", Scheme: "bearer", Description: "API token (npme_...)"},
		"session": {Type: "apiKey", In: "cookie", Name: sessionCookie, Description: "Browser session cookie"},
	}

	mux := http.NewServeMux()
	h := humago.New(mux, cfg)
	root := &rootHandler{}
	h.UseMiddleware(authMiddleware(d))
	registerSystem(h, d)
	registerSetup(h, d)
	registerSetupRestore(h, d)
	registerAuth(h, d)
	registerPasskeys(h, d)
	registerOIDC(h, d)
	registerOAuth(h, d)
	registerTokens(h, d)
	registerAudit(h, d)
	registerHosts(h, d)
	registerAccessLists(h, d)
	registerNetworks(h, d)
	registerProxyProfiles(h, d)
	registerDNSProviders(h)
	registerDNSCredentials(h, d)
	registerDNS(h, d)
	registerCertificates(h, d)
	registerNginx(h, d)
	registerAnalytics(h, d)
	registerAnalyticsLive(h, d)
	registerAnalyticsCSV(h, d)
	registerSegments(h, d)
	registerNotifications(h, d)
	registerUptime(h, d)
	registerStatusPages(h, d)
	registerErrors(h, d)
	registerScanner(h, d)
	registerCrowdSec(h, d)
	registerBlockCheck(h, d)
	registerBlockChecks(h, d)
	registerThreats(h, d)
	registerHoneypots(h, d)
	registerSites(h, d)
	registerSitesSettings(h, d)
	registerDNSCheck(h, d)
	registerDomains(h, d)
	registerApps(h, d)
	registerGitSources(h, d)
	registerBuilds(h, d)
	registerSecurity(h, d)
	registerBackups(h, d)
	registerConfig(h, d, root)
	registerNPMImport(h, d)
	registerHistoryImport(h, d)
	registerAdminPort(h, d)
	registerWizard(h, d)
	registerFleet(h, d, root)
	registerFleetLists(h, d, root)
	registerFleetCSV(h, d)
	// any method and any path below the instance's /api/v1/: a plain handler with its own authentication (like /mcp)
	mux.Handle(fleetProxyPattern, fleetProxy(d))
	registerDocs(mux)
	handler := rejectBadText(problemFallback(mux))
	// set once, before any request: the config export and import call operations through it
	root.h, root.oapi = handler, h.OpenAPI()
	return handler, h
}

// rejectBadText answers 422 invalid_input before any handler when the decoded path, a query key or value, or the
// JSON body (\u0000 escape) holds a NUL byte or invalid UTF-8: Postgres refuses such text with an error that would
// become a 500. A path segment "." or ".." is 404. Upload bodies (IsUploadPath) are binary and stay untouched; the
// other bodies are at most 1 MiB (the server's body limit), read once and replaced.
func rejectBadText(next http.Handler) http.Handler {
	bad := func(s string) bool { return strings.IndexByte(s, 0) >= 0 || !utf8.ValidString(s) }
	invalid := func(w http.ResponseWriter) {
		WriteProblem(w, Err(http.StatusUnprocessableEntity, "invalid_input", "Text must be valid UTF-8 without NUL bytes.",
			"Remove NUL bytes and invalid UTF-8 from the path, the query and the body."))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for seg := range strings.SplitSeq(r.URL.Path, "/") {
			if seg == "." || seg == ".." {
				WriteProblem(w, Err(http.StatusNotFound, "not_found", "There is no API endpoint at this path.",
					"Check the path; the API docs at /api/docs list every operation."))
				return
			}
		}
		if bad(r.URL.Path) {
			invalid(w)
			return
		}
		if q, err := url.ParseQuery(r.URL.RawQuery); err == nil {
			for k, vs := range q {
				if bad(k) || slices.ContainsFunc(vs, bad) {
					invalid(w)
					return
				}
			}
		}
		if r.Body != nil && !IsUploadPath(r.Method, r.URL.Path) &&
			strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
			b, err := io.ReadAll(r.Body)
			if err == nil && hasJSONNul(b) {
				invalid(w)
				return
			}
			var rest io.Reader = bytes.NewReader(b)
			if err != nil { // too large or broken: the handler sees the same error after the bytes read so far
				rest = io.MultiReader(rest, errReader{err})
			}
			r.Body = io.NopCloser(rest)
		}
		next.ServeHTTP(w, r)
	})
}

// hasJSONNul reports whether JSON text holds a raw NUL byte or the escape \u0000 (an escaped backslash before
// "u0000" is plain text).
func hasJSONNul(b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 {
		return true
	}
	for i := 0; ; {
		j := bytes.Index(b[i:], []byte(`\u0000`))
		if j < 0 {
			return false
		}
		j += i
		n := 0
		for k := j - 1; k >= 0 && b[k] == '\\'; k-- {
			n++
		}
		if n%2 == 0 {
			return true
		}
		i = j + 1
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// problemFallback answers requests that match no route with problem+json: 405 method_not_allowed (with the
// Allow header of the mux) when another method of the path has a route, otherwise 404 not_found.
func problemFallback(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, pattern := mux.Handler(r)
		if pattern != "" {
			mux.ServeHTTP(w, r)
			return
		}
		// The mux's own fallback handler tells 404 from 405 by its status and sets Allow.
		probe := &statusProbe{header: http.Header{}}
		h.ServeHTTP(probe, r)
		var p error
		if probe.status == http.StatusMethodNotAllowed {
			w.Header().Set("Allow", probe.header.Get("Allow"))
			p = Err(http.StatusMethodNotAllowed, "method_not_allowed", "This path does not support the "+r.Method+" method.",
				"Use one of the methods in the Allow header; the API docs at /api/docs list every operation.")
		} else {
			p = Err(http.StatusNotFound, "not_found", "There is no API endpoint at this path.",
				"Check the path; the API docs at /api/docs list every operation.")
		}
		WriteProblem(w, p)
	})
}

// statusProbe records the status and headers of a handler and drops the body.
type statusProbe struct {
	header http.Header
	status int
}

func (p *statusProbe) Header() http.Header { return p.header }
func (p *statusProbe) WriteHeader(status int) {
	if p.status == 0 {
		p.status = status
	}
}
func (p *statusProbe) Write(b []byte) (int, error) {
	p.WriteHeader(http.StatusOK)
	return len(b), nil
}

func authMiddleware(d Deps) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		meta := MetaOf(ctx.Operation())
		// Public operations that change state (login, claim, passkey sign-in) need the header too, so a
		// cross-site form cannot start them in the user's browser (login CSRF).
		if meta.Public && isMutating(ctx.Method()) && ctx.Header(csrfHeader) != "1" {
			writeProblem(ctx, Err(http.StatusForbidden, "csrf_header_missing",
				"This request must carry the "+csrfHeader+" header.",
				"Add the header \""+csrfHeader+": 1\". Scripts should use API tokens instead of a password login."))
			return
		}

		p, sessionID, err := resolvePrincipal(ctx, d)
		fromCookie := sessionID != ""
		if err != nil {
			d.Log.Error("resolve credentials", "error", err)
			writeProblem(ctx, Err(http.StatusInternalServerError, "internal_error",
				"Internal error.", "Try again later; if it persists, check the server logs."))
			return
		}
		if p.Kind == "" {
			if !meta.Public {
				writeProblem(ctx, Err(http.StatusUnauthorized, "unauthenticated",
					"Authentication required.",
					"Send an API token as \"Authorization: Bearer <token>\" or log in to get a session cookie."))
				return
			}
		} else {
			fleetSession := p.Kind == authz.PrincipalFleet && p.ControllerSession && meta.FleetSession
			if meta.SessionOnly && (p.Kind == authz.PrincipalToken || (p.Kind == authz.PrincipalFleet && !fleetSession)) {
				writeProblem(ctx, Err(http.StatusForbidden, "session_required",
					"This operation is only available to a logged-in user.",
					"Log in with your username and password; API tokens cannot use this operation."))
				return
			}
			if fromCookie && isMutating(ctx.Method()) && ctx.Header(csrfHeader) != "1" {
				writeProblem(ctx, Err(http.StatusForbidden, "csrf_header_missing",
					"Requests authenticated by cookie must carry the "+csrfHeader+" header.",
					"Add the header \""+csrfHeader+": 1\" to the request."))
				return
			}
			if meta.Scope != "" && !p.CanAny(meta.Scope) {
				writeProblem(ctx, Err(http.StatusForbidden, "missing_scope",
					fmt.Sprintf("Missing scope %q.", meta.Scope),
					fmt.Sprintf("This token needs the %q scope.", meta.Scope)))
				return
			}
			rctx := authz.WithPrincipal(ctx.Context(), p)
			if sessionID != "" {
				rctx = context.WithValue(rctx, sessionIDKey{}, sessionID)
			}
			ctx = huma.WithContext(ctx, rctx)
		}
		next(ctx)
	}
}

// resolvePrincipal returns the zero Principal when no valid credential is present; sessionID is the session of a
// cookie principal ("" otherwise). A non-nil error means the backend failed; the credential state is unknown.
func resolvePrincipal(ctx huma.Context, d Deps) (p authz.Principal, sessionID string, err error) {
	cookie := ""
	if c, cerr := huma.ReadCookie(ctx, sessionCookie); cerr == nil {
		cookie = c.Value
	}
	return authenticate(ctx.Context(), d, ctx.Header("Authorization"), cookie, ctx.RemoteAddr())
}

type inProcessPrincipalKey struct{}

type sessionIDKey struct{}

// sessionIDFrom returns the session of a request authenticated by its session cookie ("" otherwise).
func sessionIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(sessionIDKey{}).(string)
	return id
}

// viaOAuth reports whether the request runs as the principal of an OAuth grant (an MCP tool call through OAuth).
// A fleet principal (a request of the controller, set the same way by the fleet member) is none.
func viaOAuth(ctx context.Context) bool {
	p, ok := ctx.Value(inProcessPrincipalKey{}).(authz.Principal)
	return ok && p.Kind != "" && p.Kind != authz.PrincipalFleet
}

// WithInProcessPrincipal marks an in-process request (an MCP tool call) as authenticated as p: the /mcp handler
// checked p's OAuth access token, which /api/v1 itself never accepts. Only code inside npme can set it.
func WithInProcessPrincipal(ctx context.Context, p authz.Principal) context.Context {
	return context.WithValue(ctx, inProcessPrincipalKey{}, p)
}

// authenticate checks the credentials of a request: the Authorization header
// value, the session cookie value and the remote address. A Bearer header
// wins over the cookie. It returns the zero Principal when no valid credential
// is present; sessionID is the session of a cookie principal ("" otherwise); a
// non-nil error means the backend failed. A principal set with
// WithInProcessPrincipal comes first (no header lookup, no last_used update).
func authenticate(reqCtx context.Context, d Deps, authorization, cookie, remoteAddr string) (p authz.Principal, sessionID string, err error) {
	if p, ok := reqCtx.Value(inProcessPrincipalKey{}).(authz.Principal); ok && p.Kind != "" {
		return p, "", nil
	}
	if authorization != "" {
		token, ok := BearerToken(authorization)
		if !ok || d.Tokens == nil {
			return authz.Principal{}, "", nil
		}
		p, err := d.Tokens.Authenticate(reqCtx, token, hostOf(remoteAddr))
		if errors.Is(err, authz.ErrTokenInvalid) {
			return authz.Principal{}, "", nil
		}
		return p, "", err
	}
	if cookie == "" || d.Sessions == nil {
		return authz.Principal{}, "", nil
	}
	sess, err := d.Sessions.Lookup(reqCtx, cookie)
	if errors.Is(err, auth.ErrSessionInvalid) {
		return authz.Principal{}, "", nil
	}
	if err != nil {
		return authz.Principal{}, "", err
	}
	label := ""
	if d.Users != nil {
		u, err := d.Users.GetByID(reqCtx, sess.UserID)
		if errors.Is(err, auth.ErrNotFound) {
			return authz.Principal{}, "", nil
		}
		if err != nil {
			return authz.Principal{}, "", err
		}
		label = u.Username
	}
	return authz.SessionPrincipal(sess.UserID, label), sess.ID, nil
}

func isMutating(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

func clientIP(ctx huma.Context) string { return hostOf(ctx.RemoteAddr()) }

// hostOf returns the IP part of a remote address ("ip:port"), or addr itself.
func hostOf(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

// limitKey returns the rate-limit key of a client address (see auth.IPKey).
func limitKey(ip string) string { return auth.IPKey(ip) }

func writeProblem(ctx huma.Context, err error) {
	p := err.(*Problem)
	if p.Status == http.StatusUnauthorized {
		ctx.SetHeader("WWW-Authenticate", WWWAuthenticate)
	}
	ctx.SetHeader("Content-Type", "application/problem+json")
	ctx.SetStatus(p.Status)
	_ = json.NewEncoder(ctx.BodyWriter()).Encode(p)
}
