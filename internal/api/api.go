// Package api serves the REST API under /api/v1.
package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/version"
)

const (
	sessionCookie = "npme_session"
	csrfHeader    = "X-NPME-Request"
)

// Deps are the services the API uses. Any field may be nil (for example for
// the OpenAPI export); a nil service means its credential type never matches.
type Deps struct {
	Store    *store.Store
	Users    *auth.Users
	Setup    *auth.Setup
	Sessions *auth.Sessions
	Limiter  *auth.LoginLimiter
	TOTP     *auth.TOTP
	Tokens   *authz.Tokens
	Audit    *audit.Logger
	Now      func() time.Time
}

// New builds the API handler and the huma API that operations register on.
func New(d Deps) (http.Handler, huma.API) {
	if d.Now == nil {
		d.Now = time.Now
	}
	cfg := huma.DefaultConfig("nginx-proxy-manager-extended API", version.Version)
	cfg.OpenAPIPath = "/api/v1/openapi"
	cfg.DocsPath = "/api/docs"
	cfg.SchemasPath = "/api/v1/schemas"
	cfg.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		"bearer":  {Type: "http", Scheme: "bearer", Description: "API token (npme_...)"},
		"session": {Type: "apiKey", In: "cookie", Name: sessionCookie, Description: "Browser session cookie"},
	}

	mux := http.NewServeMux()
	h := humago.New(mux, cfg)
	h.UseMiddleware(authMiddleware(d))
	registerSystem(h)
	return mux, h
}

func authMiddleware(d Deps) func(huma.Context, func(huma.Context)) {
	return func(ctx huma.Context, next func(huma.Context)) {
		var meta OpMeta
		if op := ctx.Operation(); op != nil {
			if m, ok := op.Metadata[metaKey].(OpMeta); ok {
				meta = m
			}
		}

		p, fromCookie := resolvePrincipal(ctx, d)
		if p.Kind == "" {
			if !meta.Public {
				writeProblem(ctx, Err(http.StatusUnauthorized, "unauthenticated",
					"Authentication required.",
					"Send an API token as \"Authorization: Bearer <token>\" or log in to get a session cookie."))
				return
			}
		} else {
			if meta.SessionOnly && p.Kind == authz.PrincipalToken {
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
			ctx = huma.WithContext(ctx, authz.WithPrincipal(ctx.Context(), p))
		}
		next(ctx)
	}
}

// resolvePrincipal returns the zero Principal when no valid credential is present.
func resolvePrincipal(ctx huma.Context, d Deps) (p authz.Principal, fromCookie bool) {
	reqCtx := ctx.Context()
	if hv := ctx.Header("Authorization"); hv != "" {
		token, ok := strings.CutPrefix(hv, "Bearer ")
		if !ok || d.Tokens == nil {
			return authz.Principal{}, false
		}
		p, err := d.Tokens.Authenticate(reqCtx, strings.TrimSpace(token), clientIP(ctx))
		if err != nil {
			return authz.Principal{}, false
		}
		return p, false
	}
	c, err := huma.ReadCookie(ctx, sessionCookie)
	if err != nil || c.Value == "" || d.Sessions == nil {
		return authz.Principal{}, false
	}
	sess, err := d.Sessions.Lookup(reqCtx, c.Value)
	if err != nil {
		return authz.Principal{}, false
	}
	label := ""
	if d.Users != nil {
		u, err := d.Users.GetByID(reqCtx, sess.UserID)
		if err != nil {
			return authz.Principal{}, false
		}
		label = u.Username
	}
	return authz.SessionPrincipal(sess.UserID, label), true
}

func isMutating(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

func clientIP(ctx huma.Context) string {
	host, _, err := net.SplitHostPort(ctx.RemoteAddr())
	if err != nil {
		return ctx.RemoteAddr()
	}
	return host
}

func writeProblem(ctx huma.Context, err error) {
	p := err.(*Problem)
	ctx.SetHeader("Content-Type", "application/problem+json")
	ctx.SetStatus(p.Status)
	_ = json.NewEncoder(ctx.BodyWriter()).Encode(p)
}
