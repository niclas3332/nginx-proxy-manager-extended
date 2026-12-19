package fleet

import (
	"context"
	"net/http"
	"strings"
	"unicode"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

const (
	headerActor  = "X-NPME-Fleet-Actor"
	headerScopes = "X-NPME-Fleet-Scopes"
	maxActorLen  = 100
)

// ControllerHandler serves requests that arrive from the controller over the fleet transport. It drops every
// credential and proxy header the request came with, reads the acting user and scopes from the fleet headers,
// resolves the principal and routes: /fleet/ to internal, /api/v1/ to apiHandler as an in-process request
// (RemoteAddr "fleet"), everything else 404.
//
// resolve gets the sanitized actor and the known scopes; withPrincipal marks the context as authenticated
// (api.WithInProcessPrincipal; passed in so this package does not import internal/api).
func ControllerHandler(apiHandler, internal http.Handler,
	resolve func(r *http.Request, actor string, scopes []authz.Scope) (authz.Principal, error),
	withPrincipal func(context.Context, authz.Principal) context.Context) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor := cleanActor(r.Header.Get(headerActor))
		scopes := parseScopes(r.Header.Get(headerScopes))
		r.Header.Del("Cookie")
		r.Header.Del("Authorization")
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-forwarded-") {
				r.Header.Del(k)
			}
		}
		r.Header.Del(headerActor)
		r.Header.Del(headerScopes)

		switch {
		case strings.HasPrefix(r.URL.Path, "/fleet/"):
			internal.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/api/v1/"):
			p, err := resolve(r, actor, scopes)
			if err != nil {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"status":403,"code":"fleet_membership_invalid","detail":"The fleet token is not valid.","hint":"Leave the fleet and pair this instance again."}`))
				return
			}
			r2 := r.WithContext(withPrincipal(r.Context(), p))
			r2.RemoteAddr = "fleet"
			apiHandler.ServeHTTP(w, r2)
		default:
			http.NotFound(w, r)
		}
	})
}

func cleanActor(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > maxActorLen {
		s = strings.ToValidUTF8(s[:maxActorLen], "")
	}
	return s
}

func parseScopes(h string) []authz.Scope {
	var out []authz.Scope
	for _, part := range strings.Split(h, ",") {
		if s, err := authz.ParseScope(strings.TrimSpace(part)); err == nil {
			out = append(out, s)
		}
	}
	return out
}
