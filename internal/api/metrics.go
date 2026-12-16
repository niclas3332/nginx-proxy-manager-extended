package api

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// MetricsAuth guards the /metrics handler: a session cookie or a Bearer token
// with the metrics:read scope on all resources is required (the metrics cover
// every host), unless public is true. /metrics is
// read-only, so a cookie request needs no CSRF header. Errors are problem+json.
func MetricsAuth(d Deps, public bool, next http.Handler) http.Handler {
	log := d.Log
	if log == nil {
		log = slog.Default()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if public {
			next.ServeHTTP(w, r)
			return
		}
		cookie := ""
		if c, err := r.Cookie(sessionCookie); err == nil {
			cookie = c.Value
		}
		p, _, err := authenticate(r.Context(), d, r.Header.Get("Authorization"), cookie, r.RemoteAddr)
		switch {
		case err != nil:
			log.Error("resolve credentials", "error", err)
			WriteProblem(w, Err(http.StatusInternalServerError, "internal_error",
				"Internal error.", "Try again later; if it persists, check the server logs."))
		case p.Kind == "":
			WriteProblem(w, Err(http.StatusUnauthorized, "unauthenticated",
				"Authentication required.",
				"Send an API token as \"Authorization: Bearer <token>\" or log in to get a session cookie."))
		case !p.Can(authz.ScopeMetricsRead, authz.KindAll, "*"):
			WriteProblem(w, Err(http.StatusForbidden, "missing_scope",
				fmt.Sprintf("Missing scope %q.", authz.ScopeMetricsRead),
				fmt.Sprintf("This token needs the %q scope on all resources (kind \"*\").", authz.ScopeMetricsRead)))
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// WriteProblem writes err, which must be a *Problem, as problem+json. A 401 carries WWW-Authenticate.
func WriteProblem(w http.ResponseWriter, err error) {
	p := err.(*Problem)
	if p.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", WWWAuthenticate)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(p)
}
