package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// DeployPath is the only route of the deploy socket: nginx proxies https://<domain>/api/deploy of a host with a
// deploy endpoint to it.
const DeployPath = "/api/deploy"

// DeployHandler serves the public deploy endpoint (Ruling 12): POST /api/deploy?site=<id|name>&label=&activate=&dry_run=
// with the archive as body. Only a Bearer token counts; cookies and forwarded headers are never read. Failed
// authentications go through limiter (key auth.IPKey of the client address), whose slot is freed right after the
// token check, so long uploads hold none. The answer is the one of upload-site-version with source push.
func DeployHandler(d Deps, limiter *auth.LoginLimiter) http.Handler {
	if d.Log == nil {
		d.Log = slog.Default()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != DeployPath {
			writeDeployError(w, Err(http.StatusNotFound, "not_found", "There is no endpoint at this path.",
				"Deploy with POST "+DeployPath+"?site=<site ID or name>."))
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeDeployError(w, Err(http.StatusMethodNotAllowed, "method_not_allowed", "This path only supports POST.",
				"Send the archive with POST "+DeployPath+"?site=<site ID or name>."))
			return
		}
		ctx, ip := r.Context(), hostOf(r.RemoteAddr)

		// The limiter counts running attempts too: the slot is taken before the token check.
		done, wait, ok := limiter.Reserve(auth.IPKey(ip))
		if !ok {
			writeDeployError(w, tooManyAttempts(wait))
			return
		}
		p, err := deployPrincipal(ctx, d, r.Header.Get("Authorization"), ip)
		done(err == nil && p.Kind == "")
		if err != nil {
			d.Log.Error("deploy endpoint: check the token", "error", err)
			writeDeployError(w, internalError())
			return
		}
		if p.Kind == "" {
			writeDeployError(w, Err(http.StatusUnauthorized, "unauthenticated", "Authentication required.",
				"Send a deploy token as \"Authorization: Bearer <token>\" (for example the repository secret NPME_DEPLOY_TOKEN)."))
			return
		}
		if !p.CanAny(authz.ScopeSitesDeploy) {
			writeDeployError(w, missingScope(authz.ScopeSitesDeploy))
			return
		}
		ctx = authz.WithPrincipal(ctx, p)

		q := r.URL.Query()
		activate, err := boolQuery(q.Get("activate"), true)
		if err != nil {
			writeDeployError(w, queryError("activate"))
			return
		}
		dryRun, err := boolQuery(q.Get("dry_run"), false)
		if err != nil {
			writeDeployError(w, queryError("dry_run"))
			return
		}
		ref := q.Get("site")
		if ref == "" {
			writeDeployError(w, Err(http.StatusUnprocessableEntity, "invalid_input", "The query parameter site is missing.",
				"Add ?site=<site ID or name> to the URL."))
			return
		}
		site, err := siteFor(ctx, d, ref, authz.ScopeSitesDeploy)
		if err != nil {
			writeDeployError(w, err)
			return
		}
		res, err := uploadVersion(ctx, d, sites.Actor{Principal: p, IP: ip}, site.ID, r.Body, w,
			sites.DeployOptions{Source: sites.SourcePush, Label: q.Get("label"), Activate: activate, DryRun: dryRun})
		if err != nil {
			writeDeployError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(res)
	})
}

// deployPrincipal checks a Bearer token. It returns the zero Principal for a missing or invalid token; an error
// means the backend failed.
func deployPrincipal(ctx context.Context, d Deps, authorization, ip string) (authz.Principal, error) {
	token, ok := BearerToken(authorization)
	if !ok || d.Tokens == nil {
		return authz.Principal{}, nil
	}
	p, err := d.Tokens.Authenticate(ctx, token, ip)
	if errors.Is(err, authz.ErrTokenInvalid) {
		return authz.Principal{}, nil
	}
	return p, err
}

// boolQuery parses a boolean query parameter; empty means def.
func boolQuery(v string, def bool) (bool, error) {
	if v == "" {
		return def, nil
	}
	return strconv.ParseBool(v)
}

func queryError(name string) error {
	return Err(http.StatusUnprocessableEntity, "invalid_input", fmt.Sprintf("The query parameter %s must be true or false.", name),
		"Fix the query parameter named in the detail and send the request again.")
}

// writeDeployError writes a problem with the headers of a huma.ErrorWithHeaders wrapper (Retry-After of 429 and
// 503). Anything that is not a *Problem becomes 500 internal_error.
func writeDeployError(w http.ResponseWriter, err error) {
	var he huma.HeadersError
	if errors.As(err, &he) {
		for k, vs := range he.GetHeaders() {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
	}
	var p *Problem
	if !errors.As(err, &p) {
		p = internalError().(*Problem)
	}
	WriteProblem(w, p)
}
