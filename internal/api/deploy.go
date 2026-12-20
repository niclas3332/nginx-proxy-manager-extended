package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/builds"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/gitsrc"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// DeployPath is the only route of the deploy socket: nginx proxies https://<domain>/api/deploy of a host with a
// deploy endpoint to it.
const DeployPath = "/api/deploy"

// WebhookPathPrefix is the path of git webhook deliveries on the deploy socket: POST /api/hooks/git/<webhook ID>
// (P14 Ruling 16); nginx proxies it like DeployPath.
const WebhookPathPrefix = "/api/hooks/git/"

// maxWebhookBody is the largest webhook delivery (nginx: client_max_body_size 5m).
const maxWebhookBody = 5 << 20

var webhookIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// DeployHandler serves the public deploy endpoint (Ruling 12): POST /api/deploy?site=<id|name>&label=&activate=&dry_run=
// or POST /api/deploy?app=<id|name>&label=&activate=&dry_run=&wait= (both optionally with &instance=) with the
// archive as body. Only a Bearer token counts; cookies and forwarded headers are never read. Failed
// authentications go through limiter (key auth.IPKey of the client address), whose slot is freed right after the
// token check, so long uploads hold none. The answer is the one of upload-site-version or upload-app-version with
// source push; for an app it adds deploy (with wait=true after the deploy finished: 201 when done, 422
// app_deploy_failed when it failed, 202 after 540 s while it runs). With instance=<instance ID or name> a fleet
// controller forwards the deploy to that instance and answers with the instance's answer (deployToInstance). Paths
// below WebhookPathPrefix are git webhook deliveries (gitWebhook).
func DeployHandler(d Deps, limiter *auth.LoginLimiter) http.Handler {
	if d.Log == nil {
		d.Log = slog.Default()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if id, ok := strings.CutPrefix(r.URL.Path, WebhookPathPrefix); ok {
			gitWebhook(d, limiter, w, r, id)
			return
		}
		if r.URL.Path != DeployPath {
			writeDeployError(w, Err(http.StatusNotFound, "not_found", "There is no endpoint at this path.",
				"Deploy with POST "+DeployPath+"?site=<site ID or name> or ?app=<app ID or name>."))
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeDeployError(w, Err(http.StatusMethodNotAllowed, "method_not_allowed", "This path only supports POST.",
				"Send the archive with POST "+DeployPath+"?site=<site ID or name> or ?app=<app ID or name>."))
			return
		}
		ctx, ip := r.Context(), hostOf(r.RemoteAddr)
		unauthenticated := Err(http.StatusUnauthorized, "unauthenticated", "Authentication required.",
			"Send a deploy token as \"Authorization: Bearer <token>\" (for example the repository secret NPME_DEPLOY_TOKEN).")
		// No credential is no attempt: it neither takes nor counts a limiter slot (behind a shared address it
		// could lock everyone else out).
		if r.Header.Get("Authorization") == "" {
			writeDeployError(w, unauthenticated)
			return
		}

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
			writeDeployError(w, unauthenticated)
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
		waitDeploy, err := boolQuery(q.Get("wait"), false)
		if err != nil {
			writeDeployError(w, queryError("wait"))
			return
		}
		siteRef, appRef := q.Get("site"), q.Get("app")
		switch {
		case siteRef != "" && appRef != "":
			writeDeployError(w, Err(http.StatusUnprocessableEntity, "invalid_input", "Send either site or app, not both.",
				"Use ?site=<site ID or name> for a static site or ?app=<app ID or name> for an app."))
			return
		case siteRef == "" && appRef == "":
			writeDeployError(w, Err(http.StatusUnprocessableEntity, "invalid_input", "The query parameter site or app is missing.",
				"Add ?site=<site ID or name> or ?app=<app ID or name> to the URL."))
			return
		}
		if q.Has("instance") {
			deployToInstance(ctx, d, w, r, p, instanceDeploy{
				instance: q.Get("instance"), site: siteRef, app: appRef, label: q.Get("label"),
				activate: activate, dryRun: dryRun, wait: waitDeploy,
			})
			return
		}
		if appRef != "" {
			deployApp(ctx, d, w, r, p, ip, appRef, apps.DeployOptions{
				Source: sites.SourcePush, Label: q.Get("label"), Activate: activate, DryRun: dryRun,
			}, waitDeploy)
			return
		}
		if !p.CanAny(authz.ScopeSitesDeploy) {
			writeDeployError(w, missingScope(authz.ScopeSitesDeploy))
			return
		}
		site, err := siteFor(ctx, d, siteRef, authz.ScopeSitesDeploy)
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

// gitWebhook serves POST /api/hooks/git/<id> (P14 Ruling 16): the delivery is verified with the source's webhook
// secret (constant-time compares in gitsrc) and only asks for a poll; no Bearer token is read. The deploy limiter slot
// is reserved before the lookup: an unknown ID or a wrong signature is a failed attempt of the client address. The
// body is never logged. Every answered delivery is counted in npme_git_webhooks_total.
func gitWebhook(d Deps, limiter *auth.LoginLimiter, w http.ResponseWriter, r *http.Request, id string) {
	count := func(result string) {
		if d.Metrics != nil {
			d.Metrics.GitWebhook(result)
		}
	}
	notFound := Err(http.StatusNotFound, "not_found", "There is no webhook at this path.",
		"Copy the webhook URL from the git source in npme (it changes when the source is deleted and created again).")
	if !webhookIDPattern.MatchString(id) {
		count("unknown")
		writeDeployError(w, notFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeDeployError(w, Err(http.StatusMethodNotAllowed, "method_not_allowed", "This path only supports POST.",
			"Let the git server send its webhook deliveries with POST."))
		return
	}
	done, wait, ok := limiter.Reserve(auth.IPKey(hostOf(r.RemoteAddr)))
	if !ok {
		writeDeployError(w, tooManyAttempts(wait))
		return
	}
	failed := false
	defer func() { done(failed) }()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookBody))
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &mbe):
		writeDeployError(w, Err(http.StatusRequestEntityTooLarge, "body_too_large", "The webhook delivery is larger than 5 MiB.",
			"Send only push events to this webhook."))
		return
	case err != nil:
		writeDeployError(w, Err(http.StatusBadRequest, "invalid_input", "The webhook delivery could not be read to its end.",
			"Let the git server send it again."))
		return
	}
	if d.Builds == nil {
		failed = true
		count("unknown")
		writeDeployError(w, notFound)
		return
	}
	push, err := d.Builds.Webhook(r.Context(), id, r.Header, body)
	var (
		syntaxErr *json.SyntaxError
		typeErr   *json.UnmarshalTypeError
	)
	switch {
	case errors.Is(err, gitsrc.ErrSignature):
		failed = true
		count("bad_signature")
		writeDeployError(w, Err(http.StatusUnauthorized, "webhook_signature_invalid", "The webhook signature is missing or wrong.",
			"Set the webhook secret of the git source as the secret of the webhook (GitLab: \"Secret token\"), or rotate it in npme and set the new one."))
	case errors.Is(err, builds.ErrNotFound):
		failed = true
		count("unknown")
		writeDeployError(w, notFound)
	case errors.Is(err, builds.ErrWebhookRateLimited):
		count("rate_limited")
		writeDeployError(w, huma.ErrorWithHeaders(
			Err(http.StatusTooManyRequests, "rate_limited", "More than 30 webhook deliveries for this source within a minute.",
				"Wait a minute; the next poll builds the newest commit anyway."),
			http.Header{"Retry-After": {"60"}}))
	case errors.As(err, &syntaxErr), errors.As(err, &typeErr):
		count("ignored")
		writeDeployError(w, Err(http.StatusBadRequest, "invalid_input", "The push event is not valid JSON.",
			"Set the content type of the webhook to application/json."))
	case err != nil:
		d.Log.Error("git webhook: handle the delivery", "error", err)
		writeDeployError(w, internalError())
	case push.Ping:
		count("ignored")
		writeDeployJSON(w, http.StatusOK, map[string]any{"ok": true})
	case push.Ignored:
		count("ignored")
		writeDeployJSON(w, http.StatusAccepted, map[string]any{"ignored": push.Event})
	default:
		count("accepted")
		writeDeployJSON(w, http.StatusAccepted, map[string]any{"accepted": true})
	}
}

func writeDeployJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// deployWait is how long wait=true waits for the deploy of an app; the write deadline is set to deployWriteDeadline
// after the upload (nginx's deploy location has proxy_read_timeout 600s).
var (
	deployWait          = 540 * time.Second
	deployWriteDeadline = 600 * time.Second
)

// deployApp uploads the body as a version of the app ref (apps:deploy) and answers like upload-app-version
// (appUploadAnswer): 201 with the version and the deploy state; with wait it first waits up to deployWait for the
// deploy to finish (202 when it still runs, 422 app_deploy_failed when it failed).
func deployApp(ctx context.Context, d Deps, w http.ResponseWriter, r *http.Request, p authz.Principal, ip, ref string, o apps.DeployOptions, wait bool) {
	if !p.CanAny(authz.ScopeAppsDeploy) {
		writeDeployError(w, missingScope(authz.ScopeAppsDeploy))
		return
	}
	a, err := appFor(ctx, d, ref, authz.ScopeAppsDeploy)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	v, err := uploadAppVersion(ctx, d, apps.Actor{Principal: p, IP: ip}, a.ID, r.Body, w, o)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	status, res, err := appUploadAnswer(ctx, d, w, a, v, o.DryRun, wait)
	var fp *deployFailedProblem
	switch {
	case errors.As(err, &fp):
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(fp.Status)
		_ = json.NewEncoder(w).Encode(fp)
	case err != nil: // the client went away
	default:
		writeDeployJSON(w, status, res)
	}
}

// appUploadAnswer is the answer to an uploaded app version v (deploy socket and upload-app-version): the version
// with its live state and the deploy of the version. With wait it first waits up to deployWait for the deploy to end
// (status 202 when it still runs; the write deadline becomes deployWriteDeadline, as the upload deadline started
// before the upload); a deploy that failed comes back as *deployFailedProblem (422 app_deploy_failed). Any other
// error means the client went away during the wait.
func appUploadAnswer(ctx context.Context, d Deps, w http.ResponseWriter, a apps.App, v apps.Version, dryRun, wait bool) (int, appUploadBody, error) {
	status := http.StatusCreated
	res := appUploadBody{Version: appVersionResponse(v, apps.App{}), DryRun: dryRun}
	if dryRun {
		return status, res, nil
	}
	var dp apps.Deploy
	if wait {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(deployWriteDeadline))
		wctx, cancel := context.WithTimeout(ctx, deployWait)
		var err error
		dp, err = d.Apps.WaitDeploy(wctx, a.ID, v.ID)
		cancel()
		if errors.Is(err, context.DeadlineExceeded) {
			status, err = http.StatusAccepted, nil
		}
		if err != nil {
			return 0, appUploadBody{}, err
		}
	}
	if dp.VersionID != v.ID { // WaitDeploy returns another version's deploy when one replaced it
		dp = apps.Deploy{}
	}
	if dp.FinishedAt.IsZero() {
		if view, err := d.Apps.Get(ctx, a.ID); err == nil && view.Deploy != nil && view.Deploy.VersionID == v.ID {
			dp = *view.Deploy
		}
	}
	if dp.VersionID != "" {
		b := appDeployResponse(dp)
		res.Deploy = orNull[appDeployBody]{&b}
	}
	if after, err := d.Apps.Resolve(ctx, a.ID); err == nil {
		res.Version = appVersionResponse(v, after)
	}
	if wait && dp.Stage == apps.DeployFailed {
		return 0, appUploadBody{}, deployFailed(a, res, dp)
	}
	return status, res, nil
}

// deployFailedProblem is 422 app_deploy_failed with the version and deploy of the answer as extension members.
type deployFailedProblem struct {
	*Problem
	Version appVersionBody        `json:"version"`
	Deploy  orNull[appDeployBody] `json:"deploy"`
	DryRun  bool                  `json:"dry_run"`
}

// deployFailed is the answer to a wait=true deploy that failed: 422 problem+json app_deploy_failed, so curl --fail
// and the CLI see the failure; the body keeps version and deploy.
func deployFailed(a apps.App, res appUploadBody, dp apps.Deploy) *deployFailedProblem {
	p := Err(http.StatusUnprocessableEntity, "app_deploy_failed",
		fmt.Sprintf("The deploy of version %d of app %s failed: %s", res.Version.Number, a.Name, dp.Error),
		fmt.Sprintf("Read the app log (GET /api/v1/apps/%s/logs) and, for a failed build, the build log "+
			"(GET /api/v1/apps/%s/versions/%d/build-log). The live version did not change unless the app was stopped.",
			a.Name, a.Name, res.Version.Number)).(*Problem)
	return &deployFailedProblem{Problem: p, Version: res.Version, Deploy: res.Deploy, DryRun: res.DryRun}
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
