package api

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
)

// instanceDeploy is a deploy of the controller's deploy socket for an instance of the fleet (?instance=).
type instanceDeploy struct {
	instance, site, app, label string
	activate, dryRun, wait     bool
}

// deployToInstance serves POST /api/deploy?instance=<instance ID or name>&site=…|app=… on a controller: it forwards
// the archive (streamed, never buffered) through the fleet connection to the instance's upload-site-version or
// upload-app-version with source push (and wait for an app), so the instance stores the version like a deploy
// through its own deploy endpoint, and passes the instance's answer on. The token must hold sites:deploy (a site)
// or apps:deploy (an app) on all resources; the instance runs the upload with its fleet token cut down to the
// token's scopes on all resources (authz.GlobalScopes), like the fleet proxy. Only JSON answers pass, with the
// proxy's header allow-list and X-NPME-Fleet-Forwarded: 1. The body and the token are never logged.
func deployToInstance(ctx context.Context, d Deps, w http.ResponseWriter, r *http.Request, p authz.Principal, in instanceDeploy) {
	if in.instance == "" {
		writeDeployError(w, Err(http.StatusUnprocessableEntity, "invalid_input", "The query parameter instance is empty.",
			"Set it to the ID or name of an instance of this controller's fleet, or leave it out to deploy here."))
		return
	}
	if d.Fleet == nil {
		writeDeployError(w, fleetUnavailable())
		return
	}
	if err := d.Fleet.RequireController(ctx); err != nil {
		writeDeployError(w, fleetError(ctx, d, err))
		return
	}
	kind, ref, need := "sites", in.site, authz.ScopeSitesDeploy
	if in.app != "" {
		kind, ref, need = "apps", in.app, authz.ScopeAppsDeploy
	}
	scopes := authz.GlobalScopes(p)
	if !slices.Contains(scopes, need) {
		// resource-limited grants give no rights on other instances
		writeDeployError(w, Err(http.StatusForbidden, "missing_scope",
			fmt.Sprintf("Deploying to another instance of the fleet needs the scope %s on all resources.", need),
			fmt.Sprintf("Use a token with a grant of %s on all resources (kind \"*\").", need)))
		return
	}
	id, ok := fleetInstanceID(d, in.instance)
	if !ok {
		writeDeployError(w, fleetError(ctx, d, fleet.ErrNotFound))
		return
	}

	target := "/api/v1/" + kind + "/" + url.PathEscape(ref) + "/versions"
	lim, _ := localUpload("/api/v1/" + kind + "/x/versions")
	if r.ContentLength > lim.maxBytes {
		writeDeployError(w, Err(http.StatusRequestEntityTooLarge, "body_too_large", lim.detail, lim.hint))
		return
	}
	// the upload deadline of the local handler. The write deadline only bounds the proxy's own answers (errors after
	// a forward that failed late): an app with wait gets 600 s more, as the instance may answer only after its 540 s
	// wait. copyFlushing sets its own deadline before each chunk of the instance's answer, and nothing bounds the
	// wait for that answer here: nginx's proxy_read_timeout (600 s) and the instance's wait do.
	rc := http.NewResponseController(w)
	dl := time.Now().Add(lim.deadline)
	_ = rc.SetReadDeadline(dl) // not supported by every writer (tests)
	if in.app != "" && in.wait && !in.dryRun {
		dl = dl.Add(deployWriteDeadline)
	}
	_ = rc.SetWriteDeadline(dl)

	q := url.Values{}
	q.Set("activate", strconv.FormatBool(in.activate))
	q.Set("dry_run", strconv.FormatBool(in.dryRun))
	q.Set("source", "push")
	if in.label != "" {
		q.Set("label", in.label)
	}
	if in.app != "" && in.wait {
		q.Set("wait", "true")
	}
	var body io.ReadCloser = http.NoBody
	var limited *limitedBody
	if r.ContentLength != 0 {
		// streamed: the transport reads the caller's body while it writes it into the tunnel
		limited = &limitedBody{r: http.MaxBytesReader(w, r.Body, lim.maxBytes)}
		body = limited
	}
	out, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://fleet"+target+"?"+q.Encode(), body)
	if err != nil {
		writeDeployError(w, Err(http.StatusUnprocessableEntity, "invalid_input", "The site or app reference cannot be sent.",
			"Use the ID or name of the site or app on the instance."))
		return
	}
	if r.ContentLength > 0 {
		out.ContentLength = r.ContentLength
	}
	out.Header = r.Header.Clone() // Forward drops the credentials and the forwarding headers
	resp, err := d.Fleet.Forward(ctx, id, fleet.Caller{Actor: p.Label, Scopes: scopes}, out)
	if err != nil {
		if limited != nil && limited.tooBig.Load() { // a body without Content-Length went over the limit
			writeDeployError(w, Err(http.StatusRequestEntityTooLarge, "body_too_large", lim.detail, lim.hint))
			return
		}
		writeDeployError(w, fleetError(ctx, d, err))
		return
	}
	defer resp.Body.Close()
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil ||
		(mt != "application/json" && mt != "application/problem+json") {
		writeDeployError(w, Err(http.StatusBadGateway, "fleet_unreachable", "The instance did not answer the deploy with JSON.",
			"Check the instance; deploy there directly to see its answer."))
		return
	}
	if resp.StatusCode/100 == 2 {
		d.Fleet.AfterWrite(ctx, id, target)
	}
	w.Header().Set("Content-Security-Policy", proxyCSP)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	copyAnswerHeaders(w.Header(), resp.Header)
	w.Header().Set(fleetForwardedHeader, "1")
	w.WriteHeader(resp.StatusCode)
	copyFlushing(w, resp)
}

// fleetInstanceID returns the ID of the instance with this ID or, else, this name (names are unique).
func fleetInstanceID(d Deps, ref string) (string, bool) {
	list := d.Fleet.Instances()
	for _, i := range list {
		if i.ID == ref {
			return i.ID, true
		}
	}
	for _, i := range list {
		if i.Name == ref {
			return i.ID, true
		}
	}
	return "", false
}
