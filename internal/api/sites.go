package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

const (
	archiveHint     = "Upload a .zip or .tar.gz of the build folder with index.html at the top (no symlinks, at most 20 000 files and 1 GiB)."
	deployHostHint  = "Turn on Deploy endpoint on a host with a certificate"
	uploadURLDetail = "The upload URL is unknown, used or expired, or its creator signed out or lost access (token revoked, OAuth turned off)."
)

// ---- errors ----

// siteError maps an error of the sites service to an API problem. Unknown errors are logged and become a 500.
func siteError(ctx context.Context, log *slog.Logger, err error) error {
	var archErr *sites.ArchiveError
	var tooBig *http.MaxBytesError
	var verr *hosts.ValidationError
	var quotaErr *sites.QuotaError
	var rie *sites.ResponseInUseError
	switch {
	case errors.As(err, &archErr):
		return Err(http.StatusUnprocessableEntity, "site_archive_invalid", archErr.Reason, archiveHint)
	case errors.As(err, &tooBig):
		return Err(http.StatusRequestEntityTooLarge, "body_too_large", "The archive is larger than 256 MiB.",
			"Leave large media and source maps out of the build, or serve them from another host.")
	case errors.Is(err, sites.ErrUploadInterrupted):
		return Err(http.StatusBadRequest, "invalid_input", "The upload ended before the archive was complete.", "Send the archive again.")
	case errors.As(err, &quotaErr):
		return Err(http.StatusInsufficientStorage, "storage_full", "The sites quota is reached: "+quotaErr.Error()+".",
			"Delete old versions or lower keep_versions of your sites, or raise sites_quota_mb in the sites settings.")
	case errors.Is(err, sites.ErrStorageFull):
		return Err(http.StatusInsufficientStorage, "storage_full", "The data volume is full.",
			"Free space on the data volume or lower keep_versions.")
	case errors.Is(err, sites.ErrBusy):
		return huma.ErrorWithHeaders(
			Err(http.StatusServiceUnavailable, "deploy_busy", "Two deploys are running already.", "Wait 30 seconds and deploy again."),
			http.Header{"Retry-After": {"30"}})
	case errors.Is(err, sites.ErrTooManyUploadURLs):
		return tooManyUploadURLs()
	case errors.Is(err, sites.ErrDeployInProgress):
		return Err(http.StatusConflict, "deploy_in_progress", "A deploy or release check of this site is running.",
			"Wait until it has finished and try again.")
	case errors.Is(err, sites.ErrRateLimited):
		return huma.ErrorWithHeaders(
			Err(http.StatusTooManyRequests, "rate_limited", "Too many requests of this kind.", "Wait a minute and try again."),
			http.Header{"Retry-After": {"60"}})
	case errors.Is(err, sites.ErrUploadURLInvalid):
		return Err(http.StatusGone, "upload_url_invalid", uploadURLDetail,
			"Create a new upload URL (create-site-upload-url); each URL works once, for 15 minutes.")
	case errors.Is(err, sites.ErrNotFound):
		return siteNotFound()
	case errors.Is(err, sites.ErrVersionNotFound):
		return Err(http.StatusNotFound, "version_not_found", "There is no version with this ID or number.",
			"List the versions with list-site-versions.")
	case errors.Is(err, sites.ErrNoReleaseSource):
		return Err(http.StatusNotFound, "not_found", "This site has no GitHub release source.",
			"Set one with put-site-release-source.")
	case errors.Is(err, sites.ErrNameTaken):
		return Err(http.StatusConflict, "name_taken", "Another site has this name.", "Choose another name.")
	case errors.As(err, &rie):
		return Err(http.StatusConflict, "in_use", "This site answers blocked or limited requests: "+strings.Join(rie.Uses, "; ")+".",
			"Choose another answer there first (the host's Block and limit responses, the honeypot's response, or Blocked IPs → Settings → Responses).")
	case errors.Is(err, sites.ErrInUse), errors.Is(err, hosts.ErrInUse):
		return Err(http.StatusConflict, "in_use", "A host serves this site.",
			"Delete the hosts of kind site that serve it, or point them at another site, first.")
	case errors.Is(err, sites.ErrVersionActive):
		return Err(http.StatusConflict, "version_active", "This version is live.",
			"Activate another version first, then delete this one.")
	case errors.Is(err, sites.ErrNoPrevious):
		return Err(http.StatusConflict, "no_previous_version", "The site has no previous version to roll back to.",
			"Activate a version by its number with activate-site-version.")
	case errors.As(err, &verr):
		return Err(http.StatusUnprocessableEntity, "invalid_input", verr.Error(),
			"Fix the field named in the detail and send the request again.")
	}
	if p, ok := contextProblem(log, "sites", err); ok {
		return p
	}
	log.Error("sites service", "error", err)
	return internalError()
}

func tooManyUploadURLs() error {
	return huma.ErrorWithHeaders(
		Err(http.StatusServiceUnavailable, "deploy_busy", "This credential has 20 upload URLs open.",
			"Too many open upload URLs: use them or wait until they expire (at most 15 minutes)."),
		http.Header{"Retry-After": {"60"}})
}

func siteNotFound() error {
	return Err(http.StatusNotFound, "site_not_found", "There is no site with this ID or name.",
		"List the sites with list-sites; a token only sees the sites it has a grant for.")
}

// switchFailed is the problem of a version that is stored and live in the database while the switch of its files
// (the `current` link) failed. The service logged the cause.
func switchFailed(v sites.Version) error {
	return Err(http.StatusInternalServerError, "internal_error",
		fmt.Sprintf("Version %d is stored and marked live, but switching the site's files to it failed.", v.Number),
		"Restart npme to finish the switch (it links every site to its live version at start), or activate another "+
			"version and then this one again. The npme log names the cause.")
}

// siteFor resolves ref (ID or name) and checks scope on the site. A site the caller can neither read nor deploy
// (nor use scope on) answers 404 site_not_found, so names of other sites do not leak.
func siteFor(ctx context.Context, d Deps, ref string, scope authz.Scope) (sites.Site, error) {
	site, err := d.Sites.Resolve(ctx, ref)
	if err != nil {
		return sites.Site{}, siteError(ctx, d.Log, err)
	}
	p, _ := authz.FromContext(ctx)
	can := p.Can(scope, authz.KindSite, site.ID)
	if !can && !p.Can(authz.ScopeSitesRead, authz.KindSite, site.ID) && !p.Can(authz.ScopeSitesDeploy, authz.KindSite, site.ID) {
		return sites.Site{}, siteNotFound()
	}
	if !can {
		return sites.Site{}, missingScope(scope)
	}
	return site, nil
}

func siteActor(ctx context.Context, ip string) sites.Actor {
	p, _ := authz.FromContext(ctx)
	return sites.Actor{Principal: p, IP: ip}
}

// ---- bodies ----

type versionBody struct {
	ID          string    `json:"id" doc:"Empty in a dry run"`
	Number      int       `json:"number" doc:"1, 2, … per site; 0 in a dry run"`
	Label       string    `json:"label"`
	Source      string    `json:"source" doc:"upload, upload_url, push or release"`
	SourceRef   string    `json:"source_ref" doc:"Release tag; empty for other sources"`
	Files       int       `json:"files"`
	SizeBytes   int64     `json:"size_bytes" doc:"Extracted size"`
	SHA256      string    `json:"sha256" doc:"SHA-256 of the uploaded archive"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
	ActivatedAt time.Time `json:"activated_at,omitzero" doc:"Last activation; absent when never live"`
	Active      bool      `json:"active" doc:"This version is live"`
	Previous    bool      `json:"previous" doc:"rollback-site activates this version"`
}

type releaseSummaryBody struct {
	Enabled     bool      `json:"enabled"`
	Repo        string    `json:"repo"`
	LastResult  string    `json:"last_result"`
	DeployedTag string    `json:"deployed_tag"`
	LastCheckAt time.Time `json:"last_check_at,omitzero"`
}

type siteBody struct {
	ID                string                     `json:"id"`
	Name              string                     `json:"name"`
	KeepVersions      int                        `json:"keep_versions"`
	ActiveVersion     orNull[versionBody]        `json:"active_version" doc:"The live version; null when none is live"`
	PreviousVersionID string                     `json:"previous_version_id" doc:"Version that rollback-site activates; empty when none"`
	VersionsCount     int                        `json:"versions_count"`
	StorageBytes      int64                      `json:"storage_bytes" doc:"Extracted size of all stored versions"`
	Domains           []string                   `json:"domains" doc:"Domains of the hosts that serve the site"`
	HostIDs           []string                   `json:"host_ids" doc:"Hosts of kind site that serve the site (only those the caller can read)"`
	Release           orNull[releaseSummaryBody] `json:"release" doc:"GitHub release source; null when none is set"`
	CreatedAt         time.Time                  `json:"created_at"`
	UpdatedAt         time.Time                  `json:"updated_at"`
}

type releaseStatusBody struct {
	LastCheckAt      time.Time `json:"last_check_at,omitzero"`
	NextCheckAt      time.Time `json:"next_check_at,omitzero"`
	LastResult       string    `json:"last_result" doc:"not_modified, unchanged, deployed, failed, rate_limited or skipped; empty before the first check"`
	DeployedTag      string    `json:"deployed_tag" doc:"Tag of the last deployed release"`
	Failures         int       `json:"failures" doc:"Failed tries of the newest release; the poller skips it after 3 (check-site-release tries again)"`
	LastError        string    `json:"last_error"`
	RateLimitedUntil time.Time `json:"rate_limited_until,omitzero" doc:"GitHub's rate limit: no request before this time"`
	Running          bool      `json:"running" doc:"A check (poller or check-site-release) runs now"`
}

type releaseSourceBody struct {
	Enabled         bool              `json:"enabled"`
	Repo            string            `json:"repo"`
	AssetName       string            `json:"asset_name"`
	IntervalMinutes int               `json:"interval_minutes"`
	AutoActivate    bool              `json:"auto_activate"`
	TokenSet        bool              `json:"token_set" doc:"A GitHub token is stored (it is never returned)"`
	Status          releaseStatusBody `json:"status"`
}

type uploadBody struct {
	Version   versionBody `json:"version"`
	Activated bool        `json:"activated" doc:"The version is live (dry run: would be live)"`
	DryRun    bool        `json:"dry_run"`
	URLs      []string    `json:"urls" doc:"https://<domain>/ of the enabled hosts that serve the site"`
}

// ---- conversions ----

func versionResponse(v sites.Version, site sites.Site) versionBody {
	return versionBody{
		ID: v.ID, Number: v.Number, Label: v.Label, Source: string(v.Source), SourceRef: v.SourceRef, Files: v.Files,
		SizeBytes: v.SizeBytes, SHA256: v.SHA256, CreatedBy: v.CreatedBy, CreatedAt: v.CreatedAt, ActivatedAt: v.ActivatedAt,
		Active:   v.ID != "" && v.ID == site.ActiveVersionID,
		Previous: v.ID != "" && v.ID == site.PreviousVersionID,
	}
}

// deployedTag is the tag part of a release deploy key "<tag>#<asset id>".
func deployedTag(key string) string {
	tag, _, _ := strings.Cut(key, "#")
	return tag
}

func siteResponse(p authz.Principal, v sites.SiteView) siteBody {
	b := siteBody{
		ID: v.ID, Name: v.Name, KeepVersions: v.KeepVersions, PreviousVersionID: v.PreviousVersionID,
		VersionsCount: v.VersionsCount, StorageBytes: v.StorageBytes, Domains: append([]string{}, v.Domains...),
		HostIDs: p.FilterIDs(authz.ScopeHostsRead, authz.KindHost, v.HostIDs), CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt,
	}
	if v.Active != nil {
		av := versionResponse(*v.Active, v.Site)
		b.ActiveVersion = orNull[versionBody]{&av}
	}
	if r := v.Release; r != nil {
		b.Release = orNull[releaseSummaryBody]{&releaseSummaryBody{
			Enabled: r.Enabled, Repo: r.Repo, LastResult: r.LastResult, DeployedTag: deployedTag(r.DeployedKey), LastCheckAt: r.LastCheckAt,
		}}
	}
	return b
}

// releaseSourceResponse never copies TokenSealed: only whether a token is set.
func releaseSourceResponse(rs sites.ReleaseSource) releaseSourceBody {
	return releaseSourceBody{
		Enabled: rs.Enabled, Repo: rs.Repo, AssetName: rs.AssetName, IntervalMinutes: rs.IntervalMinutes,
		AutoActivate: rs.AutoActivate, TokenSet: rs.TokenSealed != "",
		Status: releaseStatusBody{
			LastCheckAt: rs.LastCheckAt, NextCheckAt: rs.NextCheckAt, LastResult: rs.LastResult, DeployedTag: deployedTag(rs.DeployedKey),
			Failures: rs.Failures, LastError: rs.LastError, RateLimitedUntil: rs.RateLimitedUntil,
		},
	}
}

// siteURLs are https://<domain>/ of the enabled hosts that serve the site (wildcard domains left out).
func siteURLs(ctx context.Context, d Deps, siteID string) []string {
	out := []string{}
	if d.Proxy == nil {
		return out
	}
	all, err := d.Proxy.ListHosts(ctx)
	if err != nil {
		d.Log.Warn("listing the hosts of a site failed", "site", siteID, "error", err)
		return out
	}
	for _, h := range all {
		if !h.Enabled || h.Kind != hosts.KindSite || h.Site == nil || h.Site.SiteID != siteID {
			continue
		}
		for _, dom := range h.Domains {
			if !strings.HasPrefix(dom, "*") {
				out = append(out, "https://"+dom+"/")
			}
		}
	}
	return out
}

// uploadVersion reads an archive from body (at most sites.MaxUploadBytes, with the long upload deadlines) and deploys
// it into the site ref. It returns API problems. Both REST uploads and the public deploy socket use it.
func uploadVersion(ctx context.Context, d Deps, a sites.Actor, ref string, body io.Reader, w http.ResponseWriter, o sites.DeployOptions) (uploadBody, error) {
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(uploadDeadline)
	_ = rc.SetReadDeadline(deadline) // not supported by every writer (tests)
	_ = rc.SetWriteDeadline(deadline)
	limited := http.MaxBytesReader(w, io.NopCloser(body), sites.MaxUploadBytes)
	res, err := d.Sites.Deploy(ctx, a, ref, limited, o)
	if err != nil {
		if res.Version.ID != "" {
			return uploadBody{}, switchFailed(res.Version)
		}
		return uploadBody{}, siteError(ctx, d.Log, err)
	}
	v := versionResponse(res.Version, sites.Site{})
	v.Active = res.Activated && !res.DryRun
	return uploadBody{Version: v, Activated: res.Activated, DryRun: res.DryRun, URLs: siteURLs(ctx, d, res.Version.SiteID)}, nil
}

// peekUploadGrant returns the grant of a one-time upload URL without using it up. A grant that is not for this
// endpoint (forKind false: an app URL sent to site-uploads or the reverse) is sites.ErrUploadURLInvalid and stays
// valid for its own endpoint; so is a grant whose creator can no longer use it (uploadGrantAlive).
func peekUploadGrant(ctx context.Context, d Deps, token string, forKind func(sites.UploadGrant) bool) (sites.UploadGrant, error) {
	g, err := d.Sites.Uploads().Peek(token)
	if err != nil {
		return sites.UploadGrant{}, err
	}
	if !forKind(g) {
		return sites.UploadGrant{}, sites.ErrUploadURLInvalid
	}
	if alive, err := uploadGrantAlive(ctx, d, g); err != nil {
		return sites.UploadGrant{}, err
	} else if !alive {
		return sites.UploadGrant{}, sites.ErrUploadURLInvalid
	}
	return g, nil
}

// takeUploadURL is the BeforeRead hook of an upload through a one-time upload URL: the deploy uses the URL up only
// once it holds the target, so a 409 or 503 leaves the URL valid. nil in a dry run (the URL stays valid).
func takeUploadURL(ctx context.Context, d Deps, token string, dryRun bool) func() error {
	if dryRun {
		return nil
	}
	return func() error {
		_, err := d.Sites.Uploads().Take(token, func(g sites.UploadGrant) bool {
			alive, err := uploadGrantAlive(ctx, d, g)
			if err != nil {
				d.Log.Error("checking the creator of an upload URL failed", "error", err)
			}
			return err == nil && alive
		})
		return err
	}
}

// uploadGrantAlive reports whether the creator of g can still use it: an OAuth grant needs OAuth on, a token
// principal an active token (an OAuth grant is one), a fleet principal (a URL created through the controller's
// fleet proxy) its active fleet token, a session principal its session that created the URL.
func uploadGrantAlive(ctx context.Context, d Deps, g sites.UploadGrant) (bool, error) {
	if g.OAuth && (d.OAuth == nil || !d.OAuth.Enabled(ctx)) {
		return false, nil
	}
	switch g.Principal.Kind {
	case authz.PrincipalToken, authz.PrincipalFleet:
		if d.Tokens == nil {
			return false, nil
		}
		err := d.Tokens.Active(ctx, g.Principal.TokenID)
		if errors.Is(err, authz.ErrTokenInvalid) {
			return false, nil
		}
		return err == nil, err
	case authz.PrincipalSession:
		if g.SessionID == "" || d.Sessions == nil {
			return false, nil
		}
		return d.Sessions.Active(ctx, g.SessionID, g.Principal.UserID)
	}
	return false, nil
}

// ---- inputs and outputs ----

type siteRefInput struct {
	ID string `path:"id" doc:"Site ID or name"`
}

type siteMutateInput struct {
	clientInfo
	ID     string `path:"id" doc:"Site ID or name"`
	DryRun bool   `query:"dry_run" doc:"Check the change without saving it"`
}

type siteVersionInput struct {
	clientInfo
	ID      string `path:"id" doc:"Site ID or name"`
	Version string `path:"version" doc:"Version ID or number"`
	DryRun  bool   `query:"dry_run" doc:"Check the change without saving it"`
}

type createSiteInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Check the site without saving it"`
	Body   struct {
		Name         string `json:"name" example:"shop" doc:"1–63 lower-case letters, digits and hyphens, not an ID. The CLI and workflows can use it instead of the ID."`
		KeepVersions int    `json:"keep_versions,omitempty" doc:"Versions kept, 1–100. Default 10. The live and the previous version are never removed."`
	}
}

type updateSiteInput struct {
	clientInfo
	ID     string `path:"id" doc:"Site ID or name"`
	DryRun bool   `query:"dry_run" doc:"Check the change without saving it"`
	Body   struct {
		Name         string `json:"name" example:"shop" doc:"1–63 lower-case letters, digits and hyphens, not an ID. Workflows that use the old name stop working."`
		KeepVersions int    `json:"keep_versions" doc:"Versions kept, 1–100. A smaller number applies with the next deploy."`
	}
}

type listSitesOutput struct {
	Body struct {
		Sites []siteBody `json:"sites"`
	}
}

type getSiteOutput struct {
	Body struct {
		Site siteBody `json:"site"`
	}
}

type siteChangeOutput struct {
	Status int
	Body   struct {
		Site   siteBody `json:"site"`
		DryRun bool     `json:"dry_run"`
	}
}

type listSiteVersionsOutput struct {
	Body struct {
		Versions []versionBody `json:"versions" doc:"Newest first"`
	}
}

type versionChangeOutput struct {
	Body struct {
		Version versionBody `json:"version"`
		DryRun  bool        `json:"dry_run"`
	}
}

type uploadOutput struct {
	Status int
	Body   uploadBody
}

// rawUpload keeps the request body unread (huma reads no binary body without a Body field) and the ResponseWriter
// for the deadlines and the size limit.
type rawUpload struct {
	clientInfo
	body io.Reader
	w    http.ResponseWriter
}

func (in *rawUpload) resolve(ctx huma.Context) {
	in.clientInfo.Resolve(ctx)
	in.body = ctx.BodyReader()
	_, in.w = humago.Unwrap(ctx)
}

type uploadSiteVersionInput struct {
	rawUpload
	ID       string `path:"id" doc:"Site ID or name"`
	Activate bool   `query:"activate" default:"true" doc:"Make the new version live"`
	Label    string `query:"label" doc:"Up to 200 characters, for example the commit SHA"`
	DryRun   bool   `query:"dry_run" doc:"Unpack and check the archive, store nothing"`
	Source   string `query:"source" enum:"upload,push" default:"upload" doc:"Source shown on the version: push marks it like a deploy through a deploy endpoint (a fleet controller sets it for npme deploy --instance)"`
}

// uploadSource is the version source of a REST upload: push when the caller asked for it, else upload.
func uploadSource(s string) sites.Source {
	if s == string(sites.SourcePush) {
		return sites.SourcePush
	}
	return sites.SourceUpload
}

func (in *uploadSiteVersionInput) Resolve(ctx huma.Context) []error {
	in.resolve(ctx)
	return nil
}

type uploadWithURLInput struct {
	rawUpload
	Token  string `query:"token" required:"true" doc:"Secret of the one-time upload URL"`
	DryRun bool   `query:"dry_run" doc:"Unpack and check the archive, store nothing; the URL stays valid"`
}

func (in *uploadWithURLInput) Resolve(ctx huma.Context) []error {
	in.resolve(ctx)
	return nil
}

type createUploadURLInput struct {
	clientInfo
	ID     string `path:"id" doc:"Site ID or name"`
	DryRun bool   `query:"dry_run" doc:"Check the request without creating a URL"`
	Body   struct {
		Activate *bool  `json:"activate,omitempty" doc:"Make the uploaded version live. Default true."`
		Label    string `json:"label,omitempty" doc:"Label of the uploaded version, up to 200 characters"`
	}
}

type uploadURLOutput struct {
	Status int
	Body   struct {
		URL       string    `json:"url" doc:"POST the archive here once; empty in a dry run"`
		ExpiresAt time.Time `json:"expires_at"`
		MaxBytes  int64     `json:"max_bytes" doc:"Largest archive accepted"`
		Curl      string    `json:"curl" doc:"Upload command; replace site.zip with the archive"`
		Notes     []string  `json:"notes"`
		DryRun    bool      `json:"dry_run"`
	}
}

type releaseSourceOutput struct {
	Body struct {
		ReleaseSource releaseSourceBody `json:"release_source"`
	}
}

type putReleaseSourceInput struct {
	clientInfo
	ID     string `path:"id" doc:"Site ID or name"`
	DryRun bool   `query:"dry_run" doc:"Check the source without saving it"`
	Body   struct {
		Enabled         bool    `json:"enabled" doc:"Poll GitHub on the interval"`
		Repo            string  `json:"repo" example:"octo-org/octo-site" doc:"GitHub repository owner/name"`
		AssetName       string  `json:"asset_name,omitempty" example:"site.zip" doc:"File of the release to deploy, ending in .zip, .tar.gz, .tgz or .tar. Default site.zip."`
		IntervalMinutes int     `json:"interval_minutes,omitempty" doc:"Minutes between checks: 2–1440 with a token, 10–1440 without. Default 5 with a token, 10 without."`
		AutoActivate    *bool   `json:"auto_activate,omitempty" doc:"Make a new release live at once. Default true."`
		Token           *string `json:"token,omitempty" writeOnly:"true" doc:"GitHub token (fine-grained, read-only Contents), needed for private repositories. Omitted: keep the stored token; empty: remove it. Never returned."`
	}
}

type releaseSourceChangeOutput struct {
	Body struct {
		ReleaseSource releaseSourceBody `json:"release_source"`
		DryRun        bool              `json:"dry_run"`
	}
}

type dryRunOutput struct {
	Body struct {
		DryRun bool `json:"dry_run"`
	}
}

type checkReleaseInput struct {
	clientInfo
	ID     string `path:"id" doc:"Site ID or name"`
	DryRun bool   `query:"dry_run" doc:"Check the change without saving it"`
	Async  bool   `query:"async" doc:"Answer 202 with check_id at once; the check runs on. Poll get-site-release-check for the outcome"`
}

type checkReleaseOutput struct {
	Status int
	Body   struct {
		Result  string       `json:"result" doc:"not_modified, unchanged, deployed, failed, rate_limited or skipped; empty in a dry run and while the check runs"`
		Tag     string       `json:"tag" doc:"Tag of the newest release"`
		Version *versionBody `json:"version,omitempty" doc:"The stored version when result is deployed"`
		Error   string       `json:"error"`
		DryRun  bool         `json:"dry_run"`
		CheckID string       `json:"check_id" doc:"ID of the check for get-site-release-check; empty in a dry run"`
		Running bool         `json:"running" doc:"The check still runs (202): poll get-site-release-check with check_id"`
	}
}

type releaseCheckInput struct {
	ID      string `path:"id" doc:"Site ID or name"`
	CheckID string `path:"check" doc:"check_id of check-site-release"`
}

// releaseCheckMargin: check-site-release waits for its check when the request has a deadline (an MCP call
// ends after 55 s): it answers 202 with check_id this long before the deadline.
const releaseCheckMargin = 5 * time.Second

type siteWorkflowInput struct {
	ID             string `path:"id" doc:"Site ID or name"`
	Variant        string `query:"variant" required:"true" enum:"push,pull" doc:"push: the workflow uploads to https://<domain>/api/deploy of host_id. pull: it publishes a GitHub release that the release source deploys."`
	Branch         string `query:"branch" doc:"Branch that triggers a deploy. Default main."`
	PackageManager string `query:"package_manager" enum:"npm,pnpm,none" doc:"Default npm. none: no install and build step."`
	NodeVersion    string `query:"node_version" doc:"Major version such as 24, or lts/*. Default 24."`
	BuildCommand   string `query:"build_command" doc:"One line. Default npm run build or pnpm run build."`
	OutputDir      string `query:"output_dir" doc:"Folder of the build output. Default dist."`
	HostID         string `query:"host_id" doc:"push only: a host with Deploy endpoint and a certificate"`
}

type workflowSecretBody struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type siteWorkflowOutput struct {
	Body struct {
		Filename string               `json:"filename" doc:"Path of the file in the repository"`
		YAML     string               `json:"yaml"`
		Secrets  []workflowSecretBody `json:"secrets" doc:"Repository secrets the workflow needs"`
		Steps    []string             `json:"steps" doc:"What to do, in plain language"`
	}
}

// deployURLOf returns https://<first domain>/api/deploy of a host with a deploy endpoint that the caller can read,
// or "" (the workflow generators then reject host_id).
func deployURLOf(ctx context.Context, d Deps, hostID string) (string, error) {
	p, _ := authz.FromContext(ctx)
	if hostID == "" || d.Proxy == nil || !p.Can(authz.ScopeHostsRead, authz.KindHost, hostID) {
		return "", nil
	}
	h, err := d.Proxy.GetHost(ctx, hostID)
	if errors.Is(err, hosts.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", proxyError(ctx, d.Log, err, "host_not_found")
	}
	if !h.DeployEndpoint || h.CertificateID == "" {
		return "", nil
	}
	for _, dom := range h.Domains {
		if !strings.HasPrefix(dom, "*") {
			return "https://" + dom + "/api/deploy", nil
		}
	}
	return "", nil
}

func registerSites(h huma.API, d Deps) {
	const tag = "sites"
	read, deploy, write, del := authz.ScopeSitesRead, authz.ScopeSitesDeploy, authz.ScopeSitesWrite, authz.ScopeSitesDelete

	viewOf := func(ctx context.Context, siteID string) (siteBody, error) {
		v, err := d.Sites.Get(ctx, siteID)
		if err != nil {
			return siteBody{}, siteError(ctx, d.Log, err)
		}
		p, _ := authz.FromContext(ctx)
		return siteResponse(p, v), nil
	}
	versionOut := func(ctx context.Context, siteID string, v sites.Version, dryRun bool) (*versionChangeOutput, error) {
		site, err := d.Sites.Resolve(ctx, siteID)
		if err != nil && !errors.Is(err, sites.ErrNotFound) {
			return nil, siteError(ctx, d.Log, err)
		}
		out := &versionChangeOutput{}
		out.Body.Version, out.Body.DryRun = versionResponse(v, site), dryRun
		return out, nil
	}

	Register(h, huma.Operation{
		OperationID: "list-sites", Method: http.MethodGet, Path: "/api/v1/sites",
		Summary: "List static sites", Tags: []string{tag},
		Description: "Static sites with their live version, storage use and the hosts that serve them. API tokens only see sites they have a sites:read grant for.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*listSitesOutput, error) {
		p, _ := authz.FromContext(ctx)
		list, err := d.Sites.List(ctx)
		if err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		out := &listSitesOutput{}
		out.Body.Sites = make([]siteBody, 0, len(list))
		for _, v := range list {
			if p.Can(read, authz.KindSite, v.ID) {
				out.Body.Sites = append(out.Body.Sites, siteResponse(p, v))
			}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-site", Method: http.MethodGet, Path: "/api/v1/sites/{id}",
		Summary: "Get a static site", Tags: []string{tag},
	}, OpMeta{Scope: read}, func(ctx context.Context, in *siteRefInput) (*getSiteOutput, error) {
		site, err := siteFor(ctx, d, in.ID, read)
		if err != nil {
			return nil, err
		}
		out := &getSiteOutput{}
		if out.Body.Site, err = viewOf(ctx, site.ID); err != nil {
			return nil, err
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-site", Method: http.MethodPost, Path: "/api/v1/sites",
		Summary: "Create a static site", Tags: []string{tag}, DefaultStatus: http.StatusCreated,
		Description: "Creates an empty site (409 name_taken when the name is used). Upload a version with upload-site-version or " +
			"an upload URL, and serve it with a host of kind site (create-host). Needs sites:write on all sites.",
	}, OpMeta{Scope: write}, func(ctx context.Context, in *createSiteInput) (*siteChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(write, authz.KindSite, "*") {
			return nil, missingScope(write)
		}
		site, err := d.Sites.Create(ctx, siteActor(ctx, in.ip), sites.SiteInput{Name: in.Body.Name, KeepVersions: in.Body.KeepVersions}, in.DryRun)
		if err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		out := &siteChangeOutput{Status: http.StatusCreated}
		out.Body.Site, out.Body.DryRun = siteResponse(p, sites.SiteView{Site: site}), in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-site", Method: http.MethodPut, Path: "/api/v1/sites/{id}",
		Summary: "Update a static site", Tags: []string{tag},
		Description: "Renames the site or changes the number of kept versions.",
	}, OpMeta{Scope: write}, func(ctx context.Context, in *updateSiteInput) (*siteChangeOutput, error) {
		site, err := siteFor(ctx, d, in.ID, write)
		if err != nil {
			return nil, err
		}
		if in.Body.KeepVersions == 0 {
			return nil, siteError(ctx, d.Log, sites.ValidateKeep(0))
		}
		updated, err := d.Sites.Update(ctx, siteActor(ctx, in.ip), site.ID,
			sites.SiteInput{Name: in.Body.Name, KeepVersions: in.Body.KeepVersions}, in.DryRun)
		if err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		v, err := d.Sites.Get(ctx, site.ID)
		if err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		v.Site = updated
		p, _ := authz.FromContext(ctx)
		out := &siteChangeOutput{Status: http.StatusOK}
		out.Body.Site, out.Body.DryRun = siteResponse(p, v), in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-site", Method: http.MethodDelete, Path: "/api/v1/sites/{id}",
		Summary: "Delete a static site", Tags: []string{tag},
		Description: "Deletes the site with all versions, files and its release source. A host that serves the site gives 409 in_use; " +
			"a running deploy gives 409 deploy_in_progress.",
	}, OpMeta{Scope: del}, func(ctx context.Context, in *siteMutateInput) (*siteChangeOutput, error) {
		site, err := siteFor(ctx, d, in.ID, del)
		if err != nil {
			return nil, err
		}
		body, err := viewOf(ctx, site.ID)
		if err != nil {
			return nil, err
		}
		if _, err := d.Sites.Delete(ctx, siteActor(ctx, in.ip), site.ID, in.DryRun); err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		out := &siteChangeOutput{Status: http.StatusOK}
		out.Body.Site, out.Body.DryRun = body, in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-site-versions", Method: http.MethodGet, Path: "/api/v1/sites/{id}/versions",
		Summary: "List the versions of a static site", Tags: []string{tag},
	}, OpMeta{Scope: read}, func(ctx context.Context, in *siteRefInput) (*listSiteVersionsOutput, error) {
		site, err := siteFor(ctx, d, in.ID, read)
		if err != nil {
			return nil, err
		}
		vs, err := d.Sites.Versions(ctx, site.ID)
		if err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		out := &listSiteVersionsOutput{}
		out.Body.Versions = make([]versionBody, 0, len(vs))
		for _, v := range vs {
			out.Body.Versions = append(out.Body.Versions, versionResponse(v, site))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "upload-site-version", Method: http.MethodPost, Path: "/api/v1/sites/{id}/versions",
		Summary: "Upload a version of a static site", Tags: []string{tag}, DefaultStatus: http.StatusCreated,
		Description: "The body is a .zip, .tar.gz or .tar (at most 256 MiB) of the build folder with index.html at the top " +
			"(or in its only folder). Symlinks, more than 20 000 files or more than 1 GiB unpacked are rejected (422 site_archive_invalid). " +
			"One deploy per site at a time (409 deploy_in_progress), two in the instance (503 deploy_busy).",
		RequestBody: &huma.RequestBody{
			Required: true,
			Content: map[string]*huma.MediaType{
				"application/octet-stream": {Schema: &huma.Schema{Type: "string", Format: "binary"}},
			},
		},
	}, OpMeta{Scope: deploy}, func(ctx context.Context, in *uploadSiteVersionInput) (*uploadOutput, error) {
		site, err := siteFor(ctx, d, in.ID, deploy)
		if err != nil {
			return nil, err
		}
		res, err := uploadVersion(ctx, d, siteActor(ctx, in.ip), site.ID, in.body, in.w,
			sites.DeployOptions{Source: uploadSource(in.Source), Label: in.Label, Activate: in.Activate, DryRun: in.DryRun})
		if err != nil {
			return nil, err
		}
		return &uploadOutput{Status: http.StatusCreated, Body: res}, nil
	})

	Register(h, huma.Operation{
		OperationID: "activate-site-version", Method: http.MethodPost, Path: "/api/v1/sites/{id}/versions/{version}/activate",
		Summary: "Make a version live", Tags: []string{tag},
		Description: "Switches the site to the version (by ID or number) at once, without an nginx reload. The live version becomes the previous one.",
	}, OpMeta{Scope: deploy}, func(ctx context.Context, in *siteVersionInput) (*versionChangeOutput, error) {
		site, err := siteFor(ctx, d, in.ID, deploy)
		if err != nil {
			return nil, err
		}
		v, err := d.Sites.Activate(ctx, siteActor(ctx, in.ip), site.ID, in.Version, in.DryRun)
		if err != nil {
			if v.ID != "" {
				return nil, switchFailed(v)
			}
			return nil, siteError(ctx, d.Log, err)
		}
		return versionOut(ctx, site.ID, v, in.DryRun)
	})

	Register(h, huma.Operation{
		OperationID: "rollback-site", Method: http.MethodPost, Path: "/api/v1/sites/{id}/rollback",
		Summary: "Roll back to the previous version", Tags: []string{tag},
		Description: "Makes the previous version live (409 no_previous_version without one).",
	}, OpMeta{Scope: deploy}, func(ctx context.Context, in *siteMutateInput) (*versionChangeOutput, error) {
		site, err := siteFor(ctx, d, in.ID, deploy)
		if err != nil {
			return nil, err
		}
		v, err := d.Sites.Rollback(ctx, siteActor(ctx, in.ip), site.ID, in.DryRun)
		if err != nil {
			if v.ID != "" {
				return nil, switchFailed(v)
			}
			return nil, siteError(ctx, d.Log, err)
		}
		return versionOut(ctx, site.ID, v, in.DryRun)
	})

	Register(h, huma.Operation{
		OperationID: "delete-site-version", Method: http.MethodDelete, Path: "/api/v1/sites/{id}/versions/{version}",
		Summary: "Delete a version", Tags: []string{tag},
		Description: "Deletes a version that is not live (409 version_active). Deleting the previous version leaves nothing to roll back to.",
	}, OpMeta{Scope: del}, func(ctx context.Context, in *siteVersionInput) (*versionChangeOutput, error) {
		site, err := siteFor(ctx, d, in.ID, del)
		if err != nil {
			return nil, err
		}
		v, err := d.Sites.DeleteVersion(ctx, siteActor(ctx, in.ip), site.ID, in.Version, in.DryRun)
		if err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		return versionOut(ctx, site.ID, v, in.DryRun)
	})

	Register(h, huma.Operation{
		OperationID: "create-site-upload-url", Method: http.MethodPost, Path: "/api/v1/sites/{id}/upload-urls",
		Summary: "Create a one-time upload URL", Tags: []string{tag}, DefaultStatus: http.StatusCreated,
		Description: "Returns a URL that accepts one archive upload for this site within 15 minutes, without other credentials, " +
			"and a curl command for it. At most 100 URLs can be open (429 rate_limited). URLs are lost when npme restarts.",
	}, OpMeta{Scope: deploy}, func(ctx context.Context, in *createUploadURLInput) (*uploadURLOutput, error) {
		site, err := siteFor(ctx, d, in.ID, deploy)
		if err != nil {
			return nil, err
		}
		if err := sites.ValidateLabel(in.Body.Label); err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		p, _ := authz.FromContext(ctx)
		activate := in.Body.Activate == nil || *in.Body.Activate
		out := &uploadURLOutput{Status: http.StatusCreated}
		out.Body.ExpiresAt, out.Body.MaxBytes, out.Body.DryRun = d.Now().Add(sites.UploadURLTTL).UTC(), sites.MaxUploadBytes, in.DryRun
		if !in.DryRun {
			secret, err := d.Sites.Uploads().Create(sites.UploadGrant{
				SiteID: site.ID, Principal: p, SessionID: sessionIDFrom(ctx), OAuth: viaOAuth(ctx),
				Activate: activate, Label: in.Body.Label, ExpiresAt: out.Body.ExpiresAt,
			})
			if err != nil {
				return nil, siteError(ctx, d.Log, err)
			}
			base := BaseURL(ctx)
			out.Body.URL = base + SiteUploadsPath + "?token=" + url.QueryEscape(secret)
			out.Body.Curl = "curl --fail-with-body -H 'X-NPME-Request: 1' -H 'Content-Type: application/octet-stream' " +
				"--data-binary @site.zip '" + out.Body.URL + "'"
			if base == "" {
				out.Body.Notes = append(out.Body.Notes, "Prefix the address of the admin UI.")
			}
		}
		out.Body.Notes = append(out.Body.Notes,
			"Upload the archive with the returned curl command (zip or tar.gz of the build folder, index.html at the top, at most 256 MiB). Never send file contents through MCP.",
			"The URL works once and only until expires_at. Add &dry_run=true to check an archive without using it up.")
		if _, viaAdminHost := adminRequestFrom(ctx); !viaAdminHost {
			out.Body.Notes = append(out.Body.Notes,
				"Through the admin port 8081 the certificate is self-signed: add --insecure to curl, or use the address of the admin host.")
		}
		if !in.DryRun && d.Audit != nil {
			details := map[string]any{"expires_at": out.Body.ExpiresAt.UnixMilli(), "activate": activate, "label": in.Body.Label}
			if err := d.Audit.Record(context.WithoutCancel(ctx), p, in.ip, "site.upload_url_created", "site", site.ID, details); err != nil {
				d.Log.Error("writing audit entry failed", "action", "site.upload_url_created", "target", site.ID, "error", err)
			}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "upload-site-version-with-url", Method: http.MethodPost, Path: SiteUploadsPath,
		Summary: "Upload a version with a one-time upload URL", Tags: []string{tag}, DefaultStatus: http.StatusCreated,
		Description: "Needs no credentials besides the token of the URL (create-site-upload-url) and the header X-NPME-Request: 1. " +
			"The upload runs as the creator of the URL. A used, expired or unknown URL, or one whose API token was revoked, answers 410 upload_url_invalid. " +
			"The body is the same archive as for upload-site-version.",
		RequestBody: &huma.RequestBody{
			Required: true,
			Content: map[string]*huma.MediaType{
				"application/octet-stream": {Schema: &huma.Schema{Type: "string", Format: "binary"}},
			},
		},
	}, OpMeta{Public: true}, func(ctx context.Context, in *uploadWithURLInput) (*uploadOutput, error) {
		g, err := peekUploadGrant(ctx, d, in.Token, func(g sites.UploadGrant) bool { return g.SiteID != "" })
		if err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		if _, err := d.Sites.Resolve(ctx, g.SiteID); errors.Is(err, sites.ErrNotFound) {
			return nil, siteError(ctx, d.Log, sites.ErrUploadURLInvalid) // the site was deleted
		} else if err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		res, err := uploadVersion(ctx, d, sites.Actor{Principal: g.Principal, IP: in.ip}, g.SiteID, in.body, in.w,
			sites.DeployOptions{Source: sites.SourceUploadURL, Label: g.Label, Activate: g.Activate, DryRun: in.DryRun,
				BeforeRead: takeUploadURL(ctx, d, in.Token, in.DryRun)})
		if err != nil {
			return nil, err
		}
		return &uploadOutput{Status: http.StatusCreated, Body: res}, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-site-release-source", Method: http.MethodGet, Path: "/api/v1/sites/{id}/release-source",
		Summary: "Get the GitHub release source of a site", Tags: []string{tag},
		Description: "404 not_found when the site has none.",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *siteRefInput) (*releaseSourceOutput, error) {
		site, err := siteFor(ctx, d, in.ID, read)
		if err != nil {
			return nil, err
		}
		rs, ok, err := d.Sites.ReleaseSource(ctx, site.ID)
		if err == nil && !ok {
			err = sites.ErrNoReleaseSource
		}
		if err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		out := &releaseSourceOutput{}
		out.Body.ReleaseSource = releaseSourceResponse(rs)
		out.Body.ReleaseSource.Status.Running = d.Sites.CheckRunning(site.ID)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "put-site-release-source", Method: http.MethodPut, Path: "/api/v1/sites/{id}/release-source",
		Summary: "Set the GitHub release source of a site", Tags: []string{tag},
		Description: "npme polls the newest release of the repository and deploys its asset when it changes (variant pull of the workflow). " +
			"Replaces the source; the token is kept when omitted.",
	}, OpMeta{Scope: write}, func(ctx context.Context, in *putReleaseSourceInput) (*releaseSourceChangeOutput, error) {
		site, err := siteFor(ctx, d, in.ID, write)
		if err != nil {
			return nil, err
		}
		b := in.Body
		rs, err := d.Sites.PutReleaseSource(ctx, siteActor(ctx, in.ip), site.ID, sites.ReleaseInput{
			Enabled: b.Enabled, Repo: b.Repo, AssetName: b.AssetName, IntervalMinutes: b.IntervalMinutes,
			AutoActivate: b.AutoActivate == nil || *b.AutoActivate, Token: b.Token,
		}, in.DryRun)
		if err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		out := &releaseSourceChangeOutput{}
		out.Body.ReleaseSource, out.Body.DryRun = releaseSourceResponse(rs), in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-site-release-source", Method: http.MethodDelete, Path: "/api/v1/sites/{id}/release-source",
		Summary: "Remove the GitHub release source of a site", Tags: []string{tag},
		Description: "Stops polling and forgets the token. Stored versions stay.",
	}, OpMeta{Scope: write}, func(ctx context.Context, in *siteMutateInput) (*dryRunOutput, error) {
		site, err := siteFor(ctx, d, in.ID, write)
		if err != nil {
			return nil, err
		}
		if err := d.Sites.DeleteReleaseSource(ctx, siteActor(ctx, in.ip), site.ID, in.DryRun); err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		out := &dryRunOutput{}
		out.Body.DryRun = in.DryRun
		return out, nil
	})

	// checkOut fills the answer of a check: 202 while it runs, else its outcome (an error of the check itself is the
	// problem, as before the check ran in the background).
	checkOut := func(ctx context.Context, site sites.Site, c sites.ReleaseCheck) (*checkReleaseOutput, error) {
		out := &checkReleaseOutput{Status: http.StatusOK}
		out.Body.CheckID, out.Body.Running = c.ID, c.Running
		if c.Running {
			out.Status = http.StatusAccepted
			return out, nil
		}
		if c.Err != nil {
			return nil, siteError(ctx, d.Log, c.Err)
		}
		res := c.Result
		out.Body.Result, out.Body.Tag, out.Body.Error = res.Result, res.Tag, res.Error
		if res.Version != nil {
			cur, err := d.Sites.Resolve(ctx, site.ID)
			if err != nil {
				return nil, siteError(ctx, d.Log, err)
			}
			v := versionResponse(*res.Version, cur)
			out.Body.Version = &v
		}
		return out, nil
	}

	Register(h, huma.Operation{
		OperationID: "check-site-release", Method: http.MethodPost, Path: "/api/v1/sites/{id}/release-source/check",
		Summary: "Check GitHub for a new release now", Tags: []string{tag},
		Description: "Asks GitHub for the newest release and deploys it when it is new, also when the source is disabled or skips a " +
			"failing release. At most 10 checks per minute in the instance (429 rate_limited). The check runs on in the background: " +
			"with async=true the answer is 202 with check_id at once; otherwise the request waits for the outcome, and a request " +
			"with a deadline (an MCP call ends after 55 seconds) answers 202 with check_id shortly before it. Poll " +
			"get-site-release-check with check_id until running is false.",
	}, OpMeta{Scope: deploy}, func(ctx context.Context, in *checkReleaseInput) (*checkReleaseOutput, error) {
		site, err := siteFor(ctx, d, in.ID, deploy)
		if err != nil {
			return nil, err
		}
		if in.DryRun {
			res, err := d.Sites.CheckRelease(ctx, siteActor(ctx, in.ip), site.ID, true)
			if err != nil {
				return nil, siteError(ctx, d.Log, err)
			}
			out := &checkReleaseOutput{Status: http.StatusOK}
			out.Body.Result, out.Body.DryRun = res.Result, true
			return out, nil
		}
		c, err := d.Sites.StartCheck(ctx, siteActor(ctx, in.ip), site.ID)
		if err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		if !in.Async {
			var wait <-chan time.Time
			if dl, ok := ctx.Deadline(); ok {
				t := time.NewTimer(max(time.Until(dl)-releaseCheckMargin, 0))
				defer t.Stop()
				wait = t.C
			}
			select {
			case <-c.Done():
			case <-wait:
			case <-ctx.Done():
			}
			if cur, ok := d.Sites.CheckStatus(site.ID, c.ID); ok {
				c = cur
			}
		}
		return checkOut(ctx, site, c)
	})

	Register(h, huma.Operation{
		OperationID: "get-site-release-check", Method: http.MethodGet, Path: "/api/v1/sites/{id}/release-source/checks/{check}",
		Summary: "Get the outcome of a release check", Tags: []string{tag},
		Description: "202 with running true while the check of check-site-release runs, then 200 with its outcome. Checks are " +
			"kept 15 minutes after they ended (404 not_found afterwards).",
	}, OpMeta{Scope: deploy}, func(ctx context.Context, in *releaseCheckInput) (*checkReleaseOutput, error) {
		site, err := siteFor(ctx, d, in.ID, deploy)
		if err != nil {
			return nil, err
		}
		c, ok := d.Sites.CheckStatus(site.ID, in.CheckID)
		if !ok {
			return nil, Err(http.StatusNotFound, "not_found", "There is no release check with this ID for this site.",
				"Checks are kept 15 minutes after they ended. Start a new one with check-site-release.")
		}
		return checkOut(ctx, site, c)
	})

	Register(h, huma.Operation{
		OperationID: "get-site-workflow", Method: http.MethodGet, Path: "/api/v1/sites/{id}/workflow",
		Summary: "Get a GitHub Actions workflow for a site", Tags: []string{tag},
		Description: "A ready workflow file that builds the repository and deploys the site. push needs host_id: a host with " +
			"Deploy endpoint and a certificate (else 422 invalid_input on host_id); the token goes into the secret NPME_DEPLOY_TOKEN. " +
			"pull publishes a GitHub release with a .zip that the release source deploys.",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *siteWorkflowInput) (*siteWorkflowOutput, error) {
		site, err := siteFor(ctx, d, in.ID, read)
		if err != nil {
			return nil, err
		}
		wi := sites.WorkflowInput{
			Variant: in.Variant, Branch: in.Branch, PackageManager: in.PackageManager, NodeVersion: in.NodeVersion,
			BuildCommand: in.BuildCommand, OutputDir: in.OutputDir, SiteID: site.ID, SiteName: site.Name,
		}
		if in.Variant == "push" {
			if wi.DeployURL, err = deployURLOf(ctx, d, in.HostID); err != nil {
				return nil, err
			}
		} else {
			rs, ok, err := d.Sites.ReleaseSource(ctx, site.ID)
			if err != nil {
				return nil, siteError(ctx, d.Log, err)
			}
			if ok {
				wi.AssetName = rs.AssetName
			}
		}
		wf, err := sites.GenerateWorkflow(wi)
		var verr *hosts.ValidationError
		if errors.As(err, &verr) {
			hint := "Fix the field named in the detail and send the request again."
			switch verr.Field {
			case "host_id":
				hint = deployHostHint + " and pass its ID as host_id."
			case "asset_name":
				hint = "The pull workflow publishes a .zip: set asset_name of the release source to a .zip file name (default site.zip)."
			}
			return nil, Err(http.StatusUnprocessableEntity, "invalid_input", verr.Error(), hint)
		}
		if err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		out := &siteWorkflowOutput{}
		out.Body.Filename, out.Body.YAML, out.Body.Steps = wf.Filename, wf.YAML, append([]string{}, wf.Steps...)
		out.Body.Secrets = make([]workflowSecretBody, 0, len(wf.Secrets))
		for _, s := range wf.Secrets {
			out.Body.Secrets = append(out.Body.Secrets, workflowSecretBody{Name: s.Name, Description: s.Description})
		}
		return out, nil
	})
}
