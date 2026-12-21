package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/builds"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/gitsrc"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// webhookPathPrefix is the path of the git webhook on hosts with a deploy endpoint (Ruling 16).
const webhookPathPrefix = "/api/hooks/git/"

// ---- access (Ruling 23) ----

// targetAccess is the scope level an operation needs on the target of a git source.
type targetAccess int

const (
	accessRead targetAccess = iota
	accessWrite
	accessDeploy
)

// targetScope returns the scope of level a for the target kind (sites:* or apps:*) and its resource kind.
func targetScope(kind builds.TargetKind, a targetAccess) (authz.Scope, authz.ResourceKind) {
	if kind == builds.TargetApp {
		return [...]authz.Scope{authz.ScopeAppsRead, authz.ScopeAppsWrite, authz.ScopeAppsDeploy}[a], authz.KindApp
	}
	return [...]authz.Scope{authz.ScopeSitesRead, authz.ScopeSitesWrite, authz.ScopeSitesDeploy}[a], authz.KindSite
}

// targetVisible reports whether p has any scope of the target's family on it (read, deploy, write or delete).
func targetVisible(p authz.Principal, kind builds.TargetKind, id string) bool {
	rk, family := authz.KindSite, []authz.Scope{authz.ScopeSitesRead, authz.ScopeSitesDeploy, authz.ScopeSitesWrite, authz.ScopeSitesDelete}
	if kind == builds.TargetApp {
		rk, family = authz.KindApp, []authz.Scope{authz.ScopeAppsRead, authz.ScopeAppsDeploy, authz.ScopeAppsWrite, authz.ScopeAppsDelete}
	}
	return slices.ContainsFunc(family, func(sc authz.Scope) bool { return p.Can(sc, rk, id) })
}

// checkTarget checks level a on the target: notFound when the caller cannot see the target at all (so other
// targets do not leak), missing_scope when it can see it but lacks the scope.
func checkTarget(ctx context.Context, kind builds.TargetKind, id string, a targetAccess, notFound error) error {
	p, _ := authz.FromContext(ctx)
	scope, rk := targetScope(kind, a)
	if p.Can(scope, rk, id) {
		return nil
	}
	if !targetVisible(p, kind, id) {
		return notFound
	}
	return missingScope(scope)
}

// sourceFor returns the source with this ID when the caller has level a on its target (404 git_source_not_found
// when it cannot see the target).
func sourceFor(ctx context.Context, d Deps, id string, a targetAccess) (builds.SourceView, error) {
	if d.Builds == nil {
		return builds.SourceView{}, noBuilds()
	}
	v, err := d.Builds.Get(ctx, id)
	if err != nil {
		return builds.SourceView{}, buildsError(ctx, d, err, "")
	}
	if err := checkTarget(ctx, v.TargetKind, v.TargetID, a, gitSourceNotFound()); err != nil {
		return builds.SourceView{}, err
	}
	return v, nil
}

func buildsActor(ctx context.Context, ip string) builds.Actor {
	p, _ := authz.FromContext(ctx)
	return builds.Actor{Principal: p, IP: ip}
}

// ---- errors ----

func gitSourceNotFound() error {
	return Err(http.StatusNotFound, "git_source_not_found", "There is no git source with this ID.",
		"List the sources with list-git-sources; a token only sees the sources of sites and apps it has a grant for.")
}

func buildNotFound() error {
	return Err(http.StatusNotFound, "build_not_found", "There is no build with this ID.",
		"List the builds with list-builds; a token only sees the builds of sites and apps it has a grant for.")
}

// noBuilds answers when the API runs without the builds service (only the OpenAPI export and tests do).
func noBuilds() error {
	return Err(http.StatusServiceUnavailable, "internal_error", "Git builds are not set up on this instance.",
		"Restart npme; if it persists, check the server logs.")
}

// buildsError maps an error of the builds service to an API problem; authKind picks the hint of git_auth_failed.
// Git error texts are scrubbed by the service. Unknown errors are logged and become a 500.
func buildsError(ctx context.Context, d Deps, err error, authKind string) error {
	var (
		he   *gitsrc.HostKeyError
		verr *hosts.ValidationError
	)
	switch {
	case errors.As(err, &he) && he.Status == gitsrc.HostKeyUnknown:
		return Err(http.StatusConflict, "host_key_unknown", he.Error(),
			"Compare it with ssh-keygen -lf on the git server, then trust it")
	case errors.As(err, &he):
		return Err(http.StatusConflict, "host_key_mismatch", he.Error(),
			"The server presented another key than the trusted or built-in one. If the server's key really changed, compare it with ssh-keygen -lf on the git server and trust it again (built-in hosts cannot change).")
	case errors.Is(err, gitsrc.ErrAuth):
		hint := "Check the token and its repository permission"
		switch authKind {
		case builds.AuthSSHKey:
			hint = "Add the deploy key as a read-only deploy key"
		case builds.AuthNone:
			hint = "The repository needs credentials: use a deploy key (auth kind ssh_key) or a token."
		}
		return Err(http.StatusUnprocessableEntity, "git_auth_failed", err.Error(), hint)
	case errors.Is(err, gitsrc.ErrRepoNotFound):
		return Err(http.StatusUnprocessableEntity, "git_repo_not_found", err.Error(),
			"Check the repository URL; a private repository also answers \"not found\" when the credential has no access to it.")
	case errors.Is(err, gitsrc.ErrBranchNotFound):
		return Err(http.StatusUnprocessableEntity, "branch_not_found", err.Error(),
			"test-git-source lists the branches of the repository.")
	case errors.Is(err, gitsrc.ErrTooLarge):
		return Err(http.StatusUnprocessableEntity, "repo_too_large", err.Error(),
			"Raise repo_max_mb in the build settings, or keep large files out of the branch.")
	case errors.Is(err, gitsrc.ErrUnreachable):
		return Err(http.StatusBadGateway, "git_unreachable", err.Error(),
			"Check the host name of the repository URL and that npme can reach it (DNS, firewall).")
	case errors.Is(err, builds.ErrQueueFull):
		return huma.ErrorWithHeaders(
			Err(http.StatusServiceUnavailable, "build_busy", "50 git builds are waiting already.", "Wait a minute and try again."),
			http.Header{"Retry-After": {"60"}})
	case errors.Is(err, sandbox.ErrUnavailable):
		return Err(http.StatusConflict, "apps_disabled",
			"This build runs code from the repository and needs the app sandbox, which is not available on this instance.",
			builds.NeedsSandboxText)
	case errors.Is(err, apps.ErrDisabled):
		return appsDisabled(d)
	case errors.Is(err, builds.ErrPreviewUnavailable):
		return Err(http.StatusConflict, "preview_unavailable", "Previews cannot run for this target on this instance.",
			strings.TrimPrefix(err.Error(), builds.ErrPreviewUnavailable.Error()+": "))
	case errors.Is(err, builds.ErrWebhookRateLimited):
		return huma.ErrorWithHeaders(
			Err(http.StatusTooManyRequests, "rate_limited", "More than 30 webhook deliveries for this source within a minute.",
				"Wait a minute; the next poll builds the newest commit anyway."),
			http.Header{"Retry-After": {"60"}})
	case errors.Is(err, builds.ErrSourceBusy):
		return Err(http.StatusConflict, "deploy_in_progress", builds.ErrSourceBusy.Error(),
			"Wait until the build has finished (list-builds) or cancel it with cancel-build, then try again.")
	case errors.Is(err, builds.ErrSourceExists):
		return Err(http.StatusConflict, "source_exists", "This site or app is connected to a repository already.",
			"Change the existing source with update-git-source, or delete it first.")
	case errors.Is(err, builds.ErrNotCancellable):
		return Err(http.StatusConflict, "build_not_cancellable", "The build has already finished.",
			"Only queued and running builds can be cancelled.")
	case errors.Is(err, builds.ErrNotFound):
		return gitSourceNotFound()
	case errors.Is(err, builds.ErrBuildNotFound):
		return buildNotFound()
	case errors.Is(err, builds.ErrPreviewNotFound):
		return Err(http.StatusNotFound, "preview_not_found", "The source has no preview with this slug.",
			"list-previews lists the previews of the source.")
	case errors.Is(err, builds.ErrTooManyStreams):
		return Err(http.StatusTooManyRequests, "too_many_live_streams",
			"Too many live build log streams are open: at most 8 in total and 3 per user or root token.",
			"Close a log view in another tab or wait until a stream ends, then try again.")
	case errors.Is(err, sites.ErrNotFound):
		return siteNotFound()
	case errors.Is(err, apps.ErrNotFound):
		return appNotFound()
	case errors.Is(err, sites.ErrStorageFull):
		return Err(http.StatusInsufficientStorage, "storage_full", "The data volume is full.",
			"Free space on the data volume.")
	case errors.As(err, &verr):
		return Err(http.StatusUnprocessableEntity, "invalid_input", verr.Error(),
			"Fix the field named in the detail and send the request again.")
	}
	if p, ok := contextProblem(d.Log, "builds", err); ok {
		return p
	}
	d.Log.Error("builds service", "error", err)
	return internalError()
}

// ---- bodies ----

// gitBuildOverridesBody has the fields of builds.Overrides (same order, so it converts): null = detect.
type gitBuildOverridesBody struct {
	RootDir               *string `json:"root_dir" required:"false" nullable:"true" doc:"Folder of the project in the repository, relative; null = the repository root"`
	Framework             *string `json:"framework" required:"false" nullable:"true" doc:"static, vite, next-static, next-standalone, next-server, astro-static, astro-node, sveltekit-static, sveltekit-node, nuxt-static, nuxt-server, docusaurus, vitepress, gatsby, cra, node, laravel or php; null = detect"`
	PackageManager        *string `json:"package_manager" required:"false" nullable:"true" doc:"npm, pnpm, yarn, yarn-berry, bun or none; null = detect from packageManager or the lockfile"`
	PackageManagerVersion *string `json:"package_manager_version" required:"false" nullable:"true" doc:"null = from packageManager or the default of the package manager"`
	NodeVersion           *string `json:"node_version" required:"false" nullable:"true" doc:"Version spec like 22, ^22.11 or lts/*; null = .nvmrc, .node-version or engines.node"`
	InstallCommand        *string `json:"install_command" required:"false" nullable:"true" doc:"\"\" = no install step; null = detect"`
	BuildCommand          *string `json:"build_command" required:"false" nullable:"true" doc:"\"\" = no build step; null = the build script when there is one"`
	OutputDir             *string `json:"output_dir" required:"false" nullable:"true" doc:"Folder of the built files relative to root_dir (static sites); null = detect"`
	StartCommand          *string `json:"start_command" required:"false" nullable:"true" doc:"Apps: start command that apply_start_command writes into the app; null = detect"`
}

type gitAuthInputBody struct {
	Kind          string  `json:"kind" enum:"none,ssh_key,token" doc:"none (public repository), ssh_key (npme generates a deploy key; SSH URLs only) or token (https URLs only)"`
	Token         *string `json:"token,omitempty" writeOnly:"true" doc:"Access token for kind token (GitHub: fine-grained token with Contents read-only; GitLab: read_repository; Gitea/Forgejo: read:repository). Write-only; omitted on update = keep the stored token."`
	TokenUsername string  `json:"token_username,omitempty" required:"false" doc:"User name sent with the token. Default x-access-token; GitLab deploy tokens and Gitea/Forgejo need their user name."`
}

type gitBuildEnvInputBody struct {
	Name    string  `json:"name" example:"PUBLIC_API_URL"`
	Value   *string `json:"value,omitempty" writeOnly:"true" doc:"Omitted for a secret: keep the stored value of this name"`
	Secret  bool    `json:"secret" required:"false" doc:"Write-only: the value is never returned"`
	Preview bool    `json:"preview" required:"false" doc:"Preview builds get this variable too (default: production builds only)"`
}

type gitPreviewsBody struct {
	Enabled  bool     `json:"enabled" required:"false" doc:"Build a preview of every matching branch other than the production branch"`
	Branches []string `json:"branches,omitempty" required:"false" doc:"Glob patterns of branch names (* matches any characters, also /). Default [\"*\"]."`
	Max      int      `json:"max,omitempty" required:"false" doc:"Most previews at once: sites 1–50 (default 10), apps 1–5 (default 2)"`
	TTLDays  int      `json:"ttl_days,omitempty" required:"false" doc:"A preview whose branch got no new commit for this many days is deleted, 1–365. Default 14."`
}

// GitSourceFields are the fields of create-git-source and update-git-source besides the target (exported: huma
// merges only exported embedded types).
type GitSourceFields struct {
	Enabled             *bool                  `json:"enabled,omitempty" default:"true" doc:"Poll and build. Default true."`
	RepoURL             string                 `json:"repo_url" example:"https://git.example.test/octo-org/octo-site.git" doc:"https://host/path, ssh://user@host[:port]/path or user@host:path; no credentials in the URL"`
	Auth                gitAuthInputBody       `json:"auth"`
	Branch              string                 `json:"branch,omitempty" default:"main" doc:"Production branch. Default main."`
	AutoDeploy          *bool                  `json:"auto_deploy,omitempty" default:"true" doc:"Make a new production build live at once. false stores the version without activating it. Default true."`
	AutoInstallRuntime  *bool                  `json:"auto_install_runtime,omitempty" default:"true" doc:"Install the Node.js version the repository asks for when none installed matches. Default true."`
	PollIntervalSeconds *int                   `json:"poll_interval_seconds,omitempty" default:"120" doc:"Seconds between polls, 30–86400; 0 = no polling (webhook or manual builds only). Default 120."`
	Webhook             bool                   `json:"webhook" required:"false" doc:"Accept push webhooks. Turning it on returns the secret once."`
	WebhookSecret       *string                `json:"webhook_secret,omitempty" required:"false" writeOnly:"true" minLength:"16" maxLength:"200" doc:"Write-only: your own webhook secret instead of a generated one, for example the signing token GitLab generates (whsec_…). Turns the webhook on. Omitted = generate one (create) or keep the stored one (update)."`
	Submodules          *bool                  `json:"submodules,omitempty" default:"true" doc:"Fetch the Git submodules listed in .gitmodules (at most 50, 3 levels). Default true; false deploys without them."`
	LFS                 *bool                  `json:"lfs,omitempty" default:"true" doc:"Replace Git LFS pointer files by their files (LFS batch API over https; SSH sources use git-lfs-authenticate). Default true; false deploys the pointer files."`
	Build               gitBuildOverridesBody  `json:"build" required:"false" doc:"Overrides of the detected build plan; omitted or null fields are detected"`
	BuildEnv            []gitBuildEnvInputBody `json:"build_env,omitempty" required:"false" doc:"Sites only: environment of the build (apps build with the app's environment). The whole list; variables not listed are removed."`
	Previews            gitPreviewsBody        `json:"previews" required:"false"`
	ApplyStartCommand   bool                   `json:"apply_start_command" required:"false" doc:"Apps: write the start command (override or detected) into the app's config"`
}

type createGitSourceBody struct {
	TargetKind string `json:"target_kind" enum:"site,app"`
	TargetID   string `json:"target_id" example:"shop" doc:"ID or name of the site or app"`
	GitSourceFields
}

type updateGitSourceBody struct {
	TargetKind string `json:"target_kind,omitempty" required:"false" enum:"site,app" doc:"Omitted or the current one: the target cannot change"`
	TargetID   string `json:"target_id,omitempty" required:"false" doc:"Omitted or the current target"`
	GitSourceFields
}

func (f GitSourceFields) input(kind, ref string) builds.SourceInput {
	in := builds.SourceInput{
		TargetKind: builds.TargetKind(kind), TargetRef: ref, RepoURL: f.RepoURL, AuthKind: f.Auth.Kind, Token: f.Auth.Token,
		TokenUsername: f.Auth.TokenUsername, Branch: f.Branch, Enabled: true, AutoDeploy: true, AutoInstallRuntime: true,
		PollIntervalSeconds: 120, Webhook: f.Webhook, WebhookSecret: f.WebhookSecret, Submodules: true, LFS: true, Build: builds.Overrides(f.Build),
		Previews:          builds.PreviewSettings{Enabled: f.Previews.Enabled, Branches: f.Previews.Branches, Max: f.Previews.Max, TTLDays: f.Previews.TTLDays},
		ApplyStartCommand: f.ApplyStartCommand,
	}
	if in.Branch == "" {
		in.Branch = "main"
	}
	if f.Enabled != nil {
		in.Enabled = *f.Enabled
	}
	if f.AutoDeploy != nil {
		in.AutoDeploy = *f.AutoDeploy
	}
	if f.AutoInstallRuntime != nil {
		in.AutoInstallRuntime = *f.AutoInstallRuntime
	}
	if f.PollIntervalSeconds != nil {
		in.PollIntervalSeconds = *f.PollIntervalSeconds
	}
	if f.Submodules != nil {
		in.Submodules = *f.Submodules
	}
	if f.LFS != nil {
		in.LFS = *f.LFS
	}
	for _, e := range f.BuildEnv {
		in.BuildEnv = append(in.BuildEnv, apps.EnvInput{Name: e.Name, Value: e.Value, Secret: e.Secret, Preview: e.Preview})
	}
	return in
}

type gitAuthBody struct {
	Kind          string `json:"kind" doc:"none, ssh_key or token"`
	TokenUsername string `json:"token_username" doc:"User name sent with the token"`
}

type gitBuildEnvBody struct {
	Name    string `json:"name"`
	Value   string `json:"value" doc:"Empty for secrets"`
	Secret  bool   `json:"secret"`
	Preview bool   `json:"preview,omitempty" doc:"Preview builds get this variable too; absent when false"`
}

type gitPreviewsOutBody struct {
	Enabled  bool     `json:"enabled"`
	Branches []string `json:"branches"`
	Max      int      `json:"max"`
	TTLDays  int      `json:"ttl_days"`
}

type gitHostKeyBody struct {
	Host        string `json:"host" doc:"host, or [host]:port for a port other than 22"`
	Fingerprint string `json:"fingerprint" example:"SHA256:…"`
}

type gitWebhookBody struct {
	Enabled bool     `json:"enabled"`
	URLs    []string `json:"urls" doc:"https://<domain>/api/hooks/git/<id> on every enabled host with a deploy endpoint; empty when none has one"`
}

type gitBranchBody struct {
	Name        string `json:"name"`
	HeadSHA     string `json:"head_sha" doc:"Last seen head commit"`
	BuiltSHA    string `json:"built_sha" doc:"Head that was queued last"`
	PreviewSlug string `json:"preview_slug" doc:"Slug of the preview; empty for the production branch"`
	Status      string `json:"status" doc:"Empty (tracked), skipped_limit (more previews than max), gone (deleted in the repository) or removed (preview deleted; comes back with the next commit)"`
}

type gitLastPollBody struct {
	At       time.Time `json:"at,omitzero" doc:"Absent before the first poll"`
	Error    string    `json:"error" doc:"Error of the last poll; empty after a success"`
	Failures int       `json:"failures" doc:"Failed polls in a row"`
	NextAt   time.Time `json:"next_at,omitzero"`
}

type gitSourceBody struct {
	ID                  string                 `json:"id" doc:"Empty in a dry run of create-git-source"`
	TargetKind          string                 `json:"target_kind" doc:"site or app"`
	TargetID            string                 `json:"target_id"`
	TargetName          string                 `json:"target_name"`
	Enabled             bool                   `json:"enabled"`
	RepoURL             string                 `json:"repo_url"`
	Auth                gitAuthBody            `json:"auth"`
	TokenSet            bool                   `json:"token_set" doc:"A token is stored (it is never returned)"`
	PublicKey           string                 `json:"public_key" doc:"Deploy key (ssh_key): add it to the repository as a read-only deploy key"`
	KeyFingerprint      string                 `json:"key_fingerprint"`
	HostKey             orNull[gitHostKeyBody] `json:"host_key" doc:"The SSH host key trusted with trust-git-host-key; null for built-in hosts and https"`
	Branch              string                 `json:"branch"`
	AutoDeploy          bool                   `json:"auto_deploy"`
	AutoInstallRuntime  bool                   `json:"auto_install_runtime"`
	PollIntervalSeconds int                    `json:"poll_interval_seconds"`
	Submodules          bool                   `json:"submodules" doc:"Submodules listed in .gitmodules are fetched"`
	LFS                 bool                   `json:"lfs" doc:"Git LFS pointer files are replaced by their files"`
	Webhook             gitWebhookBody         `json:"webhook"`
	Build               gitBuildOverridesBody  `json:"build"`
	BuildEnv            []gitBuildEnvBody      `json:"build_env"`
	Previews            gitPreviewsOutBody     `json:"previews"`
	Branches            []gitBranchBody        `json:"branches"`
	LastPoll            gitLastPollBody        `json:"last_poll"`
	LastBuild           orNull[buildBody]      `json:"last_build" doc:"The newest build; null when none ran"`
	CreatedAt           time.Time              `json:"created_at,omitzero"`
	UpdatedAt           time.Time              `json:"updated_at,omitzero"`
}

func sourceResponse(v builds.SourceView, last *buildBody) gitSourceBody {
	b := gitSourceBody{
		ID: v.ID, TargetKind: string(v.TargetKind), TargetID: v.TargetID, TargetName: v.TargetName, Enabled: v.Enabled,
		RepoURL: v.RepoURL, Auth: gitAuthBody{Kind: v.AuthKind, TokenUsername: v.TokenUsername}, TokenSet: v.TokenSet,
		PublicKey: v.SSHPublic, KeyFingerprint: v.KeyFingerprint, Branch: v.Branch, AutoDeploy: v.AutoDeploy,
		AutoInstallRuntime: v.AutoInstallRuntime, PollIntervalSeconds: v.PollIntervalSeconds, Submodules: v.Submodules, LFS: v.LFS,
		Webhook: gitWebhookBody{Enabled: v.WebhookEnabled, URLs: append([]string{}, v.WebhookURLs...)},
		Build:   gitBuildOverridesBody(v.Build), BuildEnv: []gitBuildEnvBody{},
		Previews: gitPreviewsOutBody{Enabled: v.Previews.Enabled, Branches: append([]string{}, v.Previews.Branches...),
			Max: v.Previews.Max, TTLDays: v.Previews.TTLDays},
		Branches:  []gitBranchBody{},
		LastPoll:  gitLastPollBody{At: v.LastPollAt, Error: v.LastPollError, Failures: v.PollFailures, NextAt: v.NextPollAt},
		CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt,
	}
	if v.HostKey != "" {
		host, _, _ := strings.Cut(v.HostKey, " ")
		b.HostKey = orNull[gitHostKeyBody]{&gitHostKeyBody{Host: host, Fingerprint: v.HostKeyFingerprint}}
	}
	for _, e := range v.BuildEnv {
		env := gitBuildEnvBody{Name: e.Name, Secret: e.Secret, Preview: e.Preview}
		if !e.Secret {
			env.Value = e.Value
		}
		b.BuildEnv = append(b.BuildEnv, env)
	}
	for _, r := range v.Branches {
		b.Branches = append(b.Branches, gitBranchBody{Name: r.Name, HeadSHA: r.HeadSHA, BuiltSHA: r.BuiltSHA, PreviewSlug: r.PreviewSlug, Status: r.Status})
	}
	if last != nil {
		b.LastBuild = orNull[buildBody]{last}
	}
	return b
}

// sourceOut builds the body of a source; the last build gets the target name of the view.
func sourceOut(ctx context.Context, d Deps, v builds.SourceView) gitSourceBody {
	var last *buildBody
	if v.LastBuild != nil {
		r := newBuildResolver(ctx, d)
		r.names[string(v.TargetKind)+":"+v.TargetID] = v.TargetName
		lb := r.body(*v.LastBuild)
		last = &lb
	}
	return sourceResponse(v, last)
}

type gitWebhookSecretBody struct {
	URLPath string   `json:"url_path" example:"/api/hooks/git/AbCdEfGhIjKlMnOpQrStUv" doc:"Path of the webhook on a host with a deploy endpoint"`
	URLs    []string `json:"urls" doc:"Full webhook URLs; empty when no enabled host has a deploy endpoint (turn it on for a host with a certificate)"`
	Secret  string   `json:"secret" doc:"The webhook secret: shown only now. Paste it into the webhook settings of the git provider."`
}

func webhookSecretResponse(v builds.SourceView, secret string) *gitWebhookSecretBody {
	return &gitWebhookSecretBody{URLPath: webhookPathPrefix + v.WebhookID, URLs: append([]string{}, v.WebhookURLs...), Secret: secret}
}

type gitPreviewBody struct {
	Slug      string    `json:"slug"`
	Branch    string    `json:"branch"`
	VersionID string    `json:"version_id" doc:"Version of the newest successful build; empty before the first"`
	URLs      []string  `json:"urls" doc:"https://<slug>.<preview domain>/ of the target's preview hosts; empty when the target has none or the preview is not active"`
	Status    string    `json:"status" doc:"Status of the newest build of an active preview, or skipped_limit, gone or removed"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
}

// ---- inputs and outputs ----

type gitSourceIDInput struct {
	ID string `path:"id" doc:"Git source ID"`
}

type gitSourceMutateInput struct {
	clientInfo
	ID     string `path:"id" doc:"Git source ID"`
	DryRun bool   `query:"dry_run" doc:"Check the change without making it"`
}

type listGitSourcesInput struct {
	TargetKind string `query:"target_kind" enum:"site,app" doc:"Only sources of sites or of apps"`
	TargetID   string `query:"target_id" doc:"Only the source of this site or app (ID or name)"`
}

type listGitSourcesOutput struct {
	Body struct {
		Sources []gitSourceBody `json:"sources"`
	}
}

type getGitSourceOutput struct {
	Body struct {
		Source gitSourceBody `json:"source"`
	}
}

type createGitSourceInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Check the source without saving it"`
	Body   createGitSourceBody
}

type createGitSourceOutput struct {
	Status int
	Body   struct {
		Source    gitSourceBody         `json:"source"`
		PublicKey string                `json:"public_key,omitempty" doc:"ssh_key: the deploy key to add to the repository (read-only)"`
		Webhook   *gitWebhookSecretBody `json:"webhook,omitempty" doc:"With webhook on: URL and secret (shown only now)"`
		Warning   string                `json:"warning,omitempty" doc:"Set when the source was created but a later step failed (the start command of apply_start_command)"`
		DryRun    bool                  `json:"dry_run"`
	}
}

type updateGitSourceInput struct {
	clientInfo
	ID     string `path:"id" doc:"Git source ID"`
	DryRun bool   `query:"dry_run" doc:"Check the change without saving it"`
	Body   updateGitSourceBody
}

type updateGitSourceOutput struct {
	Body struct {
		Source  gitSourceBody         `json:"source"`
		Webhook *gitWebhookSecretBody `json:"webhook,omitempty" doc:"Only when this change turned the webhook on: URL and secret (shown only now)"`
		DryRun  bool                  `json:"dry_run"`
	}
}

type rotateGitKeyOutput struct {
	Body struct {
		PublicKey   string `json:"public_key" doc:"The new deploy key: replace the old one in the repository (read-only). Empty on a dry run: a key that is not stored must not reach the repository."`
		Fingerprint string `json:"fingerprint"`
		DryRun      bool   `json:"dry_run"`
	}
}

type rotateGitWebhookSecretOutput struct {
	Body struct {
		Secret string   `json:"secret" doc:"The new secret: shown only now; empty in a dry run"`
		URLs   []string `json:"urls"`
		DryRun bool     `json:"dry_run"`
	}
}

type gitTestHostKeyBody struct {
	Status      string `json:"status" doc:"unknown (confirm it with trust-git-host-key) or mismatch"`
	Fingerprint string `json:"fingerprint" example:"SHA256:…"`
}

type testGitSourceOutput struct {
	Body struct {
		OK       bool                `json:"ok"`
		Branches []string            `json:"branches" doc:"Branches of the repository (sorted)"`
		HostKey  *gitTestHostKeyBody `json:"host_key,omitempty" doc:"The SSH host key that needs a confirmation or does not match"`
		Error    string              `json:"error"`
		Code     string              `json:"code" doc:"Error code: host_key_unknown, host_key_mismatch, git_auth_failed, git_repo_not_found, branch_not_found, repo_too_large, git_unreachable or git_error"`
	}
}

type trustHostKeyInput struct {
	clientInfo
	ID     string `path:"id" doc:"Git source ID"`
	DryRun bool   `query:"dry_run" doc:"Check access only; nothing is connected or stored"`
	Body   struct {
		Fingerprint string `json:"fingerprint" example:"SHA256:…" doc:"The fingerprint test-git-source showed, compared with ssh-keygen -lf on the git server"`
	}
}

type trustHostKeyOutput struct {
	Body struct {
		HostKey struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"host_key"`
		DryRun bool `json:"dry_run"`
	}
}

type gitBranchInputBody struct {
	Branch string `json:"branch,omitempty" doc:"Branch; omitted = the production branch"`
}

type detectGitSourceInput struct {
	ID     string `path:"id" doc:"Git source ID"`
	DryRun bool   `query:"dry_run" doc:"Detection changes nothing; accepted for uniformity"`
	Body   *gitBranchInputBody
}

type detectGitSourceOutput struct {
	Body struct {
		Plan   builds.Plan     `json:"plan" doc:"The effective build plan (overrides applied)"`
		Commit buildCommitBody `json:"commit"`
		Notes  []string        `json:"notes"`
	}
}

type triggerBuildInput struct {
	clientInfo
	ID     string `path:"id" doc:"Git source ID"`
	DryRun bool   `query:"dry_run" doc:"Check the trigger without queueing a build"`
	Body   *gitBranchInputBody
}

type buildChangeOutput struct {
	Status int
	Body   struct {
		Build  buildBody `json:"build"`
		DryRun bool      `json:"dry_run"`
	}
}

type listPreviewsOutput struct {
	Body struct {
		Previews []gitPreviewBody `json:"previews"`
	}
}

type deletePreviewInput struct {
	clientInfo
	ID     string `path:"id" doc:"Git source ID"`
	Slug   string `path:"slug" doc:"Preview slug"`
	DryRun bool   `query:"dry_run" doc:"Check the delete without making it"`
}

// ---- operations ----

func registerGitSources(h huma.API, d Deps) {
	const tag = "git"

	Register(h, huma.Operation{
		OperationID: "list-git-sources", Method: http.MethodGet, Path: "/api/v1/git-sources",
		Summary: "List git sources", Tags: []string{tag},
		Description: "Sites and apps connected to a git repository, with their branches, poll state and newest build. " +
			"Lists the sources whose target the caller has sites:read or apps:read on.",
	}, OpMeta{}, func(ctx context.Context, in *listGitSourcesInput) (*listGitSourcesOutput, error) {
		out := &listGitSourcesOutput{}
		out.Body.Sources = []gitSourceBody{}
		if d.Builds == nil {
			return out, nil
		}
		list, err := d.Builds.List(ctx)
		if err != nil {
			return nil, buildsError(ctx, d, err, "")
		}
		p, _ := authz.FromContext(ctx)
		for _, v := range list {
			scope, rk := targetScope(v.TargetKind, accessRead)
			if !p.Can(scope, rk, v.TargetID) || (in.TargetKind != "" && string(v.TargetKind) != in.TargetKind) ||
				(in.TargetID != "" && in.TargetID != v.TargetID && in.TargetID != v.TargetName) {
				continue
			}
			out.Body.Sources = append(out.Body.Sources, sourceOut(ctx, d, v))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-git-source", Method: http.MethodGet, Path: "/api/v1/git-sources/{id}",
		Summary: "Get a git source", Tags: []string{tag},
		Description: "The source without its secrets: token_set says whether a token is stored, public_key is the deploy key. " +
			"Needs sites:read or apps:read on the target.",
	}, OpMeta{}, func(ctx context.Context, in *gitSourceIDInput) (*getGitSourceOutput, error) {
		v, err := sourceFor(ctx, d, in.ID, accessRead)
		if err != nil {
			return nil, err
		}
		out := &getGitSourceOutput{}
		out.Body.Source = sourceOut(ctx, d, v)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-git-source", Method: http.MethodPost, Path: "/api/v1/git-sources",
		Summary: "Connect a site or app to a git repository", Tags: []string{tag}, DefaultStatus: http.StatusCreated,
		Description: "A site or app has at most one source (409 source_exists). auth.kind ssh_key generates a deploy key (public_key: add it " +
			"to the repository as a read-only deploy key); token needs an https URL. With webhook on the answer holds the webhook " +
			"secret, shown only now. npme polls the production branch (default every 120 s) and builds every new commit; builds that " +
			"run install or build commands need apps mode. With apply_start_command (apps) the detected start command is written into " +
			"the app. Needs sites:write or apps:write on the target.",
	}, OpMeta{}, func(ctx context.Context, in *createGitSourceInput) (*createGitSourceOutput, error) {
		if d.Builds == nil {
			return nil, noBuilds()
		}
		if err := writableTarget(ctx, d, in.Body.TargetKind, in.Body.TargetID); err != nil {
			return nil, err
		}
		c, err := d.Builds.Create(ctx, buildsActor(ctx, in.ip), in.Body.input(in.Body.TargetKind, in.Body.TargetID), in.DryRun)
		if err != nil {
			return nil, buildsError(ctx, d, err, in.Body.Auth.Kind)
		}
		out := &createGitSourceOutput{Status: http.StatusCreated}
		out.Body.Source, out.Body.PublicKey, out.Body.DryRun, out.Body.Warning = sourceOut(ctx, d, c.Source), c.Source.SSHPublic, in.DryRun, c.Warning
		if c.WebhookSecret != "" {
			out.Body.Webhook = webhookSecretResponse(c.Source, c.WebhookSecret)
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-git-source", Method: http.MethodPut, Path: "/api/v1/git-sources/{id}",
		Summary: "Change a git source", Tags: []string{tag},
		Description: "Replaces the settings of the source; the target cannot change. auth.token omitted keeps the stored token; a secret " +
			"build_env variable without value keeps its value. Turning the webhook on returns its secret once; turning it off drops it. " +
			"Changing the host or port of an SSH URL drops the trusted host key. Needs sites:write or apps:write on the target.",
	}, OpMeta{}, func(ctx context.Context, in *updateGitSourceInput) (*updateGitSourceOutput, error) {
		v, err := sourceFor(ctx, d, in.ID, accessWrite)
		if err != nil {
			return nil, err
		}
		if !otherTargetVisible(ctx, d, v, in.Body.TargetKind, in.Body.TargetID) {
			return nil, gitSourceNotFound() // a missing and a foreign target answer the same (no name oracle)
		}
		nv, err := d.Builds.Update(ctx, buildsActor(ctx, in.ip), v.ID, in.Body.input(in.Body.TargetKind, in.Body.TargetID), in.DryRun)
		if err != nil {
			return nil, buildsError(ctx, d, err, in.Body.Auth.Kind)
		}
		out := &updateGitSourceOutput{}
		out.Body.Source, out.Body.DryRun = sourceOut(ctx, d, nv), in.DryRun
		if nv.NewWebhookSecret != "" {
			out.Body.Webhook = webhookSecretResponse(nv, nv.NewWebhookSecret)
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-git-source", Method: http.MethodDelete, Path: "/api/v1/git-sources/{id}",
		Summary: "Disconnect a git source", Tags: []string{tag},
		Description: "Cancels its builds, deletes its previews, build history, logs and dependency cache. The versions it deployed stay. " +
			"Needs sites:write or apps:write on the target.",
	}, OpMeta{}, func(ctx context.Context, in *gitSourceMutateInput) (*dryRunOutput, error) {
		v, err := sourceFor(ctx, d, in.ID, accessWrite)
		if err != nil {
			return nil, err
		}
		if err := d.Builds.Delete(ctx, buildsActor(ctx, in.ip), v.ID, in.DryRun); err != nil {
			return nil, buildsError(ctx, d, err, v.AuthKind)
		}
		out := &dryRunOutput{}
		out.Body.DryRun = in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "rotate-git-source-key", Method: http.MethodPost, Path: "/api/v1/git-sources/{id}/key",
		Summary: "Replace the deploy key of a git source", Tags: []string{tag},
		Description: "Generates a new deploy key for an ssh_key source (422 for other auth kinds). The old key stops working for npme at " +
			"once: add the new public key to the repository and remove the old one. A dry run returns no key. Needs sites:write or " +
			"apps:write on the target.",
	}, OpMeta{}, func(ctx context.Context, in *gitSourceMutateInput) (*rotateGitKeyOutput, error) {
		v, err := sourceFor(ctx, d, in.ID, accessWrite)
		if err != nil {
			return nil, err
		}
		pub, err := d.Builds.RotateKey(ctx, buildsActor(ctx, in.ip), v.ID, in.DryRun)
		if err != nil {
			return nil, buildsError(ctx, d, err, v.AuthKind)
		}
		out := &rotateGitKeyOutput{}
		out.Body.PublicKey, out.Body.DryRun = pub, in.DryRun
		out.Body.Fingerprint, _ = gitsrc.KeyFingerprint(pub)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "rotate-git-webhook-secret", Method: http.MethodPost, Path: "/api/v1/git-sources/{id}/webhook-secret",
		Summary: "Create a new webhook secret for a git source", Tags: []string{tag},
		Description: "Turns the webhook on with a new secret, shown only in this answer; the old secret stops working. Needs sites:write " +
			"or apps:write on the target.",
	}, OpMeta{}, func(ctx context.Context, in *gitSourceMutateInput) (*rotateGitWebhookSecretOutput, error) {
		v, err := sourceFor(ctx, d, in.ID, accessWrite)
		if err != nil {
			return nil, err
		}
		secret, err := d.Builds.RotateWebhookSecret(ctx, buildsActor(ctx, in.ip), v.ID, in.DryRun)
		if err != nil {
			return nil, buildsError(ctx, d, err, v.AuthKind)
		}
		if !in.DryRun {
			if v, err = d.Builds.Get(ctx, v.ID); err != nil {
				return nil, buildsError(ctx, d, err, v.AuthKind)
			}
		}
		out := &rotateGitWebhookSecretOutput{}
		out.Body.Secret, out.Body.URLs, out.Body.DryRun = secret, append([]string{}, v.WebhookURLs...), in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "test-git-source", Method: http.MethodPost, Path: "/api/v1/git-sources/{id}/test",
		Summary: "Test the connection of a git source", Tags: []string{tag},
		Description: "Lists the branches of the repository. A failure is in the answer (ok false, error, code), also an SSH host key that " +
			"needs a confirmation (host_key.status unknown: a logged-in user confirms it in the web UI). Changes nothing. Needs " +
			"sites:write or apps:write on the target.",
	}, OpMeta{}, func(ctx context.Context, in *gitSourceMutateInput) (*testGitSourceOutput, error) {
		v, err := sourceFor(ctx, d, in.ID, accessWrite)
		if err != nil {
			return nil, err
		}
		res, err := d.Builds.Test(ctx, v.ID)
		if err != nil {
			return nil, buildsError(ctx, d, err, v.AuthKind)
		}
		out := &testGitSourceOutput{}
		out.Body.OK, out.Body.Branches, out.Body.Error, out.Body.Code = res.OK, append([]string{}, res.Branches...), res.Error, res.Code
		if res.HostKey != nil {
			out.Body.HostKey = &gitTestHostKeyBody{Status: string(res.HostKey.Status), Fingerprint: res.HostKey.Fingerprint}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "trust-git-host-key", Method: http.MethodPost, Path: "/api/v1/git-sources/{id}/host-key",
		Summary: "Trust the SSH host key of a git server", Tags: []string{tag},
		Description: "Connects to the SSH server of the source and stores its host key when its fingerprint equals fingerprint (compare it " +
			"with ssh-keygen -lf on the git server first). Another key is 409 host_key_mismatch and nothing is stored. Only for " +
			"logged-in users (also a user logged in on the fleet controller, through its proxy). Needs sites:write or " +
			"apps:write on the target.",
	}, OpMeta{SessionOnly: true, FleetSession: true}, func(ctx context.Context, in *trustHostKeyInput) (*trustHostKeyOutput, error) {
		v, err := sourceFor(ctx, d, in.ID, accessWrite)
		if err != nil {
			return nil, err
		}
		out := &trustHostKeyOutput{}
		out.Body.HostKey.Fingerprint, out.Body.DryRun = strings.TrimSpace(in.Body.Fingerprint), in.DryRun
		if in.DryRun {
			return out, nil
		}
		if err := d.Builds.TrustHostKey(ctx, buildsActor(ctx, in.ip), v.ID, in.Body.Fingerprint); err != nil {
			return nil, buildsError(ctx, d, err, v.AuthKind)
		}
		if nv, err := d.Builds.Get(ctx, v.ID); err == nil {
			out.Body.HostKey.Fingerprint = nv.HostKeyFingerprint
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "detect-git-source", Method: http.MethodPost, Path: "/api/v1/git-sources/{id}/detect",
		Summary: "Detect the build plan of a branch", Tags: []string{tag},
		Description: "Fetches the head commit of branch (default the production branch) and returns the build plan npme would use: " +
			"framework, package manager, Node.js version, install, build and start commands, output folder, with the source's " +
			"overrides applied, and notes. Nothing is built. Needs sites:write or apps:write on the target.",
	}, OpMeta{}, func(ctx context.Context, in *detectGitSourceInput) (*detectGitSourceOutput, error) {
		v, err := sourceFor(ctx, d, in.ID, accessWrite)
		if err != nil {
			return nil, err
		}
		branch := ""
		if in.Body != nil {
			branch = in.Body.Branch
		}
		plan, commit, err := d.Builds.Detect(ctx, v.ID, branch)
		if err != nil {
			return nil, buildsError(ctx, d, err, v.AuthKind)
		}
		out := &detectGitSourceOutput{}
		out.Body.Plan, out.Body.Commit, out.Body.Notes = plan, commitResponse(commit), append([]string{}, plan.Notes...)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "trigger-build", Method: http.MethodPost, Path: "/api/v1/git-sources/{id}/builds",
		Summary: "Build the head of a branch now", Tags: []string{tag}, DefaultStatus: http.StatusAccepted,
		Description: "Queues a build of the current head of branch (default the production branch; another branch needs an active " +
			"preview), also when that commit was built before. A queued build of the same branch is superseded. 409 apps_disabled " +
			"when the build runs repository code and apps mode is off; 503 build_busy when 50 builds wait. get-build and " +
			"get-build-log show the progress. Needs sites:deploy or apps:deploy on the target.",
	}, OpMeta{}, func(ctx context.Context, in *triggerBuildInput) (*buildChangeOutput, error) {
		v, err := sourceFor(ctx, d, in.ID, accessDeploy)
		if err != nil {
			return nil, err
		}
		branch := ""
		if in.Body != nil {
			branch = in.Body.Branch
		}
		var b builds.Build
		if in.DryRun {
			if b, err = dryRunTrigger(d, v, branch); err != nil {
				return nil, err
			}
		} else if b, err = d.Builds.Trigger(ctx, buildsActor(ctx, in.ip), v.ID, branch); err != nil {
			return nil, buildsError(ctx, d, err, v.AuthKind)
		}
		r := newBuildResolver(ctx, d)
		r.names[string(v.TargetKind)+":"+v.TargetID] = v.TargetName
		out := &buildChangeOutput{Status: http.StatusAccepted}
		out.Body.Build, out.Body.DryRun = r.body(b), in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-previews", Method: http.MethodGet, Path: "/api/v1/git-sources/{id}/previews",
		Summary: "List the previews of a git source", Tags: []string{tag},
		Description: "Preview branches with their slug, newest version, URLs and state. Needs sites:read or apps:read on the target.",
	}, OpMeta{}, func(ctx context.Context, in *gitSourceIDInput) (*listPreviewsOutput, error) {
		v, err := sourceFor(ctx, d, in.ID, accessRead)
		if err != nil {
			return nil, err
		}
		list, err := d.Builds.Previews(ctx, v.ID)
		if err != nil {
			return nil, buildsError(ctx, d, err, v.AuthKind)
		}
		out := &listPreviewsOutput{}
		out.Body.Previews = make([]gitPreviewBody, 0, len(list))
		for _, pv := range list {
			out.Body.Previews = append(out.Body.Previews, gitPreviewBody{Slug: pv.Slug, Branch: pv.Branch, VersionID: pv.VersionID,
				URLs: append([]string{}, pv.URLs...), Status: pv.Status, UpdatedAt: pv.UpdatedAt})
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-preview", Method: http.MethodDelete, Path: "/api/v1/git-sources/{id}/previews/{slug}",
		Summary: "Delete a preview", Tags: []string{tag},
		Description: "Cancels the builds of the preview branch and deletes its preview version and instance. The branch gets a preview " +
			"again with its next new commit. Needs sites:deploy or apps:deploy on the target.",
	}, OpMeta{}, func(ctx context.Context, in *deletePreviewInput) (*dryRunOutput, error) {
		v, err := sourceFor(ctx, d, in.ID, accessDeploy)
		if err != nil {
			return nil, err
		}
		if in.DryRun {
			list, err := d.Builds.Previews(ctx, v.ID)
			if err != nil {
				return nil, buildsError(ctx, d, err, v.AuthKind)
			}
			if !slices.ContainsFunc(list, func(pv builds.PreviewView) bool {
				return pv.Slug == in.Slug && pv.Status != builds.BranchSkippedLimit && pv.Status != builds.BranchRemoved
			}) {
				return nil, buildsError(ctx, d, builds.ErrPreviewNotFound, v.AuthKind)
			}
		} else if err := d.Builds.DeletePreview(ctx, buildsActor(ctx, in.ip), v.ID, in.Slug); err != nil {
			return nil, buildsError(ctx, d, err, v.AuthKind)
		}
		out := &dryRunOutput{}
		out.Body.DryRun = in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "clear-build-cache", Method: http.MethodPost, Path: "/api/v1/git-sources/{id}/cache/clear",
		Summary: "Clear the dependency cache of a git source", Tags: []string{tag},
		Description: "Empties the package manager caches of the source's build workspace; the next build downloads every dependency " +
			"again. 409 deploy_in_progress while a build of the source runs. Needs sites:write or apps:write on the target.",
	}, OpMeta{}, func(ctx context.Context, in *gitSourceMutateInput) (*dryRunOutput, error) {
		v, err := sourceFor(ctx, d, in.ID, accessWrite)
		if err != nil {
			return nil, err
		}
		if !in.DryRun {
			if err := d.Builds.ClearCache(ctx, buildsActor(ctx, in.ip), v.ID); err != nil {
				return nil, buildsError(ctx, d, err, v.AuthKind)
			}
		}
		out := &dryRunOutput{}
		out.Body.DryRun = in.DryRun
		return out, nil
	})
}

// writableTarget checks write access on the target of a new source (404 site_not_found/app_not_found when the
// caller cannot see it).
func writableTarget(ctx context.Context, d Deps, kind, ref string) error {
	switch builds.TargetKind(kind) {
	case builds.TargetSite:
		if d.Sites == nil {
			return siteNotFound()
		}
		_, err := siteFor(ctx, d, ref, authz.ScopeSitesWrite)
		return err
	case builds.TargetApp:
		_, err := appFor(ctx, d, ref, authz.ScopeAppsWrite)
		return err
	}
	return Err(http.StatusUnprocessableEntity, "invalid_input", "target_kind: must be site or app",
		"Fix the field named in the detail and send the request again.")
}

// otherTargetVisible reports false when the body of update-git-source names a target ref of the source's kind that
// is not the source's target and that does not exist or that the caller cannot see. Such a ref answers 404
// git_source_not_found; a visible other target keeps the 422 "cannot change" of the service.
func otherTargetVisible(ctx context.Context, d Deps, v builds.SourceView, kind, ref string) bool {
	if ref == "" || ref == v.TargetID || (kind != "" && builds.TargetKind(kind) != v.TargetKind) {
		return true
	}
	var (
		id  string
		err error
	)
	switch v.TargetKind {
	case builds.TargetSite:
		if d.Sites == nil {
			return false
		}
		var site sites.Site
		site, err = d.Sites.Resolve(ctx, ref)
		id = site.ID
	case builds.TargetApp:
		if d.Apps == nil {
			return false
		}
		var app apps.App
		app, err = d.Apps.Resolve(ctx, ref)
		id = app.ID
	}
	if err != nil || id == "" {
		return false
	}
	p, _ := authz.FromContext(ctx)
	return id == v.TargetID || targetVisible(p, v.TargetKind, id)
}

// dryRunTrigger checks a trigger without queueing it: the branch must be the production branch or one with an
// active preview, and an app build needs the sandbox. It returns the build that would be queued.
func dryRunTrigger(d Deps, v builds.SourceView, branch string) (builds.Build, error) {
	if branch == "" {
		branch = v.Branch
	}
	slug := ""
	if branch != v.Branch {
		for _, r := range v.Branches {
			if r.Name == branch && r.PreviewSlug != "" && r.Status == "" {
				slug = r.PreviewSlug
			}
		}
		if slug == "" {
			return builds.Build{}, Err(http.StatusUnprocessableEntity, "invalid_input",
				"branch: only the production branch or a branch with a preview can be built",
				"Fix the field named in the detail and send the request again.")
		}
	}
	if v.TargetKind == builds.TargetApp {
		if err := appsReady(d); err != nil {
			return builds.Build{}, Err(http.StatusConflict, "apps_disabled",
				"This build runs code from the repository and needs the app sandbox, which is not available on this instance.",
				builds.NeedsSandboxText)
		}
	}
	return builds.Build{SourceID: v.ID, TargetKind: v.TargetKind, TargetID: v.TargetID, Branch: branch, PreviewSlug: slug,
		Trigger: builds.TriggerManual, Status: builds.StatusQueued, Stage: builds.StageQueued}, nil
}
