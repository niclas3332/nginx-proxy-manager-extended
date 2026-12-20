package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/runtimes"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

const (
	appArchiveHint = "Upload a .zip or .tar.gz with package.json (Node) at the top; symlinks must stay inside the archive."
	appsOffHint    = "Start npme with NPME_APPS=on and the container flags --user 0:0 --cap-add SETUID --cap-add SETGID " +
		"--cap-add KILL --cap-add CHOWN (see README → Apps)."
	maxAppLogLines   = 2000
	maxBuildLogLines = 5000
)

// ---- errors ----

// appsDisabled is 409 apps_disabled: apps are turned off, or turned on but a start-up check failed (the hint is
// its reason).
func appsDisabled(d Deps) error {
	reason := ""
	if d.Apps != nil {
		_, reason, _ = d.Apps.Status()
	}
	if reason == "" {
		return Err(http.StatusConflict, "apps_disabled", "Apps are turned off on this instance.", appsOffHint)
	}
	return Err(http.StatusConflict, "apps_disabled", "Apps are turned on but cannot run on this instance.", reason)
}

// appsReady returns apps_disabled unless the apps service can run apps.
func appsReady(d Deps) error {
	if d.Apps == nil {
		return appsDisabled(d)
	}
	if ok, _, _ := d.Apps.Status(); !ok {
		return appsDisabled(d)
	}
	return nil
}

// shuttingDown is 503 shutting_down: npme is stopping (no error log, a normal shutdown).
func shuttingDown() error {
	return huma.ErrorWithHeaders(
		Err(http.StatusServiceUnavailable, "shutting_down", "npme is stopping.", "npme is stopping; try again in a few seconds."),
		http.Header{"Retry-After": {"5"}})
}

func appNotFound() error {
	return Err(http.StatusNotFound, "app_not_found", "There is no app with this ID or name.",
		"List the apps with list-apps; a token only sees the apps it has a grant for.")
}

// appsError maps an error of the apps service or the runtime manager to an API problem. Unknown errors are logged
// and become a 500.
func appsError(ctx context.Context, d Deps, err error) error {
	var archErr *apps.ArchiveError
	var tooBig *http.MaxBytesError
	var verr *hosts.ValidationError
	switch {
	case errors.Is(err, apps.ErrDisabled):
		return appsDisabled(d)
	case errors.Is(err, apps.ErrShuttingDown), errors.Is(err, apps.ErrLogsClosed):
		return shuttingDown()
	case errors.As(err, &archErr):
		return Err(http.StatusUnprocessableEntity, "app_archive_invalid", archErr.Reason, appArchiveHint)
	case errors.As(err, &tooBig):
		return Err(http.StatusRequestEntityTooLarge, "body_too_large", "The archive is larger than 256 MiB.",
			"Leave node_modules, build output and large media out of the archive; the build command installs and builds.")
	case errors.Is(err, apps.ErrUploadInterrupted):
		return Err(http.StatusBadRequest, "invalid_input", "The upload ended before the archive was complete.", "Send the archive again.")
	case errors.Is(err, sites.ErrStorageFull):
		return Err(http.StatusInsufficientStorage, "storage_full", "The data volume is full.",
			"Free space on the data volume or lower keep_versions of the app.")
	case errors.Is(err, apps.ErrMemoryGuard):
		return huma.ErrorWithHeaders(
			Err(http.StatusServiceUnavailable, "build_busy", "The container memory guard stopped the extraction: the container was near its memory limit.",
				"Try again when memory is free (stop an app or give the container more memory)."),
			http.Header{"Retry-After": {"60"}})
	case errors.Is(err, apps.ErrBuildBusy):
		return huma.ErrorWithHeaders(
			Err(http.StatusServiceUnavailable, "build_busy", "20 builds are waiting or running already.", "Wait a minute and try again."),
			http.Header{"Retry-After": {"60"}})
	case errors.Is(err, sites.ErrRateLimited):
		return huma.ErrorWithHeaders(
			Err(http.StatusTooManyRequests, "rate_limited", "Too many requests of this kind.", "Wait a minute and try again."),
			http.Header{"Retry-After": {"60"}})
	case errors.Is(err, sites.ErrUploadURLInvalid):
		return Err(http.StatusGone, "upload_url_invalid", uploadURLDetail,
			"Create a new upload URL (create-app-upload-url); each URL works once, for 15 minutes.")
	case errors.Is(err, sites.ErrTooManyUploadURLs):
		return tooManyUploadURLs()
	case errors.Is(err, apps.ErrNotFound):
		return appNotFound()
	case errors.Is(err, apps.ErrVersionNotFound):
		return Err(http.StatusNotFound, "version_not_found", "There is no version with this ID or number.",
			"List the versions with list-app-versions.")
	case errors.Is(err, apps.ErrNameTaken):
		return Err(http.StatusConflict, "name_taken", "Another app has this name.", "Choose another name.")
	case errors.Is(err, runtimes.ErrInUse):
		return Err(http.StatusConflict, "in_use", err.Error(), "Change these apps to another runtime version, or delete them, first.")
	case errors.Is(err, apps.ErrInUse), errors.Is(err, hosts.ErrInUse):
		return Err(http.StatusConflict, "in_use", "A host serves this app.",
			"Delete the hosts of kind app that serve it, or point them at another app, first.")
	case errors.Is(err, apps.ErrRunning):
		return Err(http.StatusConflict, "app_busy", "The runtime of an app cannot change while an instance of it runs or starts.",
			"Stop the app (stop-app), change the runtime, then start it again (start-app).")
	case errors.Is(err, apps.ErrBusy):
		return Err(http.StatusConflict, "app_busy", "Another operation of this app is running (upload, build, deploy, restart or delete).",
			"Wait until it has finished (deploy in get-app shows the progress) and try again.")
	case errors.Is(err, apps.ErrVersionActive):
		return Err(http.StatusConflict, "version_active", "This version is live.",
			"Activate another version first, then delete or rebuild this one.")
	case errors.Is(err, apps.ErrNoPrevious):
		return Err(http.StatusConflict, "no_previous_version", "The app has no previous version to roll back to.",
			"Activate a version by its number with activate-app-version.")
	case errors.Is(err, apps.ErrNotReady):
		return Err(http.StatusConflict, "version_not_ready", "The version is not ready: it is being extracted or built, or it failed.",
			"Wait until its status is ready (list-app-versions), or build it again with build-app-version.")
	case errors.Is(err, apps.ErrRuntimeNotInstalled):
		return Err(http.StatusUnprocessableEntity, "runtime_not_installed", "This runtime version is not installed.",
			"Install it with install-runtime (list-runtimes shows the versions) and try again when its status is installed.")
	case errors.Is(err, runtimes.ErrNotFound):
		return Err(http.StatusNotFound, "runtime_not_found", "There is no such runtime version.",
			"list-runtimes lists the installed versions and the versions that can be installed.")
	case errors.Is(err, runtimes.ErrBusy):
		return Err(http.StatusConflict, "runtime_busy", "Another runtime install or delete is running.",
			"Wait until it has finished (list-runtimes) and try again.")
	case runtimes.IsDownloadError(err):
		return Err(http.StatusBadGateway, "runtime_download_failed", err.Error(),
			"Check that npme can reach nodejs.org (an HTTPS proxy is used from HTTPS_PROXY) and try again.")
	case errors.As(err, &verr):
		return Err(http.StatusUnprocessableEntity, "invalid_input", verr.Error(),
			"Fix the field named in the detail and send the request again.")
	}
	if p, ok := contextProblem(d.Log, "apps", err); ok {
		return p
	}
	d.Log.Error("apps service", "error", err)
	return internalError()
}

// appFor resolves ref (ID or name) and checks scope on the app. An app the caller has no apps scope on answers 404
// app_not_found, so names of other apps do not leak; one it has another apps scope on answers 403 missing_scope.
func appFor(ctx context.Context, d Deps, ref string, scope authz.Scope) (apps.App, error) {
	if d.Apps == nil {
		return apps.App{}, appsDisabled(d)
	}
	a, err := d.Apps.Resolve(ctx, ref)
	if err != nil {
		return apps.App{}, appsError(ctx, d, err)
	}
	p, _ := authz.FromContext(ctx)
	can := p.Can(scope, authz.KindApp, a.ID)
	visible := slices.ContainsFunc([]authz.Scope{authz.ScopeAppsRead, authz.ScopeAppsDeploy, authz.ScopeAppsWrite, authz.ScopeAppsDelete},
		func(sc authz.Scope) bool { return p.Can(sc, authz.KindApp, a.ID) })
	if !can && !visible {
		return apps.App{}, appNotFound()
	}
	if !can {
		return apps.App{}, missingScope(scope)
	}
	return a, nil
}

// allApps checks scope on all apps (create-app, runtimes, settings, system).
func allApps(ctx context.Context, d Deps, scope authz.Scope) error {
	p, _ := authz.FromContext(ctx)
	if !p.Can(scope, authz.KindApp, "*") {
		return missingScope(scope)
	}
	if d.Apps == nil {
		return appsDisabled(d)
	}
	return nil
}

func appActor(ctx context.Context, ip string) apps.Actor {
	p, _ := authz.FromContext(ctx)
	return apps.Actor{Principal: p, IP: ip}
}

// ---- bodies ----

type appRuntimeBody struct {
	Kind    string `json:"kind" enum:"node,php" doc:"node or php"`
	Version string `json:"version" example:"24.11.0" doc:"An installed version of the runtime (list-runtimes)"`
}

type appLimitsInputBody struct {
	Processes  int `json:"processes" required:"false" doc:"Processes and threads of the app user, 16–4096. Default 256."`
	OpenFiles  int `json:"open_files" required:"false" doc:"Open files per process, 256–65536. Default 4096."`
	FileSizeMB int `json:"file_size_mb" required:"false" doc:"Largest file the app may write in MiB, 1–102400. Default 1024."`
}

type appPHPInputBody struct {
	DocumentRoot        string `json:"document_root" required:"false" doc:"Folder of the app that nginx serves, relative, like public or web/public; empty = the whole app folder. Default public."`
	MaxChildren         int    `json:"max_children" required:"false" doc:"php-fpm workers, 1–50. Default 5."`
	MemoryLimitMB       int    `json:"memory_limit_mb" required:"false" doc:"PHP memory_limit in MiB, 16–4096. Default 256."`
	UploadMaxMB         int    `json:"upload_max_mb" required:"false" doc:"Largest request body and upload in MiB, 1–1024. Default 32."`
	MaxExecutionSeconds int    `json:"max_execution_seconds" required:"false" doc:"PHP max_execution_time, 1–3600. Default 60."`
}

// appConfigInputBody is the app configuration of create-app and update-app (every field optional); its json names are
// those of apps.Config.
type appConfigInputBody struct {
	StartCommand        string             `json:"start_command" required:"false" doc:"Node.js: shell command that starts the app in the app folder. Default npm start. Ignored for PHP (php-fpm runs)."`
	BuildCommand        string             `json:"build_command" required:"false" doc:"Optional shell command run after each upload in the sandbox, for example npm ci && npm run build (no git, no root)."`
	HealthPath          string             `json:"health_path" required:"false" doc:"Node.js: path of the health check; any status below 500 (100–499) counts as healthy. Default /."`
	RestartPolicy       string             `json:"restart_policy" required:"false" enum:"always,on-failure" doc:"always (default) or on-failure: restart only after a crash."`
	StartTimeoutSeconds int                `json:"start_timeout_seconds" required:"false" doc:"Time to become healthy after a start, 5–600. Default 60."`
	StopTimeoutSeconds  int                `json:"stop_timeout_seconds" required:"false" doc:"Time between SIGTERM and SIGKILL, 1–60. Default 10."`
	ConnectPorts        []int              `json:"connect_ports" required:"false" doc:"Outgoing TCP ports the app may connect to (DNS on 53 always works). Omitted: 80 and 443. Empty list: none. Never the admin port."`
	Limits              appLimitsInputBody `json:"limits" required:"false"`
	MemoryWarnMB        int                `json:"memory_warn_mb" required:"false" doc:"Notify above this memory use in MiB; 0 = off (default), else 1–65536."`
	MemoryLimitMB       int                `json:"memory_limit_mb" required:"false" doc:"Restart the app when it stays above this memory use in MiB; 0 = off (default), else 32–65536. Node.js gets --max-old-space-size of 75 %."`
	MemoryLimitSeconds  int                `json:"memory_limit_seconds" required:"false" doc:"How long the app may stay above memory_limit_mb, 5–600. Default 30."`
	MaxBodyMB           int                `json:"max_body_mb" required:"false" doc:"Node.js: largest request body nginx passes to the app in MiB, 1–10240. Default 1 (nginx's default). Ignored for PHP (php.upload_max_mb)."`
	PreviewMemoryMB     int                `json:"preview_memory_mb" required:"false" doc:"Memory limit of every preview instance in MiB (restart above it for memory_limit_seconds); 0 = memory_limit_mb of the app (default), else 32–65536."`
	PreviewConnectPorts []int              `json:"preview_connect_ports" required:"false" doc:"Outgoing TCP ports of preview instances and preview builds (DNS on 53 always works). Omitted or empty: the app's connect_ports. Never the admin port."`
	PHP                 appPHPInputBody    `json:"php" required:"false" doc:"PHP only; ignored for Node.js"`
	KeepVersions        int                `json:"keep_versions" required:"false" doc:"Versions kept, 1–20. Default 5. The live and the previous version are never removed."`
}

type appLimitsBody struct {
	Processes  int `json:"processes"`
	OpenFiles  int `json:"open_files"`
	FileSizeMB int `json:"file_size_mb"`
}

type appPHPBody struct {
	DocumentRoot        string `json:"document_root"`
	MaxChildren         int    `json:"max_children"`
	MemoryLimitMB       int    `json:"memory_limit_mb"`
	UploadMaxMB         int    `json:"upload_max_mb"`
	MaxExecutionSeconds int    `json:"max_execution_seconds"`
}

// appConfigBody is the stored app configuration as get-app returns it (create-app documents the fields).
type appConfigBody struct {
	StartCommand        string        `json:"start_command"`
	BuildCommand        string        `json:"build_command"`
	HealthPath          string        `json:"health_path"`
	RestartPolicy       string        `json:"restart_policy"`
	StartTimeoutSeconds int           `json:"start_timeout_seconds"`
	StopTimeoutSeconds  int           `json:"stop_timeout_seconds"`
	ConnectPorts        []int         `json:"connect_ports"`
	Limits              appLimitsBody `json:"limits"`
	MemoryWarnMB        int           `json:"memory_warn_mb"`
	MemoryLimitMB       int           `json:"memory_limit_mb"`
	MemoryLimitSeconds  int           `json:"memory_limit_seconds"`
	MaxBodyMB           int           `json:"max_body_mb" doc:"Node.js only; 0 for PHP"`
	PreviewMemoryMB     int           `json:"preview_memory_mb" doc:"0 = memory_limit_mb of the app"`
	PreviewConnectPorts []int         `json:"preview_connect_ports" doc:"Empty = the app's connect_ports"`
	PHP                 appPHPBody    `json:"php"`
	KeepVersions        int           `json:"keep_versions"`
}

func appConfigResponse(c apps.Config, kind apps.RuntimeKind) appConfigBody {
	if kind == apps.RuntimeNode && c.MaxBodyMB == 0 {
		c.MaxBodyMB = 1 // stored before max_body_mb existed
	}
	return appConfigBody{
		StartCommand: c.StartCommand, BuildCommand: c.BuildCommand, HealthPath: c.HealthPath, RestartPolicy: c.RestartPolicy,
		StartTimeoutSeconds: c.StartTimeoutSeconds, StopTimeoutSeconds: c.StopTimeoutSeconds,
		ConnectPorts: append([]int{}, c.ConnectPorts...), Limits: appLimitsBody(c.Limits),
		MemoryWarnMB: c.MemoryWarnMB, MemoryLimitMB: c.MemoryLimitMB, MemoryLimitSeconds: c.MemoryLimitSeconds,
		MaxBodyMB: c.MaxBodyMB, PreviewMemoryMB: c.PreviewMemoryMB, PreviewConnectPorts: append([]int{}, c.PreviewConnectPorts...),
		PHP: appPHPBody(c.PHP), KeepVersions: c.KeepVersions,
	}
}

// appConfigInput is the config of create-app and update-app. Its JSON is decoded onto apps.DefaultConfig of the
// runtime, so every omitted field gets its default (an omitted php.document_root stays "public", never the whole
// app folder with its .env).
type appConfigInput struct{ raw json.RawMessage }

func (c *appConfigInput) UnmarshalJSON(b []byte) error {
	c.raw = append(json.RawMessage(nil), b...)
	return nil
}

func (appConfigInput) Schema(r huma.Registry) *huma.Schema {
	return r.Schema(reflect.TypeFor[appConfigInputBody](), true, "")
}

func (c appConfigInput) config(kind apps.RuntimeKind) (apps.Config, error) {
	cfg := apps.DefaultConfig(kind)
	if len(c.raw) > 0 {
		if err := json.Unmarshal(c.raw, &cfg); err != nil {
			return apps.Config{}, Err(http.StatusUnprocessableEntity, "invalid_input", "config is not a valid app configuration.",
				"Send config as an object with the fields of get-app's config.")
		}
	}
	return cfg, nil
}

type appEnvNameBody struct {
	Name    string `json:"name"`
	Value   string `json:"value" doc:"Empty for secrets"`
	Secret  bool   `json:"secret" doc:"The value is write-only"`
	Preview bool   `json:"preview,omitempty" doc:"Preview builds and preview instances get this variable too; absent when false"`
}

type appExitBody struct {
	Code   int       `json:"code" doc:"Exit code; -1 when a signal ended the process"`
	Signal string    `json:"signal" doc:"Signal that ended the process (SIGTERM, SIGKILL, …); empty for an exit"`
	At     time.Time `json:"at"`
}

type appDeployBody struct {
	VersionID  string    `json:"version_id"`
	Stage      string    `json:"stage" doc:"queued, building, starting, health, switching, done or failed"`
	Error      string    `json:"error" doc:"Why the deploy failed"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at,omitzero" doc:"Absent while the deploy runs"`
	Stopped    bool      `json:"stopped,omitempty" doc:"A done deploy whose new instance was stopped (by you or the memory guard) while it started: the version is active, the app does not run. Absent when false."`
}

type appResourcesBody struct {
	RSS       int64   `json:"rss" doc:"Resident memory of all processes of the app user in bytes"`
	CPURatio  float64 `json:"cpu_ratio" doc:"CPU use in cores (1.0 = one core)"`
	Processes int     `json:"processes"`
}

type appHostRefBody struct {
	ID      string   `json:"id"`
	Domains []string `json:"domains"`
}

type appVersionBody struct {
	ID              string    `json:"id" doc:"Empty in a dry run"`
	Number          int       `json:"number" doc:"1, 2, … per app; 0 in a dry run"`
	Label           string    `json:"label"`
	Source          string    `json:"source" doc:"upload, upload_url or push"`
	SourceRef       string    `json:"source_ref"`
	Status          string    `json:"status" doc:"extracting, building, ready or failed"`
	Stage           string    `json:"stage" doc:"Where a failed version stopped: extract, build, start, health or switch"`
	Error           string    `json:"error"`
	Files           int       `json:"files"`
	SizeBytes       int64     `json:"size_bytes" doc:"Extracted size (archive size while extracting)"`
	SHA256          string    `json:"sha256" doc:"SHA-256 of the uploaded archive"`
	CreatedBy       string    `json:"created_by"`
	CreatedAt       time.Time `json:"created_at,omitzero"`
	BuildStartedAt  time.Time `json:"build_started_at,omitzero"`
	BuildFinishedAt time.Time `json:"build_finished_at,omitzero"`
	ActivatedAt     time.Time `json:"activated_at,omitzero" doc:"Last activation; absent when never live"`
	Active          bool      `json:"active" doc:"This version is live"`
	Previous        bool      `json:"previous" doc:"rollback-app activates this version"`
	// Deploy is set by list-app-versions only.
	Deploy *appDeployBody `json:"deploy,omitempty" doc:"list-app-versions only: the last deploy of this version since npme started (also one that a newer deploy replaced); absent when none is known"`
}

type appBody struct {
	ID                string                   `json:"id"`
	Name              string                   `json:"name"`
	UID               int                      `json:"uid" doc:"User ID the app runs as (200001 and up)"`
	Runtime           appRuntimeBody           `json:"runtime"`
	Config            appConfigBody            `json:"config"`
	Env               []appEnvNameBody         `json:"env" doc:"The environment variables; secret values are never returned"`
	State             string                   `json:"state" doc:"stopped, starting, running, unhealthy, backoff, crashed or stopping"`
	StateSince        time.Time                `json:"state_since,omitzero"`
	DesiredState      string                   `json:"desired_state" doc:"running or stopped"`
	StopReason        string                   `json:"stop_reason" doc:"memory_guard when the container memory guard stopped the app (no automatic start until start, restart or deploy)"`
	Restarts          int                      `json:"restarts" doc:"Automatic restarts since the last start"`
	Port              int                      `json:"port" doc:"Port of the serving instance on 127.0.0.1 (20000–20999); 0 before the first start"`
	LastExit          orNull[appExitBody]      `json:"last_exit" doc:"How the last instance ended; null when none ended"`
	NextRestartAt     time.Time                `json:"next_restart_at,omitzero" doc:"Next automatic restart after a crash (state backoff)"`
	Deploy            orNull[appDeployBody]    `json:"deploy" doc:"The last upload, build, activation or restart; null when none ran since npme started"`
	ActiveVersion     orNull[appVersionBody]   `json:"active_version" doc:"The live version; null when none is live"`
	PreviousVersionID string                   `json:"previous_version_id" doc:"Version that rollback-app activates; empty when none"`
	Hosts             []appHostRefBody         `json:"hosts" doc:"Hosts of kind app that serve the app (only those the caller can read)"`
	Resources         orNull[appResourcesBody] `json:"resources" doc:"Last measurement (every 5 s); null before the first one"`
	DiskBytes         int64                    `json:"disk_bytes"`
	CreatedAt         time.Time                `json:"created_at,omitzero"`
	UpdatedAt         time.Time                `json:"updated_at,omitzero"`
}

// ---- conversions ----

func appVersionResponse(v apps.Version, a apps.App) appVersionBody {
	return appVersionBody{
		ID: v.ID, Number: v.Number, Label: v.Label, Source: string(v.Source), SourceRef: v.SourceRef, Status: v.Status,
		Stage: v.Stage, Error: v.Error, Files: v.Files, SizeBytes: v.SizeBytes, SHA256: v.SHA256, CreatedBy: v.CreatedBy,
		CreatedAt: v.CreatedAt, BuildStartedAt: v.BuildStartedAt, BuildFinishedAt: v.BuildFinishedAt, ActivatedAt: v.ActivatedAt,
		Active:   v.ID != "" && v.ID == a.ActiveVersionID,
		Previous: v.ID != "" && v.ID == a.PreviousVersionID,
	}
}

func appDeployResponse(dp apps.Deploy) appDeployBody {
	return appDeployBody{VersionID: dp.VersionID, Stage: dp.Stage, Error: dp.Error, StartedAt: dp.StartedAt, FinishedAt: dp.FinishedAt, Stopped: dp.Stopped}
}

// appResponse builds the body of an app; hl are all hosts (those of kind app that serve it and p can read are listed).
func appResponse(p authz.Principal, v apps.AppView, hl []hosts.Host) appBody {
	b := appBody{
		ID: v.ID, Name: v.Name, UID: v.UID, Runtime: appRuntimeBody{Kind: string(v.Runtime), Version: v.RuntimeVersion},
		Config: appConfigResponse(v.Config, v.Runtime), Env: make([]appEnvNameBody, 0, len(v.Env)),
		State: string(v.State.State), StateSince: v.State.Since, DesiredState: v.DesiredState, StopReason: v.StopReason,
		Restarts: v.State.Restarts, Port: v.Port, NextRestartAt: v.State.NextRestartAt, PreviousVersionID: v.PreviousVersionID,
		Hosts: []appHostRefBody{}, DiskBytes: v.DiskBytes, CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt,
	}
	if b.State == "" {
		b.State = string(apps.StateStopped)
	}
	for _, e := range v.Env {
		env := appEnvNameBody{Name: e.Name, Secret: e.Secret, Preview: e.Preview}
		if !e.Secret {
			env.Value = e.Value // secret values are write-only (the service scrubs them too)
		}
		b.Env = append(b.Env, env)
	}
	if x := v.State.LastExit; x != nil {
		b.LastExit = orNull[appExitBody]{&appExitBody{Code: x.Code, Signal: x.Signal, At: x.At}}
	}
	if v.Deploy != nil {
		dp := appDeployResponse(*v.Deploy)
		b.Deploy = orNull[appDeployBody]{&dp}
	}
	if v.Active != nil {
		av := appVersionResponse(*v.Active, v.App)
		b.ActiveVersion = orNull[appVersionBody]{&av}
	}
	if r := v.Resources; r != nil {
		b.Resources = orNull[appResourcesBody]{&appResourcesBody{RSS: r.RSS, CPURatio: r.CPURatio, Processes: r.Processes}}
	}
	for _, h := range hl {
		if h.Kind == hosts.KindApp && h.App != nil && h.App.AppID == v.ID && p.Can(authz.ScopeHostsRead, authz.KindHost, h.ID) {
			b.Hosts = append(b.Hosts, appHostRefBody{ID: h.ID, Domains: append([]string{}, h.Domains...)})
		}
	}
	return b
}

// listHosts returns all hosts for appResponse (none without a proxy service).
func listHosts(ctx context.Context, d Deps) ([]hosts.Host, error) {
	if d.Proxy == nil {
		return nil, nil
	}
	hl, err := d.Proxy.ListHosts(ctx)
	if err != nil {
		return nil, proxyError(ctx, d.Log, err, "host_not_found")
	}
	return hl, nil
}

// appView returns the body of the app with ID id as the caller sees it.
func appView(ctx context.Context, d Deps, id string) (appBody, error) {
	v, err := d.Apps.Get(ctx, id)
	if err != nil {
		return appBody{}, appsError(ctx, d, err)
	}
	hl, err := listHosts(ctx, d)
	if err != nil {
		return appBody{}, err
	}
	p, _ := authz.FromContext(ctx)
	return appResponse(p, v, hl), nil
}

// uploadAppVersion reads an archive from body (at most sites.MaxUploadBytes, with the long upload deadlines) and
// stores it as a version of the app. Both REST uploads and the public deploy socket use it.
func uploadAppVersion(ctx context.Context, d Deps, a apps.Actor, appID string, body io.Reader, w http.ResponseWriter, o apps.DeployOptions) (apps.Version, error) {
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(uploadDeadline)
	_ = rc.SetReadDeadline(deadline) // not supported by every writer (tests)
	_ = rc.SetWriteDeadline(deadline)
	v, err := d.Apps.Upload(ctx, a, appID, http.MaxBytesReader(w, io.NopCloser(body), sites.MaxUploadBytes), o)
	if err != nil {
		return apps.Version{}, appsError(ctx, d, err)
	}
	return v, nil
}

// ---- inputs and outputs ----

type appRefInput struct {
	ID string `path:"id" doc:"App ID or name"`
}

type appWorkflowInput struct {
	ID     string `path:"id" doc:"App ID or name"`
	HostID string `query:"host_id" doc:"A host with Deploy endpoint and a certificate; the workflow uploads to https://<domain>/api/deploy of it"`
	Branch string `query:"branch" doc:"Branch that triggers a deploy. Default main."`
	AppDir string `query:"app_dir" doc:"Folder of the app in the repository (the one with package.json or composer.json). Default . (the repository)."`
}

type appMutateInput struct {
	clientInfo
	ID     string `path:"id" doc:"App ID or name"`
	DryRun bool   `query:"dry_run" doc:"Check the change without making it"`
}

type appVersionInput struct {
	clientInfo
	ID      string `path:"id" doc:"App ID or name"`
	Version string `path:"version" doc:"Version ID or number"`
	DryRun  bool   `query:"dry_run" doc:"Check the change without making it"`
}

type appInputBody struct {
	Name    string         `json:"name" example:"shop" doc:"1–63 lower-case letters, digits and hyphens, not an ID. The CLI and deploys can use it instead of the ID."`
	Runtime appRuntimeBody `json:"runtime"`
	Config  appConfigInput `json:"config,omitempty" doc:"Omitted fields get their defaults."`
}

type createAppInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Check the app without saving it"`
	Body   appInputBody
}

type updateAppInput struct {
	clientInfo
	ID     string `path:"id" doc:"App ID or name"`
	DryRun bool   `query:"dry_run" doc:"Check the change without saving it"`
	Body   appInputBody
}

type listAppsOutput struct {
	Body struct {
		Apps []appBody `json:"apps"`
	}
}

type getAppOutput struct {
	Body struct {
		App appBody `json:"app"`
	}
}

type appChangeOutput struct {
	Status int
	Body   struct {
		App    appBody `json:"app"`
		DryRun bool    `json:"dry_run"`
	}
}

type updateAppOutput struct {
	Body struct {
		App             appBody `json:"app"`
		RestartRequired bool    `json:"restart_required" doc:"A running instance still uses the old start command, runtime or limits: restart-app applies them without downtime"`
		Diff            string  `json:"diff" doc:"Dry run only: unified diff of the nginx config (snippets hidden) when the change touches the app's hosts; empty otherwise"`
		DryRun          bool    `json:"dry_run"`
	}
}

type appLogsInput struct {
	ID     string `path:"id" doc:"App ID or name"`
	Lines  int    `query:"lines" minimum:"1" maximum:"2000" default:"200" doc:"Newest lines to return"`
	Stream string `query:"stream" enum:"stdout,stderr" doc:"Only this output stream"`
	Since  string `query:"since" doc:"Only lines at or after this time (RFC 3339)"`
}

type appLogLineBody struct {
	Time     time.Time `json:"time"`
	Stream   string    `json:"stream" doc:"stdout or stderr"`
	Instance string    `json:"instance" doc:"Instance that wrote the line; npme for npme's own notes"`
	Text     string    `json:"text"`
}

type appLogsOutput struct {
	Body struct {
		Lines []appLogLineBody `json:"lines" doc:"Oldest first"`
	}
}

type appEnvInputVar struct {
	Name    string  `json:"name" example:"DATABASE_URL" doc:"Letters, digits and _, not starting with a digit; PORT, HOST, HOSTNAME, HOME, TMPDIR, PATH and NPME_* are reserved"`
	Value   *string `json:"value,omitempty" writeOnly:"true" doc:"Omitted for a secret: keep the stored value of this name"`
	Secret  bool    `json:"secret" required:"false" doc:"Write-only: the value is never returned"`
	Preview bool    `json:"preview" required:"false" doc:"Preview builds and preview instances get this variable too (default: production only)"`
}

type putAppEnvInput struct {
	clientInfo
	ID     string `path:"id" doc:"App ID or name"`
	DryRun bool   `query:"dry_run" doc:"Check the variables without saving them"`
	Body   struct {
		Vars []appEnvInputVar `json:"vars" doc:"The whole environment; variables not listed are removed"`
	}
}

type appEnvVarBody struct {
	Name    string `json:"name"`
	Value   string `json:"value" doc:"Empty for secrets"`
	Secret  bool   `json:"secret"`
	Preview bool   `json:"preview,omitempty" doc:"Absent when false"`
}

type putAppEnvOutput struct {
	Body struct {
		Vars            []appEnvVarBody `json:"vars"`
		RestartRequired bool            `json:"restart_required" doc:"The app runs with the old environment: restart-app applies it without downtime"`
		DryRun          bool            `json:"dry_run"`
	}
}

type listAppVersionsOutput struct {
	Body struct {
		Versions []appVersionBody `json:"versions" doc:"Newest first"`
	}
}

type appUploadBody struct {
	Version appVersionBody        `json:"version" doc:"status ready, or building when the app has a build command"`
	Deploy  orNull[appDeployBody] `json:"deploy" doc:"The deploy of this version (null in a dry run); with wait its end state"`
	DryRun  bool                  `json:"dry_run"`
}

type appUploadOutput struct {
	Status int
	Body   appUploadBody
}

// appDeployFailed is the OpenAPI shape of deployFailedProblem (huma cannot build the schema link of a type that
// embeds *Problem): the problem fields and the extension members version, deploy and dry_run.
type appDeployFailed struct {
	Type    string                `json:"type,omitempty" format:"uri" default:"about:blank"`
	Title   string                `json:"title,omitempty" example:"Unprocessable Entity"`
	Status  int                   `json:"status,omitempty" example:"422"`
	Detail  string                `json:"detail,omitempty"`
	Code    string                `json:"code" example:"app_deploy_failed"`
	Hint    string                `json:"hint,omitempty"`
	Version appVersionBody        `json:"version"`
	Deploy  orNull[appDeployBody] `json:"deploy"`
	DryRun  bool                  `json:"dry_run"`
}

// waitResponses documents the extra answers of upload-app-version with wait: 202 (the deploy still runs, same body
// as 201) and 422 app_deploy_failed (a problem with version, deploy and dry_run as extension members; any other 422
// is a plain problem). huma adds 201 from the output; the default error answer is listed here because huma drops it
// once responses are set.
func waitResponses(h huma.API) map[string]*huma.Response {
	reg := h.OpenAPI().Components.Schemas
	problem := reg.Schema(reflect.TypeFor[Problem](), true, "Problem")
	return map[string]*huma.Response{
		"202": {Description: "Accepted: the deploy still runs after 540 s (wait); deploy of get-app shows its end",
			Content: map[string]*huma.MediaType{"application/json": {Schema: reg.Schema(reflect.TypeFor[appUploadBody](), true, "AppUploadBody")}}},
		"422": {Description: "Unprocessable Entity: app_deploy_failed (wait) with version, deploy and dry_run, or another problem",
			Content: map[string]*huma.MediaType{"application/problem+json": {Schema: &huma.Schema{
				OneOf: []*huma.Schema{reg.Schema(reflect.TypeFor[appDeployFailed](), true, "AppDeployFailed"), problem}}}}},
		"default": {Description: "Error", Content: map[string]*huma.MediaType{"application/problem+json": {Schema: problem}}},
	}
}

type uploadAppVersionInput struct {
	rawUpload
	ID       string `path:"id" doc:"App ID or name"`
	Activate bool   `query:"activate" default:"true" doc:"Make the new version live once it is ready (zero-downtime switch while the app runs)"`
	Label    string `query:"label" doc:"Up to 200 characters, for example the commit SHA"`
	DryRun   bool   `query:"dry_run" doc:"Unpack and check the archive, store nothing"`
	Source   string `query:"source" enum:"upload,push" default:"upload" doc:"Source shown on the version: push marks it like a deploy through a deploy endpoint (a fleet controller sets it for npme deploy --instance)"`
	Wait     bool   `query:"wait" doc:"Wait up to 540 s for the deploy to end: 201 when done, 422 app_deploy_failed when it failed, 202 while it still runs"`
}

func (in *uploadAppVersionInput) Resolve(ctx huma.Context) []error {
	in.resolve(ctx)
	return nil
}

type appVersionChangeOutput struct {
	Status int
	Body   struct {
		Version appVersionBody `json:"version"`
		DryRun  bool           `json:"dry_run"`
	}
}

type buildLogInput struct {
	ID      string `path:"id" doc:"App ID or name"`
	Version string `path:"version" doc:"Version ID or number"`
	Tail    int    `query:"tail" minimum:"1" maximum:"5000" doc:"Only the last lines; default all (the log is cut at 5 MiB)"`
}

type buildLogOutput struct {
	Body struct {
		Log       string `json:"log" doc:"Output of the build command; empty when the version was never built"`
		Truncated bool   `json:"truncated" doc:"tail left out older lines"`
	}
}

type appResourcesInput struct {
	ID    string `path:"id" doc:"App ID or name"`
	Range string `query:"range" enum:"1h,24h,7d" default:"1h" doc:"1h: one point per minute, 24h: per 5 minutes, 7d: per hour"`
}

type appMetricPointBody struct {
	Time      time.Time `json:"time" doc:"Start of the bucket"`
	RSSAvg    int64     `json:"rss_avg"`
	RSSMax    int64     `json:"rss_max"`
	CPURatio  float64   `json:"cpu_ratio" doc:"Average CPU use in cores"`
	Processes int       `json:"processes" doc:"Most processes"`
}

type appSampleBody struct {
	Time      time.Time `json:"time"`
	RSS       int64     `json:"rss"`
	CPURatio  float64   `json:"cpu_ratio"`
	Processes int       `json:"processes"`
}

type appsContainerBody struct {
	WorkingSet int64 `json:"working_set" doc:"Memory use of the container in bytes (without reclaimable file cache)"`
	Limit      int64 `json:"limit" doc:"Memory limit of the container in bytes; 0 = none"`
	CgroupV2   bool  `json:"cgroup_v2" doc:"The container memory can be read (cgroup v2)"`
}

// containerResponse: before the monitor's first sample the probe at start says whether cgroup v2 is readable.
func containerResponse(c apps.CgroupSample, prot sandbox.Protections) appsContainerBody {
	b := appsContainerBody{WorkingSet: c.WorkingSet, CgroupV2: c.V2 || prot.CgroupV2}
	if c.HasLimit {
		b.Limit = c.Limit
	}
	return b
}

type appPreviewSampleBody struct {
	Slug      string    `json:"slug"`
	Time      time.Time `json:"time"`
	RSS       int64     `json:"rss" doc:"Memory of the processes of the preview's own user in bytes"`
	CPURatio  float64   `json:"cpu_ratio"`
	Processes int       `json:"processes"`
}

type appResourcesOutput struct {
	Body struct {
		Points    []appMetricPointBody   `json:"points" doc:"Stored minutes of the range, oldest first (kept 7 days); with the previews"`
		Recent    []appSampleBody        `json:"recent" doc:"The last samples (every 5 s, up to 60), oldest first; with the previews"`
		Previews  []appPreviewSampleBody `json:"previews" doc:"The last sample of every preview instance (its own user), by slug"`
		Container appsContainerBody      `json:"container"`
	}
}

type appsProtectionBody struct {
	ID     string `json:"id" doc:"separate_user, landlock_fs, landlock_net, landlock_ioctl, landlock_scope, landlock_udp, seccomp, no_hardlinks, no_new_privs, rlimits, memory_guard or apparmor"`
	Name   string `json:"name"`
	Active bool   `json:"active"`
	Detail string `json:"detail"`
}

type runAsBody struct {
	UID int `json:"uid"`
	GID int `json:"gid"`
}

type rangeBody struct {
	First int `json:"first"`
	Last  int `json:"last"`
}

type appsSystemOutput struct {
	Body struct {
		Enabled     bool                 `json:"enabled" doc:"NPME_APPS=on"`
		Available   bool                 `json:"available" doc:"Apps can run"`
		Reason      string               `json:"reason" doc:"Why apps cannot run although they are enabled"`
		RunAs       runAsBody            `json:"run_as" doc:"User and group of npme (and nginx)"`
		Protections []appsProtectionBody `json:"protections"`
		Limits      []string             `json:"limits" doc:"Known limits of the sandbox"`
		Container   appsContainerBody    `json:"container"`
		PortRange   rangeBody            `json:"port_range" doc:"Ports of app instances on 127.0.0.1"`
		UIDRange    rangeBody            `json:"uid_range" doc:"User IDs of apps"`
	}
}

type appsSettingsBody struct {
	GuardEnabled        bool `json:"guard_enabled" doc:"Stop the app with the most memory when the container is near its memory limit"`
	GuardPercent        int  `json:"guard_percent" minimum:"50" maximum:"99" doc:"Percent of the container memory limit at which the guard acts, 50–99"`
	BuildTimeoutMinutes int  `json:"build_timeout_minutes" minimum:"1" maximum:"240" doc:"A build that runs longer fails, 1–240"`
}

type appsSettingsOutput struct {
	Body appsSettingsBody
}

type updateAppsSettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the settings without saving them"`
	Body   appsSettingsBody
}

type updateAppsSettingsOutput struct {
	Body struct {
		appsSettingsBody
		DryRun bool `json:"dry_run"`
	}
}

// knownLimits are the fixed "Known limits" texts of the protections panel (Ruling 24).
var knownLimits = []string{
	"There is no hard per-app memory or CPU limit: Docker does not delegate cgroups to the container. npme restarts an app above its memory limit and the container guard stops the biggest app.",
	"Landlock restricts ports, not addresses: an app allowed to connect to port 443 reaches every host on 443, also in your LAN. An app can listen on all interfaces on its own port, which bypasses nginx on networks where the container has its own IP address.",
	"The processes of all apps are visible in /proc (command lines, not their memory or environment).",
	"On kernels below 6.7 an app can connect to any local port, also the admin port (a login is still needed), and listen on any free port, also one of the app port range: if it holds the new port of another app during a deploy, that app's health check passes against it and nginx switches that app's domain to it.",
	"Through an allowed connect port (80 or 443) an app reaches npme's own nginx as a client on 127.0.0.1, so hosts limited to the network local let it in.",
	"There is no per-app disk quota (only the largest file per app): an app can fill /data, and then certificate renewals and database writes fail.",
	"Without Landlock filesystem rules (for example on Unraid) an app can read every world-readable file in the container; npme's data and the folders of other apps stay closed by file permissions.",
	"Hard links are blocked for apps (seccomp): tools that link files must copy instead (pnpm falls back to copying).",
}

// protections lists the sandbox protections of the protections panel (Ruling 24).
func protections(available bool, pr sandbox.Protections) []appsProtectionBody {
	need := func(on bool, yes, no string) string {
		if on {
			return yes
		}
		return no
	}
	profile := pr.AppArmor != "" && pr.AppArmor != "none" && pr.AppArmor != "unconfined"
	apparmor := profile && pr.AppArmorEnforce
	apparmorOff := "No AppArmor profile is active."
	if profile {
		apparmorOff = "Profile " + pr.AppArmor + " is in complain mode: violations are only logged."
	}
	return []appsProtectionBody{
		{"separate_user", "Separate user per app", available, "Every app runs as its own user (uid 200001 and up) without capabilities; it cannot read other apps or npme's data."},
		{"landlock_fs", "Landlock filesystem rules", pr.FS, need(pr.FS, fmt.Sprintf("Landlock ABI %d: an app writes only its own folder and reads its runtime.", pr.LandlockABI), "Needs Linux 5.13 or newer with Landlock enabled. Without it an app can read every world-readable file in the container; npme's data and other apps' folders stay closed by file permissions.")},
		{"landlock_net", "Landlock TCP port rules", pr.Net, need(pr.Net, "An app binds only its own port and connects only to its connect_ports.", "Needs Linux 6.7 or newer; until then apps can bind and connect to any port their user may use.")},
		{"landlock_ioctl", "Landlock device ioctl rules", pr.IoctlDev, need(pr.IoctlDev, "Device ioctls are denied.", "Needs Linux 6.10 or newer.")},
		{"landlock_scope", "Landlock signal and socket scoping", pr.Scope, need(pr.Scope, "An app cannot signal other processes or reach abstract unix sockets outside its sandbox.", "Needs Linux 6.12 or newer.")},
		{"landlock_udp", "Landlock UDP port rules", pr.UDP, need(pr.UDP, "UDP ports are restricted too.", "Needs Landlock ABI 10; until then UDP is not restricted by Landlock.")},
		{"seccomp", "Seccomp filter", pr.Seccomp, need(pr.Seccomp, "Dangerous system calls (mount, ptrace, kernel modules, namespaces, …) are blocked.", "The kernel does not support seccomp filters.")},
		{"no_hardlinks", "Hard links blocked (seccomp)", available && pr.Seccomp, "Seccomp denies link and linkat: an app cannot hard-link npme's files or another app's files into its folder."},
		{"no_new_privs", "No new privileges", pr.NoNewPrivs, need(pr.NoNewPrivs, "Set-user-ID programs cannot raise privileges.", "Run the container with --security-opt no-new-privileges.")},
		{"rlimits", "Resource limits", available, "Processes, open files and file size per app (limits in the app config)."},
		{"memory_guard", "Container memory guard", pr.CgroupV2 && pr.MemoryLimit, need(pr.CgroupV2 && pr.MemoryLimit,
			"The guard stops the app with the most memory before the container runs out.", "Needs cgroup v2 and a container memory limit (docker run --memory).")},
		{"apparmor", "AppArmor profile", apparmor, need(apparmor, "Profile "+pr.AppArmor+".", apparmorOff)},
	}
}

// ---- operations ----

func registerApps(h huma.API, d Deps) {
	const tag = "apps"
	read, deploy, write, del := authz.ScopeAppsRead, authz.ScopeAppsDeploy, authz.ScopeAppsWrite, authz.ScopeAppsDelete

	appOut := func(ctx context.Context, status int, id string, dryRun bool) (*appChangeOutput, error) {
		out := &appChangeOutput{Status: status}
		b, err := appView(ctx, d, id)
		if err != nil {
			return nil, err
		}
		out.Body.App, out.Body.DryRun = b, dryRun
		return out, nil
	}
	versionOut := func(ctx context.Context, status int, appID string, v apps.Version, dryRun bool) (*appVersionChangeOutput, error) {
		a, err := d.Apps.Resolve(ctx, appID)
		if err != nil && !errors.Is(err, apps.ErrNotFound) {
			return nil, appsError(ctx, d, err)
		}
		out := &appVersionChangeOutput{Status: status}
		out.Body.Version, out.Body.DryRun = appVersionResponse(v, a), dryRun
		return out, nil
	}

	Register(h, huma.Operation{
		OperationID: "list-apps", Method: http.MethodGet, Path: "/api/v1/apps",
		Summary: "List apps", Tags: []string{tag},
		Description: "Node.js and PHP apps with their state, live version, last deploy and resource use. API tokens only see apps they have an apps:read grant for.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*listAppsOutput, error) {
		if d.Apps == nil {
			return nil, appsDisabled(d)
		}
		p, _ := authz.FromContext(ctx)
		list, err := d.Apps.List(ctx)
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		hl, err := listHosts(ctx, d)
		if err != nil {
			return nil, err
		}
		out := &listAppsOutput{}
		out.Body.Apps = make([]appBody, 0, len(list))
		for _, v := range list {
			if p.Can(read, authz.KindApp, v.ID) {
				out.Body.Apps = append(out.Body.Apps, appResponse(p, v, hl))
			}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-app", Method: http.MethodGet, Path: "/api/v1/apps/{id}",
		Summary: "Get an app", Tags: []string{tag},
	}, OpMeta{Scope: read}, func(ctx context.Context, in *appRefInput) (*getAppOutput, error) {
		a, err := appFor(ctx, d, in.ID, read)
		if err != nil {
			return nil, err
		}
		out := &getAppOutput{}
		if out.Body.App, err = appView(ctx, d, a.ID); err != nil {
			return nil, err
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-app-workflow", Method: http.MethodGet, Path: "/api/v1/apps/{id}/workflow",
		Summary: "Get a GitHub Actions workflow for an app", Tags: []string{tag},
		Description: "A ready workflow file that packs the app folder of the repository (without .git and node_modules), " +
			"uploads it to https://<domain>/api/deploy of host_id and waits for the deploy; npme installs and builds in the app sandbox. " +
			"host_id must be a host with Deploy endpoint and a certificate (else 422 invalid_input on host_id); " +
			"the token (preset deploy-app) goes into the secret NPME_DEPLOY_TOKEN.",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *appWorkflowInput) (*siteWorkflowOutput, error) {
		a, err := appFor(ctx, d, in.ID, read)
		if err != nil {
			return nil, err
		}
		wi := sites.AppWorkflowInput{Branch: in.Branch, AppDir: in.AppDir, AppID: a.ID, AppName: a.Name}
		if wi.DeployURL, err = deployURLOf(ctx, d, in.HostID); err != nil {
			return nil, err
		}
		wf, err := sites.GenerateAppWorkflow(wi)
		var verr *hosts.ValidationError
		if errors.As(err, &verr) {
			hint := "Fix the field named in the detail and send the request again."
			if verr.Field == "host_id" {
				hint = deployHostHint + " and pass its ID as host_id."
			}
			return nil, Err(http.StatusUnprocessableEntity, "invalid_input", verr.Error(), hint)
		}
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		out := &siteWorkflowOutput{}
		out.Body.Filename, out.Body.YAML, out.Body.Steps = wf.Filename, wf.YAML, append([]string{}, wf.Steps...)
		out.Body.Secrets = make([]workflowSecretBody, 0, len(wf.Secrets))
		for _, s := range wf.Secrets {
			out.Body.Secrets = append(out.Body.Secrets, workflowSecretBody{Name: s.Name, Description: s.Description})
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-app", Method: http.MethodPost, Path: "/api/v1/apps",
		Summary: "Create an app", Tags: []string{tag}, DefaultStatus: http.StatusCreated,
		Description: "Creates an app with its own user (409 name_taken when the name is used). The runtime version must be installed " +
			"(422 runtime_not_installed; install-runtime). Upload a version with upload-app-version or an upload URL: the app starts with " +
			"its first live version. Serve it with a host of kind app (create-host). Needs apps:write on all apps.",
	}, OpMeta{Scope: write}, func(ctx context.Context, in *createAppInput) (*appChangeOutput, error) {
		if err := allApps(ctx, d, write); err != nil {
			return nil, err
		}
		kind := apps.RuntimeKind(in.Body.Runtime.Kind)
		cfg, err := in.Body.Config.config(kind)
		if err != nil {
			return nil, err
		}
		a, err := d.Apps.Create(ctx, appActor(ctx, in.ip), apps.AppInput{
			Name: in.Body.Name, Runtime: kind, RuntimeVersion: in.Body.Runtime.Version, Config: cfg,
		}, in.DryRun)
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		if in.DryRun {
			p, _ := authz.FromContext(ctx)
			out := &appChangeOutput{Status: http.StatusCreated}
			out.Body.App, out.Body.DryRun = appResponse(p, apps.AppView{App: a}, nil), true
			return out, nil
		}
		return appOut(ctx, http.StatusCreated, a.ID, false)
	})

	Register(h, huma.Operation{
		OperationID: "update-app", Method: http.MethodPut, Path: "/api/v1/apps/{id}",
		Summary: "Update an app", Tags: []string{tag},
		Description: "Replaces name, runtime and config (omitted config fields get their defaults). Health check, timeouts and restart " +
			"policy apply at once; a changed start command, runtime or limit applies with the next restart (restart_required).",
	}, OpMeta{Scope: write}, func(ctx context.Context, in *updateAppInput) (*updateAppOutput, error) {
		a, err := appFor(ctx, d, in.ID, write)
		if err != nil {
			return nil, err
		}
		kind := apps.RuntimeKind(in.Body.Runtime.Kind)
		cfg, err := in.Body.Config.config(kind)
		if err != nil {
			return nil, err
		}
		ain := apps.AppInput{Name: in.Body.Name, Runtime: kind, RuntimeVersion: in.Body.Runtime.Version, Config: cfg}
		var updated apps.App
		var diff string
		if in.DryRun {
			updated, diff, err = d.Apps.PlanUpdate(ctx, appActor(ctx, in.ip), a.ID, ain)
		} else {
			updated, err = d.Apps.Update(ctx, appActor(ctx, in.ip), a.ID, ain, false)
		}
		var testErr *nginx.TestError
		switch {
		case errors.As(err, &testErr):
			return nil, nginxConfigInvalid(ctx, testErr.Output,
				"nginx rejected the configuration with this change. Check the PHP document root and the snippets of the app's hosts.")
		case errors.Is(err, proxy.ErrActivateFailed):
			return nil, nginxReloadFailed() // the change is stored
		case err != nil:
			return nil, appsError(ctx, d, err)
		}
		v, err := d.Apps.Get(ctx, a.ID)
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		v.App = updated
		hl, err := listHosts(ctx, d)
		if err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
		out := &updateAppOutput{}
		restart := v.RestartRequired
		if in.DryRun { // nothing changed: predict what the change would need
			restart = restart || (v.State.PID != 0 && apps.NeedsRestart(a, updated))
		}
		out.Body.App, out.Body.RestartRequired, out.Body.Diff, out.Body.DryRun = appResponse(p, v, hl), restart, diff, in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-app", Method: http.MethodDelete, Path: "/api/v1/apps/{id}",
		Summary: "Delete an app", Tags: []string{tag},
		Description: "Stops the app and deletes it with all versions, files, logs and its data folder. A host that serves the app " +
			"gives 409 in_use; a running upload, build or deploy gives 409 app_busy.",
	}, OpMeta{Scope: del}, func(ctx context.Context, in *appMutateInput) (*appChangeOutput, error) {
		a, err := appFor(ctx, d, in.ID, del)
		if err != nil {
			return nil, err
		}
		out, err := appOut(ctx, http.StatusOK, a.ID, in.DryRun)
		if err != nil {
			return nil, err
		}
		if _, err := d.Apps.Delete(ctx, appActor(ctx, in.ip), a.ID, in.DryRun); err != nil {
			return nil, appsError(ctx, d, err)
		}
		return out, nil
	})

	lifecycle := []struct {
		op, verb, summary, desc string
		run                     func(context.Context, apps.Actor, string, bool) (apps.AppView, error)
	}{
		{"start-app", "start", "Start an app", "Sets the desired state running and starts the live version (also after a crash loop or a memory guard stop).", nil},
		{"stop-app", "stop", "Stop an app", "Sets the desired state stopped and stops the app (SIGTERM, SIGKILL after stop_timeout_seconds). nginx answers 503 for its hosts.", nil},
		{"restart-app", "restart", "Restart an app", "Restarts the live version without downtime while the app runs (a new instance takes over once healthy) and applies a changed " +
			"start command, environment and limits. Progress is in deploy of get-app.", nil},
	}
	if d.Apps != nil {
		lifecycle[0].run, lifecycle[1].run, lifecycle[2].run = d.Apps.Start, d.Apps.Stop, d.Apps.Restart
	}
	for _, lc := range lifecycle {
		Register(h, huma.Operation{
			OperationID: lc.op, Method: http.MethodPost, Path: "/api/v1/apps/{id}/" + lc.verb,
			Summary: lc.summary, Tags: []string{tag}, DefaultStatus: http.StatusAccepted,
			Description: lc.desc + " Answers 202 at once; the state changes in the background.",
		}, OpMeta{Scope: write}, func(ctx context.Context, in *appMutateInput) (*appChangeOutput, error) {
			a, err := appFor(ctx, d, in.ID, write)
			if err != nil {
				return nil, err
			}
			if _, err := lc.run(ctx, appActor(ctx, in.ip), a.ID, in.DryRun); err != nil {
				return nil, appsError(ctx, d, err)
			}
			return appOut(ctx, http.StatusAccepted, a.ID, in.DryRun)
		})
	}

	Register(h, huma.Operation{
		OperationID: "get-app-logs", Method: http.MethodGet, Path: "/api/v1/apps/{id}/logs",
		Summary: "Get the log of an app", Tags: []string{tag},
		Description: "The newest output lines (stdout and stderr) of the app's instances and npme's notes about it, from the last 2000 lines in memory.",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *appLogsInput) (*appLogsOutput, error) {
		a, err := appFor(ctx, d, in.ID, read)
		if err != nil {
			return nil, err
		}
		var since time.Time
		if in.Since != "" {
			if since, err = time.Parse(time.RFC3339Nano, in.Since); err != nil {
				return nil, Err(http.StatusUnprocessableEntity, "invalid_input", "since must be a time in RFC 3339 format.",
					"Send a time like 2026-12-17T10:00:00Z.")
			}
		}
		lines := in.Lines
		if lines == 0 {
			lines = 200
		}
		out := &appLogsOutput{}
		out.Body.Lines = []appLogLineBody{}
		for _, l := range d.Apps.Logs().Tail(a.ID, min(lines, maxAppLogLines), in.Stream, since) {
			out.Body.Lines = append(out.Body.Lines, appLogLineBody(l))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "stream-app-logs", Method: http.MethodGet, Path: "/api/v1/apps/{id}/logs/stream",
		Summary: "Stream the log of an app", Tags: []string{tag},
		Description: "Server-sent events with every new output line of the app. The stream starts with \"retry: 5000\". Each line is an " +
			"event \"line\" whose data is a line object as in get-app-logs. Every 15 seconds the server sends the comment \": ping\" and, " +
			"when lines were dropped because the client read too slowly (256 lines buffered), an event \"dropped\" with data {\"count\":n}. " +
			"The stream ends after 10 minutes (EventSource reconnects) and when the app is deleted. At most 8 streams run at the same " +
			"time, at most 3 per user or root token (429 too_many_live_streams). Every 15 seconds the server checks the credentials again.",
		Responses: map[string]*huma.Response{"200": {
			Description: "Event stream",
			Content:     map[string]*huma.MediaType{"text/event-stream": {Schema: &huma.Schema{Type: "string"}}},
		}},
	}, OpMeta{Scope: read}, func(ctx context.Context, in *appRefInput) (*huma.StreamResponse, error) {
		a, err := appFor(ctx, d, in.ID, read)
		if err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
		logs := d.Apps.Logs()
		c, cancel, err := logs.Subscribe(a.ID, streamKey(p))
		switch {
		case errors.Is(err, apps.ErrTooManyStreams):
			return nil, Err(http.StatusTooManyRequests, "too_many_live_streams",
				"Too many live log streams are open: at most 8 in total and 3 per user or root token.",
				"Close a log view in another tab or wait until a stream ends, then try again.")
		case errors.Is(err, apps.ErrLogsClosed):
			return nil, shuttingDown()
		case err != nil:
			d.Log.Error("subscribe to an app log", "error", err)
			return nil, internalError()
		}
		return &huma.StreamResponse{Body: func(hctx huma.Context) {
			defer cancel()
			_, w := humago.Unwrap(hctx)
			streamSSE(hctx.Context(), w, c, liveRecheck(hctx, d),
				func() int64 { return int64(logs.TakeDropped(a.ID, c)) },
				func(l apps.Line) (string, bool) {
					b, err := json.Marshal(appLogLineBody(l))
					return "event: line\ndata: " + string(b) + "\n\n", err == nil
				})
		}}, nil
	})

	Register(h, huma.Operation{
		OperationID: "put-app-env", Method: http.MethodPut, Path: "/api/v1/apps/{id}/env",
		Summary: "Set the environment of an app", Tags: []string{tag},
		Description: "Replaces all environment variables (at most 100, values up to 32 KiB, 256 KiB in total). Secret values are " +
			"write-only: omit value of a secret to keep its stored value. The app gets the new environment with its next restart " +
			"(restart_required; restart-app applies it without downtime).",
	}, OpMeta{Scope: write}, func(ctx context.Context, in *putAppEnvInput) (*putAppEnvOutput, error) {
		a, err := appFor(ctx, d, in.ID, write)
		if err != nil {
			return nil, err
		}
		vars := make([]apps.EnvInput, 0, len(in.Body.Vars))
		for _, v := range in.Body.Vars {
			vars = append(vars, apps.EnvInput{Name: v.Name, Value: v.Value, Secret: v.Secret, Preview: v.Preview})
		}
		env, err := d.Apps.PutEnv(ctx, appActor(ctx, in.ip), a.ID, vars, in.DryRun)
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		view, err := d.Apps.Get(ctx, a.ID)
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		out := &putAppEnvOutput{}
		out.Body.Vars = make([]appEnvVarBody, 0, len(env))
		for _, e := range env {
			out.Body.Vars = append(out.Body.Vars, appEnvVarBody{Name: e.Name, Value: e.Value, Secret: e.Secret, Preview: e.Preview})
		}
		out.Body.RestartRequired = view.RestartRequired || (in.DryRun && view.State.PID != 0)
		out.Body.DryRun = in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-app-versions", Method: http.MethodGet, Path: "/api/v1/apps/{id}/versions",
		Summary: "List the versions of an app", Tags: []string{tag},
	}, OpMeta{Scope: read}, func(ctx context.Context, in *appRefInput) (*listAppVersionsOutput, error) {
		a, err := appFor(ctx, d, in.ID, read)
		if err != nil {
			return nil, err
		}
		vs, err := d.Apps.Versions(ctx, a.ID)
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		out := &listAppVersionsOutput{}
		out.Body.Versions = make([]appVersionBody, 0, len(vs))
		for _, v := range vs {
			vb := appVersionResponse(v, a)
			if dp, ok := d.Apps.DeployOf(a.ID, v.ID); ok {
				b := appDeployResponse(dp)
				vb.Deploy = &b
			}
			out.Body.Versions = append(out.Body.Versions, vb)
		}
		return out, nil
	})

	uploadBody := &huma.RequestBody{
		Required: true,
		Content: map[string]*huma.MediaType{
			"application/octet-stream": {Schema: &huma.Schema{Type: "string", Format: "binary"}},
		},
	}

	Register(h, huma.Operation{
		OperationID: "upload-app-version", Method: http.MethodPost, Path: "/api/v1/apps/{id}/versions",
		Summary: "Upload a version of an app", Tags: []string{tag}, DefaultStatus: http.StatusCreated,
		Description: "The body is a .zip, .tar.gz or .tar (at most 256 MiB) of the app folder; a Node.js app needs package.json at the top " +
			"(or in its only folder). Symlinks must stay inside the archive (422 app_archive_invalid). With a build command the version is " +
			"built in the background (status building). With activate it goes live once ready, without downtime while the app runs; deploy " +
			"of get-app shows the progress. One operation per app at a time (409 app_busy).",
		RequestBody: uploadBody,
		Responses:   waitResponses(h),
	}, OpMeta{Scope: deploy}, func(ctx context.Context, in *uploadAppVersionInput) (*appUploadOutput, error) {
		a, err := appFor(ctx, d, in.ID, deploy)
		if err != nil {
			return nil, err
		}
		v, err := uploadAppVersion(ctx, d, appActor(ctx, in.ip), a.ID, in.body, in.w,
			apps.DeployOptions{Source: uploadSource(in.Source), Label: in.Label, Activate: in.Activate, DryRun: in.DryRun})
		if err != nil {
			return nil, err
		}
		status, body, err := appUploadAnswer(ctx, d, in.w, a, v, in.DryRun, in.Wait)
		if err != nil {
			if fp := (*deployFailedProblem)(nil); errors.As(err, &fp) {
				return nil, fp
			}
			return nil, appsError(ctx, d, err)
		}
		return &appUploadOutput{Status: status, Body: body}, nil
	})

	Register(h, huma.Operation{
		OperationID: "upload-app-version-with-url", Method: http.MethodPost, Path: AppUploadsPath,
		Summary: "Upload an app version with a one-time upload URL", Tags: []string{tag}, DefaultStatus: http.StatusCreated,
		Description: "Needs no credentials besides the token of the URL (create-app-upload-url) and the header X-NPME-Request: 1. " +
			"The upload runs as the creator of the URL. A used, expired or unknown URL, one of a site, or one whose API token was revoked " +
			"answers 410 upload_url_invalid. The body is the same archive as for upload-app-version.",
		RequestBody: uploadBody,
	}, OpMeta{Public: true}, func(ctx context.Context, in *uploadWithURLInput) (*appUploadOutput, error) {
		if d.Apps == nil || d.Sites == nil {
			return nil, appsDisabled(d)
		}
		g, err := peekUploadGrant(ctx, d, in.Token, func(g sites.UploadGrant) bool { return g.AppID != "" })
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		a, err := d.Apps.Resolve(ctx, g.AppID)
		if errors.Is(err, apps.ErrNotFound) {
			return nil, appsError(ctx, d, sites.ErrUploadURLInvalid) // the app was deleted
		} else if err != nil {
			return nil, appsError(ctx, d, err)
		}
		v, err := uploadAppVersion(ctx, d, apps.Actor{Principal: g.Principal, IP: in.ip}, g.AppID, in.body, in.w,
			apps.DeployOptions{Source: sites.SourceUploadURL, Label: g.Label, Activate: g.Activate, DryRun: in.DryRun,
				BeforeRead: takeUploadURL(ctx, d, in.Token, in.DryRun)})
		if err != nil {
			return nil, err
		}
		status, body, err := appUploadAnswer(ctx, d, in.w, a, v, in.DryRun, false)
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		return &appUploadOutput{Status: status, Body: body}, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-app-upload-url", Method: http.MethodPost, Path: "/api/v1/apps/{id}/upload-urls",
		Summary: "Create a one-time upload URL for an app", Tags: []string{tag}, DefaultStatus: http.StatusCreated,
		Description: "Returns a URL that accepts one archive upload for this app within 15 minutes, without other credentials, " +
			"and a curl command for it. At most 100 URLs (sites and apps) can be open (429 rate_limited). URLs are lost when npme restarts.",
	}, OpMeta{Scope: deploy}, func(ctx context.Context, in *createUploadURLInput) (*uploadURLOutput, error) {
		a, err := appFor(ctx, d, in.ID, deploy)
		if err != nil {
			return nil, err
		}
		if err := appsReady(d); err != nil {
			return nil, err
		}
		if err := sites.ValidateLabel(in.Body.Label); err != nil {
			return nil, appsError(ctx, d, err)
		}
		p, _ := authz.FromContext(ctx)
		activate := in.Body.Activate == nil || *in.Body.Activate
		out := &uploadURLOutput{Status: http.StatusCreated}
		out.Body.ExpiresAt, out.Body.MaxBytes, out.Body.DryRun = d.Now().Add(sites.UploadURLTTL).UTC(), sites.MaxUploadBytes, in.DryRun
		if !in.DryRun {
			secret, err := d.Sites.Uploads().Create(sites.UploadGrant{
				AppID: a.ID, Principal: p, SessionID: sessionIDFrom(ctx), OAuth: viaOAuth(ctx),
				Activate: activate, Label: in.Body.Label, ExpiresAt: out.Body.ExpiresAt,
			})
			if err != nil {
				return nil, appsError(ctx, d, err)
			}
			base := BaseURL(ctx)
			out.Body.URL = base + AppUploadsPath + "?token=" + url.QueryEscape(secret)
			out.Body.Curl = "curl --fail-with-body -H 'X-NPME-Request: 1' -H 'Content-Type: application/octet-stream' " +
				"--data-binary @app.tar.gz '" + out.Body.URL + "'"
			if base == "" {
				out.Body.Notes = append(out.Body.Notes, "Prefix the address of the admin UI.")
			}
		}
		out.Body.Notes = append(out.Body.Notes,
			"Upload the archive with the returned curl command (zip or tar.gz of the app folder, package.json at the top for Node.js, at most 256 MiB). Never send file contents through MCP.",
			"The URL works once and only until expires_at. Add &dry_run=true to check an archive without using it up.")
		if _, viaAdminHost := adminRequestFrom(ctx); !viaAdminHost {
			out.Body.Notes = append(out.Body.Notes,
				"Through the admin port 8081 the certificate is self-signed: add --insecure to curl, or use the address of the admin host.")
		}
		if !in.DryRun && d.Audit != nil {
			details := map[string]any{"expires_at": out.Body.ExpiresAt.UnixMilli(), "activate": activate, "label": in.Body.Label}
			if err := d.Audit.Record(context.WithoutCancel(ctx), p, in.ip, "app.upload_url_created", "app", a.ID, details); err != nil {
				d.Log.Error("writing audit entry failed", "action", "app.upload_url_created", "target", a.ID, "error", err)
			}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "build-app-version", Method: http.MethodPost, Path: "/api/v1/apps/{id}/versions/{version}/build",
		Summary: "Build an app version again", Tags: []string{tag}, DefaultStatus: http.StatusAccepted,
		Description: "Runs the app's build command again in the version's folder (not for the live version: 409 version_active). The build " +
			"is queued (503 build_busy when 20 builds wait or run); the version is building until it ends. get-app-build-log shows the output.",
	}, OpMeta{Scope: deploy}, func(ctx context.Context, in *appVersionInput) (*appVersionChangeOutput, error) {
		a, err := appFor(ctx, d, in.ID, deploy)
		if err != nil {
			return nil, err
		}
		v, err := d.Apps.Build(ctx, appActor(ctx, in.ip), a.ID, in.Version, in.DryRun)
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		return versionOut(ctx, http.StatusAccepted, a.ID, v, in.DryRun)
	})

	Register(h, huma.Operation{
		OperationID: "get-app-build-log", Method: http.MethodGet, Path: "/api/v1/apps/{id}/versions/{version}/build-log",
		Summary: "Get the build log of an app version", Tags: []string{tag},
	}, OpMeta{Scope: read}, func(ctx context.Context, in *buildLogInput) (*buildLogOutput, error) {
		a, err := appFor(ctx, d, in.ID, read)
		if err != nil {
			return nil, err
		}
		log, err := d.Apps.BuildLog(ctx, a.ID, in.Version)
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		out := &buildLogOutput{}
		out.Body.Log = log
		if in.Tail > 0 {
			out.Body.Log, out.Body.Truncated = tailLines(log, min(in.Tail, maxBuildLogLines))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "activate-app-version", Method: http.MethodPost, Path: "/api/v1/apps/{id}/versions/{version}/activate",
		Summary: "Make an app version live", Tags: []string{tag}, DefaultStatus: http.StatusAccepted,
		Description: "Switches the app to a ready version (by ID or number; 409 version_not_ready otherwise). While the app runs, a new " +
			"instance starts and nginx switches once it is healthy; a failed start leaves the live version as it is. deploy of get-app shows the progress.",
	}, OpMeta{Scope: deploy}, func(ctx context.Context, in *appVersionInput) (*appChangeOutput, error) {
		a, err := appFor(ctx, d, in.ID, deploy)
		if err != nil {
			return nil, err
		}
		if _, err := d.Apps.Activate(ctx, appActor(ctx, in.ip), a.ID, in.Version, in.DryRun); err != nil {
			return nil, appsError(ctx, d, err)
		}
		return appOut(ctx, http.StatusAccepted, a.ID, in.DryRun)
	})

	Register(h, huma.Operation{
		OperationID: "rollback-app", Method: http.MethodPost, Path: "/api/v1/apps/{id}/rollback",
		Summary: "Roll an app back to the previous version", Tags: []string{tag}, DefaultStatus: http.StatusAccepted,
		Description: "Makes the previous version live like activate-app-version (409 no_previous_version without one).",
	}, OpMeta{Scope: deploy}, func(ctx context.Context, in *appMutateInput) (*appChangeOutput, error) {
		a, err := appFor(ctx, d, in.ID, deploy)
		if err != nil {
			return nil, err
		}
		if _, err := d.Apps.Rollback(ctx, appActor(ctx, in.ip), a.ID, in.DryRun); err != nil {
			return nil, appsError(ctx, d, err)
		}
		return appOut(ctx, http.StatusAccepted, a.ID, in.DryRun)
	})

	Register(h, huma.Operation{
		OperationID: "delete-app-version", Method: http.MethodDelete, Path: "/api/v1/apps/{id}/versions/{version}",
		Summary: "Delete an app version", Tags: []string{tag},
		Description: "Deletes a version that is not live (409 version_active) and not being extracted or built. Deleting the previous " +
			"version leaves nothing to roll back to.",
	}, OpMeta{Scope: del}, func(ctx context.Context, in *appVersionInput) (*appVersionChangeOutput, error) {
		a, err := appFor(ctx, d, in.ID, del)
		if err != nil {
			return nil, err
		}
		v, err := d.Apps.DeleteVersion(ctx, appActor(ctx, in.ip), a.ID, in.Version, in.DryRun)
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		return versionOut(ctx, http.StatusOK, a.ID, v, in.DryRun)
	})

	Register(h, huma.Operation{
		OperationID: "get-app-resources", Method: http.MethodGet, Path: "/api/v1/apps/{id}/resources",
		Summary: "Get the memory and CPU use of an app", Tags: []string{tag},
		Description: "Memory (RSS of all processes of the app user and its preview users) and CPU history of the range, the last samples, the last sample of every preview and the container memory.",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *appResourcesInput) (*appResourcesOutput, error) {
		a, err := appFor(ctx, d, in.ID, read)
		if err != nil {
			return nil, err
		}
		rv, err := d.Apps.Resources(ctx, a.ID, in.Range)
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		out := &appResourcesOutput{}
		out.Body.Points = make([]appMetricPointBody, 0, len(rv.Points))
		for _, pt := range rv.Points {
			out.Body.Points = append(out.Body.Points, appMetricPointBody{Time: pt.Time, RSSAvg: pt.RSSAvg, RSSMax: pt.RSSMax, CPURatio: pt.CPURatioAvg, Processes: pt.ProcessesMax})
		}
		out.Body.Recent = make([]appSampleBody, 0, len(rv.Recent))
		for _, s := range rv.Recent {
			out.Body.Recent = append(out.Body.Recent, appSampleBody(s))
		}
		out.Body.Previews = make([]appPreviewSampleBody, 0, len(rv.Previews))
		for _, p := range rv.Previews {
			out.Body.Previews = append(out.Body.Previews, appPreviewSampleBody{Slug: p.Slug, Time: p.Time, RSS: p.RSS, CPURatio: p.CPURatio, Processes: p.Processes})
		}
		_, _, prot := d.Apps.Status()
		out.Body.Container = containerResponse(rv.Container, prot)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-apps-system", Method: http.MethodGet, Path: "/api/v1/system/apps",
		Summary: "Get the apps sandbox status", Tags: []string{"system"},
		Description: "Whether apps are enabled and can run (reason when not), the sandbox protections the kernel offers, the known limits, " +
			"the container memory and the port and user ID ranges of apps. Needs apps:read on all apps.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*appsSystemOutput, error) {
		if err := allApps(ctx, d, read); err != nil {
			return nil, err
		}
		available, reason, prot := d.Apps.Status()
		out := &appsSystemOutput{}
		b := &out.Body
		b.Enabled, b.Available, b.Reason = available || reason != "", available, reason
		b.RunAs.UID, b.RunAs.GID = os.Getuid(), os.Getgid()
		b.Protections = protections(available, prot)
		b.Limits = append([]string{}, knownLimits...)
		b.Container = containerResponse(d.Apps.Container(), prot)
		b.PortRange = rangeBody{First: apps.PortFirst, Last: apps.PortLast}
		b.UIDRange = rangeBody{First: apps.UIDBase + 1, Last: apps.UIDBase + 9999}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-apps-settings", Method: http.MethodGet, Path: "/api/v1/settings/apps",
		Summary: "Get the apps settings", Tags: []string{"settings"},
		Description: "The container memory guard and the build timeout. Needs apps:read on all apps.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*appsSettingsOutput, error) {
		if err := allApps(ctx, d, read); err != nil {
			return nil, err
		}
		st, err := d.Apps.Settings(ctx)
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		return &appsSettingsOutput{Body: appsSettingsBody(st)}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-apps-settings", Method: http.MethodPut, Path: "/api/v1/settings/apps",
		Summary: "Change the apps settings", Tags: []string{"settings"},
		Description: "Replaces the settings: the guard stops the app with the most memory when the container reaches guard_percent " +
			"of its memory limit; builds fail after build_timeout_minutes. Recorded in the audit log as settings.apps_updated.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateAppsSettingsInput) (*updateAppsSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		if d.Apps == nil {
			return nil, appsDisabled(d)
		}
		st, err := d.Apps.UpdateSettings(ctx, appActor(ctx, in.ip), apps.Settings(in.Body), in.DryRun)
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		out := &updateAppsSettingsOutput{}
		out.Body.appsSettingsBody, out.Body.DryRun = appsSettingsBody(st), in.DryRun
		return out, nil
	})

	registerRuntimes(h, d)
}

// tailLines returns the last n lines of s and whether lines were left out.
func tailLines(s string, n int) (string, bool) {
	trimmed := strings.TrimSuffix(s, "\n")
	if trimmed == "" {
		return s, false
	}
	lines := strings.Split(trimmed, "\n")
	if len(lines) <= n {
		return s, false
	}
	out := strings.Join(lines[len(lines)-n:], "\n")
	if strings.HasSuffix(s, "\n") {
		out += "\n"
	}
	return out, true
}
