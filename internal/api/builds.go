package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/builds"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/gitsrc"
)

// ---- bodies ----

type buildCommitBody struct {
	SHA     string    `json:"sha" doc:"Full commit SHA; empty before the fetch of a queued build"`
	Subject string    `json:"subject" doc:"First line of the commit message"`
	Author  string    `json:"author"`
	Time    time.Time `json:"time,omitzero" doc:"Commit time"`
}

func commitResponse(c gitsrc.CommitInfo) buildCommitBody {
	return buildCommitBody{SHA: c.SHA, Subject: c.Subject, Author: c.Author, Time: c.Time}
}

type buildTargetBody struct {
	Kind string `json:"kind" doc:"site or app"`
	ID   string `json:"id"`
	Name string `json:"name" doc:"Empty when the target no longer exists"`
}

type buildBody struct {
	ID            string              `json:"id" doc:"Empty in a dry run"`
	Number        int                 `json:"number" doc:"1, 2, … per source; 0 in a dry run"`
	SourceID      string              `json:"source_id"`
	Target        buildTargetBody     `json:"target"`
	Branch        string              `json:"branch"`
	PreviewSlug   string              `json:"preview_slug" doc:"Slug of the preview; empty for a production build"`
	Commit        buildCommitBody     `json:"commit"`
	Trigger       string              `json:"trigger" doc:"poll, webhook, manual or restart"`
	Status        string              `json:"status" doc:"queued, running, succeeded, failed, cancelled or superseded"`
	Stage         string              `json:"stage" doc:"queued, fetch, prepare, runtime, install, build, package, deploy or done; for a failed build the stage it failed at"`
	Error         string              `json:"error"`
	Plan          orNull[builds.Plan] `json:"plan" doc:"The effective build plan; null before detection"`
	VersionID     string              `json:"version_id" doc:"The site or app version the build deployed"`
	LogBytes      int64               `json:"log_bytes"`
	CreatedBy     string              `json:"created_by" doc:"Who triggered it: a user or token label, poll or webhook"`
	QueuedAt      time.Time           `json:"queued_at,omitzero"`
	StartedAt     time.Time           `json:"started_at,omitzero"`
	FinishedAt    time.Time           `json:"finished_at,omitzero"`
	QueuePosition int                 `json:"queue_position,omitempty" doc:"Queued builds only: 1 runs next (production builds before preview builds)"`
}

// buildResolver turns builds into bodies within one request: target names and queue positions are looked up once.
type buildResolver struct {
	ctx   context.Context
	d     Deps
	names map[string]string // "<kind>:<id>" → name
	queue map[string]int    // build ID → position; nil until a queued build needs it
}

func newBuildResolver(ctx context.Context, d Deps) *buildResolver {
	return &buildResolver{ctx: ctx, d: d, names: map[string]string{}}
}

func (r *buildResolver) name(kind builds.TargetKind, id string) string {
	key := string(kind) + ":" + id
	if n, ok := r.names[key]; ok {
		return n
	}
	n := ""
	switch kind {
	case builds.TargetSite:
		if r.d.Sites != nil {
			if s, err := r.d.Sites.Resolve(r.ctx, id); err == nil {
				n = s.Name
			}
		}
	case builds.TargetApp:
		if r.d.Apps != nil {
			if a, err := r.d.Apps.Resolve(r.ctx, id); err == nil {
				n = a.Name
			}
		}
	}
	r.names[key] = n
	return n
}

// position is the place of a queued build in the worker's order: production builds first, then preview builds,
// each oldest first.
func (r *buildResolver) position(id string) int {
	if r.queue == nil {
		r.queue = map[string]int{}
		if r.d.Builds != nil {
			q, _, err := r.d.Builds.Builds(r.ctx, builds.BuildFilter{Status: builds.StatusQueued, Limit: 200})
			if err == nil {
				slices.SortFunc(q, func(a, b builds.Build) int {
					pa, pb := a.PreviewSlug != "", b.PreviewSlug != ""
					if pa != pb {
						if pa {
							return 1
						}
						return -1
					}
					return cmp.Or(a.QueuedAt.Compare(b.QueuedAt), cmp.Compare(a.ID, b.ID))
				})
				for i, b := range q {
					r.queue[b.ID] = i + 1
				}
			}
		}
	}
	return r.queue[id]
}

func (r *buildResolver) body(b builds.Build) buildBody {
	out := buildBody{
		ID: b.ID, Number: b.Number, SourceID: b.SourceID,
		Target: buildTargetBody{Kind: string(b.TargetKind), ID: b.TargetID, Name: r.name(b.TargetKind, b.TargetID)},
		Branch: b.Branch, PreviewSlug: b.PreviewSlug, Commit: commitResponse(b.Commit), Trigger: b.Trigger,
		Status: string(b.Status), Stage: string(b.Stage), Error: b.Error, VersionID: b.VersionID, LogBytes: b.LogBytes,
		CreatedBy: b.CreatedBy, QueuedAt: b.QueuedAt, StartedAt: b.StartedAt, FinishedAt: b.FinishedAt,
	}
	if b.Plan != nil {
		p := *b.Plan
		out.Plan = orNull[builds.Plan]{&p}
	}
	if b.Status == builds.StatusQueued && b.ID != "" {
		out.QueuePosition = r.position(b.ID)
	}
	return out
}

// buildFor returns the build with this ID when the caller has level a on its target (404 build_not_found when it
// cannot see the target).
func buildFor(ctx context.Context, d Deps, id string, a targetAccess) (builds.Build, error) {
	if d.Builds == nil {
		return builds.Build{}, noBuilds()
	}
	b, err := d.Builds.Build(ctx, id)
	if err != nil {
		return builds.Build{}, buildsError(ctx, d, err, "")
	}
	if err := checkTarget(ctx, b.TargetKind, b.TargetID, a, buildNotFound()); err != nil {
		return builds.Build{}, err
	}
	return b, nil
}

// BuildSettingsFields are the build settings a client writes (exported: huma merges only exported embedded types).
type BuildSettingsFields struct {
	TimeoutMinutes int `json:"timeout_minutes" minimum:"1" maximum:"180" doc:"A build that runs longer is cancelled, 1–180. Default 30."`
	WorkspaceMaxMB int `json:"workspace_max_mb" minimum:"512" maximum:"65536" doc:"Disk a build may use for the checkout, dependencies and output in MiB, 512–65536. Default 4096."`
	CacheMaxMB     int `json:"cache_max_mb" minimum:"0" maximum:"65536" doc:"Dependency cache per source in MiB, 0–65536 (0 = no cache); above it the cache is emptied after the build. Default 2048."`
	RepoMaxMB      int `json:"repo_max_mb" minimum:"64" maximum:"16384" doc:"Largest repository clone in MiB, 64–16384. Default 1024."`
}

// BuildSettingsBody is the answer of get-build-settings.
type BuildSettingsBody struct {
	BuildSettingsFields
	SandboxAvailable bool   `json:"sandbox_available" doc:"The app sandbox can run builds (apps mode on and available)"`
	Reason           string `json:"reason" doc:"Why builds that run install or build commands cannot run; empty when they can"`
}

func buildSettingsResponse(d Deps, st builds.Settings) BuildSettingsBody {
	b := BuildSettingsBody{BuildSettingsFields: BuildSettingsFields(st)}
	if d.Apps != nil {
		b.SandboxAvailable, b.Reason, _ = d.Apps.Status()
	}
	if !b.SandboxAvailable && b.Reason == "" {
		b.Reason = "Apps mode is off: builds that run install or build commands need it. " + appsOffHint
	}
	if b.SandboxAvailable {
		b.Reason = ""
	}
	return b
}

// ---- inputs and outputs ----

type buildIDInput struct {
	ID string `path:"id" doc:"Build ID"`
}

type buildMutateInput struct {
	clientInfo
	ID     string `path:"id" doc:"Build ID"`
	DryRun bool   `query:"dry_run" doc:"Check the change without making it"`
}

type listBuildsInput struct {
	SourceID   string `query:"source_id" doc:"Only builds of this git source"`
	TargetKind string `query:"target_kind" enum:"site,app" doc:"Only builds of sites or of apps"`
	TargetID   string `query:"target_id" doc:"Only builds of this site or app (ID or name; needs target_kind)"`
	Status     string `query:"status" enum:"queued,running,succeeded,failed,cancelled,superseded"`
	Limit      int    `query:"limit" minimum:"1" maximum:"200" default:"50"`
	Cursor     string `query:"cursor" doc:"next_cursor of the previous page"`
}

type listBuildsOutput struct {
	Body struct {
		Builds     []buildBody `json:"builds" doc:"Newest first"`
		NextCursor string      `json:"next_cursor" doc:"Cursor of the next page; empty on the last page"`
	}
}

type getBuildOutput struct {
	Body struct {
		Build buildBody `json:"build"`
	}
}

type getBuildLogInput struct {
	ID   string `path:"id" doc:"Build ID"`
	Tail int    `query:"tail" minimum:"1" maximum:"5000" doc:"Only the last lines; default all (the log is cut at 5 MiB)"`
}

type buildLogLineBody struct {
	Time   time.Time `json:"time"`
	Stage  string    `json:"stage"`
	Stream string    `json:"stream" doc:"out (the merged output of the build commands) or npme (npme's own notes)"`
	Text   string    `json:"text"`
}

type buildSettingsOutput struct {
	Body BuildSettingsBody
}

type updateBuildSettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the settings without saving them"`
	Body   BuildSettingsFields
}

type updateBuildSettingsOutput struct {
	Body struct {
		BuildSettingsBody
		DryRun bool `json:"dry_run"`
	}
}

// ---- operations ----

func registerBuilds(h huma.API, d Deps) {
	const tag = "builds"

	Register(h, huma.Operation{
		OperationID: "list-builds", Method: http.MethodGet, Path: "/api/v1/builds",
		Summary: "List git builds", Tags: []string{tag},
		Description: "Git builds newest first, of the sites and apps the caller has sites:read or apps:read on. Page with cursor = next_cursor.",
	}, OpMeta{}, func(ctx context.Context, in *listBuildsInput) (*listBuildsOutput, error) {
		out := &listBuildsOutput{}
		out.Body.Builds = []buildBody{}
		if d.Builds == nil {
			return out, nil
		}
		p, _ := authz.FromContext(ctx)
		f := builds.BuildFilter{SourceID: in.SourceID, TargetKind: builds.TargetKind(in.TargetKind), Status: builds.Status(in.Status),
			Limit: cmp.Or(in.Limit, 50), Cursor: in.Cursor}
		checked := false // the filter only matches builds the caller may read
		if in.SourceID != "" {
			v, err := sourceFor(ctx, d, in.SourceID, accessRead)
			if err != nil {
				return nil, err
			}
			f.SourceID, checked = v.ID, true
		}
		if in.TargetID != "" {
			switch builds.TargetKind(in.TargetKind) {
			case builds.TargetSite:
				if d.Sites == nil {
					return nil, siteNotFound()
				}
				s, err := siteFor(ctx, d, in.TargetID, authz.ScopeSitesRead)
				if err != nil {
					return nil, err
				}
				f.TargetID = s.ID
			case builds.TargetApp:
				a, err := appFor(ctx, d, in.TargetID, authz.ScopeAppsRead)
				if err != nil {
					return nil, err
				}
				f.TargetID = a.ID
			default:
				return nil, Err(http.StatusUnprocessableEntity, "invalid_input", "target_kind: is required with target_id",
					"Send target_kind site or app with target_id.")
			}
			checked = true
		}
		allSites, allApps := p.Can(authz.ScopeSitesRead, authz.KindSite, "*"), p.Can(authz.ScopeAppsRead, authz.KindApp, "*")
		switch f.TargetKind {
		case builds.TargetSite:
			checked = checked || allSites
		case builds.TargetApp:
			checked = checked || allApps
		default:
			checked = checked || (allSites && allApps)
		}
		r := newBuildResolver(ctx, d)
		for {
			page, next, err := d.Builds.Builds(ctx, f)
			if err != nil {
				return nil, buildsError(ctx, d, err, "")
			}
			for _, b := range page {
				scope, rk := targetScope(b.TargetKind, accessRead)
				if !checked && !p.Can(scope, rk, b.TargetID) {
					continue
				}
				out.Body.Builds = append(out.Body.Builds, r.body(b))
				if len(out.Body.Builds) == f.Limit {
					// More may follow: a full page always has a cursor (as the service's pages).
					out.Body.NextCursor = b.ID
					return out, nil
				}
			}
			if next == "" {
				return out, nil
			}
			f.Cursor = next
		}
	})

	Register(h, huma.Operation{
		OperationID: "get-build", Method: http.MethodGet, Path: "/api/v1/builds/{id}",
		Summary: "Get a git build", Tags: []string{tag},
		Description: "Status, stage, commit, plan and the deployed version of a build. Needs sites:read or apps:read on its target.",
	}, OpMeta{}, func(ctx context.Context, in *buildIDInput) (*getBuildOutput, error) {
		b, err := buildFor(ctx, d, in.ID, accessRead)
		if err != nil {
			return nil, err
		}
		out := &getBuildOutput{}
		out.Body.Build = newBuildResolver(ctx, d).body(b)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-build-log", Method: http.MethodGet, Path: "/api/v1/builds/{id}/log",
		Summary: "Get the log of a git build", Tags: []string{tag},
		Description: "The build log: one line per output line, \"<time> <stage> <out|npme> <text>\"; secrets are replaced by ***. " +
			"Empty while the build is queued. Needs sites:read or apps:read on its target.",
	}, OpMeta{}, func(ctx context.Context, in *getBuildLogInput) (*buildLogOutput, error) {
		b, err := buildFor(ctx, d, in.ID, accessRead)
		if err != nil {
			return nil, err
		}
		out := &buildLogOutput{}
		if d.BuildLogs == nil {
			return out, nil
		}
		text, truncated, err := d.BuildLogs.Tail(b.ID, min(in.Tail, maxBuildLogLines))
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			d.Log.Error("reading a build log", "build", b.ID, "error", err)
			return nil, internalError()
		default:
			out.Body.Log, out.Body.Truncated = text, truncated
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "stream-build-log", Method: http.MethodGet, Path: "/api/v1/builds/{id}/log/stream",
		Summary: "Stream the log of a git build", Tags: []string{tag},
		Description: "Server-sent events: the stream starts with \"retry: 5000\", then the newest 1000 lines, then every new line live. " +
			"Each line is an event \"line\" with data {time, stage, stream, text}; a stage change is an event \"stage\" with data " +
			"{\"stage\":…}; the end of the build is an event \"done\" with data {\"status\":…}, then the stream closes (also at once " +
			"for a finished build). Every 15 seconds the server sends \": ping\" and checks the credentials again; lines dropped " +
			"because the client read too slowly (256 buffered) are counted in an event \"dropped\" with data {\"count\":n}. The " +
			"stream ends after 10 minutes. At most 8 streams run at the same time, at most 3 per user or token (429 " +
			"too_many_live_streams). 404 not_found while the build has no log yet. Needs sites:read or apps:read on its target.",
		Responses: map[string]*huma.Response{"200": {
			Description: "Event stream",
			Content:     map[string]*huma.MediaType{"text/event-stream": {Schema: &huma.Schema{Type: "string"}}},
		}},
	}, OpMeta{}, func(ctx context.Context, in *buildIDInput) (*huma.StreamResponse, error) {
		b, err := buildFor(ctx, d, in.ID, accessRead)
		if err != nil {
			return nil, err
		}
		noLog := Err(http.StatusNotFound, "not_found", "This build has no log yet.", "A queued build gets its log when it starts; try again then.")
		if d.BuildLogs == nil {
			return nil, noLog
		}
		p, _ := authz.FromContext(ctx)
		backlog, ch, cancel, err := d.BuildLogs.Subscribe(b.ID, string(p.Kind)+":"+p.UserID+":"+p.TokenID)
		switch {
		case errors.Is(err, os.ErrNotExist):
			return nil, noLog
		case err != nil:
			return nil, buildsError(ctx, d, err, "")
		}
		return &huma.StreamResponse{Body: func(hctx huma.Context) {
			defer cancel()
			sctx, stop := context.WithCancel(hctx.Context())
			defer stop()
			_, w := humago.Unwrap(hctx)
			events := forwardBuildLog(sctx, d, b.ID, backlog, ch)
			streamSSE(sctx, w, events, liveRecheck(hctx, d), func() int64 { return 0 }, buildLogEvent)
		}}, nil
	})

	Register(h, huma.Operation{
		OperationID: "cancel-build", Method: http.MethodPost, Path: "/api/v1/builds/{id}/cancel",
		Summary: "Cancel a git build", Tags: []string{tag},
		Description: "Cancels a queued or running build (409 build_not_cancellable when it has finished). The live version stays. " +
			"Needs sites:deploy or apps:deploy on its target.",
	}, OpMeta{}, func(ctx context.Context, in *buildMutateInput) (*buildChangeOutput, error) {
		b, err := buildFor(ctx, d, in.ID, accessDeploy)
		if err != nil {
			return nil, err
		}
		if in.DryRun {
			if b.Status != builds.StatusQueued && b.Status != builds.StatusRunning {
				return nil, buildsError(ctx, d, builds.ErrNotCancellable, "")
			}
		} else if b, err = d.Builds.Cancel(ctx, buildsActor(ctx, in.ip), b.ID); err != nil {
			return nil, buildsError(ctx, d, err, "")
		}
		out := &buildChangeOutput{Status: http.StatusOK}
		out.Body.Build, out.Body.DryRun = newBuildResolver(ctx, d).body(b), in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-build-settings", Method: http.MethodGet, Path: "/api/v1/settings/builds",
		Summary: "Get the build settings", Tags: []string{"settings"},
		Description: "Timeout and disk limits of git builds, and whether the app sandbox can run builds. Needs sites:read or apps:read on all resources.",
	}, OpMeta{}, func(ctx context.Context, _ *struct{}) (*buildSettingsOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeSitesRead, authz.KindSite, "*") && !p.Can(authz.ScopeAppsRead, authz.KindApp, "*") {
			return nil, missingScope(authz.ScopeSitesRead)
		}
		if d.Builds == nil {
			return nil, noBuilds()
		}
		st, err := d.Builds.Settings(ctx)
		if err != nil {
			return nil, buildsError(ctx, d, err, "")
		}
		return &buildSettingsOutput{Body: buildSettingsResponse(d, st)}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-build-settings", Method: http.MethodPut, Path: "/api/v1/settings/builds",
		Summary: "Change the build settings", Tags: []string{"settings"},
		Description: "Replaces the timeout and disk limits of git builds; they apply to the next build. Recorded in the audit log as settings.builds_updated.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateBuildSettingsInput) (*updateBuildSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		if d.Builds == nil {
			return nil, noBuilds()
		}
		st, err := d.Builds.UpdateSettings(ctx, buildsActor(ctx, in.ip), builds.Settings(in.Body), in.DryRun)
		if err != nil {
			return nil, buildsError(ctx, d, err, "")
		}
		out := &updateBuildSettingsOutput{}
		out.Body.BuildSettingsBody, out.Body.DryRun = buildSettingsResponse(d, st), in.DryRun
		return out, nil
	})
}

// forwardBuildLog returns the events of a log stream: the backlog lines first, then the live events of ch. When ch
// closes without a "done" event (a build that had finished, or finished while subscribing), the stored status of
// the build is sent as "done". The channel closes after that or when ctx ends.
func forwardBuildLog(ctx context.Context, d Deps, buildID string, backlog []builds.LogLine, ch <-chan builds.LogEvent) <-chan builds.LogEvent {
	out := make(chan builds.LogEvent, len(backlog)+1)
	for i := range backlog {
		out <- builds.LogEvent{Line: &backlog[i]}
	}
	go func() {
		defer close(out)
		send := func(ev builds.LogEvent) bool {
			select {
			case out <- ev:
				return true
			case <-ctx.Done():
				return false
			}
		}
		done := false
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-ch:
				if !ok {
					if !done {
						if b, err := d.Builds.Build(ctx, buildID); err == nil && b.Status != builds.StatusQueued && b.Status != builds.StatusRunning {
							send(builds.LogEvent{Done: b.Status})
						}
					}
					return
				}
				done = done || ev.Done != ""
				if !send(ev) {
					return
				}
			}
		}
	}()
	return out
}

// buildLogEvent is the SSE text of one log event.
func buildLogEvent(ev builds.LogEvent) (string, bool) {
	var (
		name string
		data any
	)
	switch {
	case ev.Line != nil:
		name, data = "line", buildLogLineBody{Time: ev.Line.Time, Stage: string(ev.Line.Stage), Stream: ev.Line.Stream, Text: ev.Line.Text}
	case ev.Dropped > 0:
		name, data = "dropped", map[string]int{"count": ev.Dropped}
	case ev.Done != "":
		name, data = "done", map[string]string{"status": string(ev.Done)}
	case ev.Stage != "":
		name, data = "stage", map[string]string{"stage": string(ev.Stage)}
	default:
		return "", true
	}
	b, err := json.Marshal(data)
	return "event: " + name + "\ndata: " + string(b) + "\n\n", err == nil
}
