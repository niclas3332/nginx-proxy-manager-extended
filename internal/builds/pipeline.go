package builds

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/gitsrc"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/runtimes"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// Git is the part of gitsrc.Client the pipeline and the service use.
type Git interface {
	ListHeads(ctx context.Context, r gitsrc.Remote) (map[string]string, error)
	Snapshot(ctx context.Context, r gitsrc.Remote, branch string, maxBytes int64) (*gitsrc.Snapshot, error)
}

// Sandbox runs sandboxed modes of a build. Production: an adapter over apps.Service (server.go).
type Sandbox interface {
	// Run runs s as the app's uid for t.Kind app (RunBuild(ctx, t.ID, 0, …)), as the preview uid for a preview of an
	// app (t.PreviewSlug set: RunPreviewBuild) or as t.UID for a site (RunBuild(ctx, "", t.UID, …)). stdin is a spool
	// file (mode extract) or nil; out gets the merged program output.
	Run(ctx context.Context, t Target, s sandbox.Spec, stdin *os.File, out io.Writer) (apps.Exit, error)
	// Sweep ends what a build of t left running and returns how many processes it ended: every process of a site
	// build uid (SweepUID), the processes of an app preview's uid outside its running instance (SweepPreviewBuild).
	// The pipeline does not call it for production app builds.
	Sweep(ctx context.Context, t Target) (int, error)
	// PrepareAppPreview stores the preview slug of app appID when it has none and creates the preview's build
	// workspace (apps.Service.PrepareBuild): the preview build runs as the preview's own uid (P14-U).
	PrepareAppPreview(ctx context.Context, appID, slug, branch string) (apps.PreviewBuild, error)
}

// Runtimes is the part of runtimes.Manager the pipeline uses.
type Runtimes interface {
	Dir(kind runtimes.Kind, version string) (string, bool)
	Available(ctx context.Context, refresh bool) ([]runtimes.Available, error)
	List(ctx context.Context) ([]runtimes.Installed, error)
	Install(ctx context.Context, kind runtimes.Kind, version string) error
}

// Target is the site or app a build deploys to, resolved per build by the service.
type Target struct {
	Kind     TargetKind
	ID, Name string
	UID      int // the site build uid (of production or preview builds), the app's uid, or the app preview's uid
	// PreviewSlug is set by the pipeline for a preview build of an app (the sandbox runs it as the preview uid).
	PreviewSlug  string
	ConnectPorts []int
	// RuntimeKind and RuntimeVersion are the app's runtime (node|php); empty for sites.
	RuntimeKind, RuntimeVersion string
	// Env is the app env or the site build env, already filtered for previews.
	Env              []apps.EnvVar
	SandboxAvailable bool
	Protections      sandbox.Protections
}

// Handoff stores the packed output as a version of the target (Ruling 11). The tar must be read to its end, or the
// call must return (the pipeline then fails the writer). An error for which the target service published its
// *.deploy_failed already is marked with apps.MarkEventSent (the builds service then publishes none). lockfiles are
// the lockfiles of the commit tree for the security scan (P15; also for preview builds, P17b); nil when the tree has
// none (the version's own files are read then, e.g. node_modules/.package-lock.json of an app).
type Handoff interface {
	DeploySite(ctx context.Context, b Build, siteID string, tar io.Reader, activate bool, lockfiles []lockfile.File) (versionID string, err error)
	// DeployApp uploads a prebuilt version and waits for the switch (WaitDeploy) when activate is set.
	DeployApp(ctx context.Context, b Build, appID string, tar io.Reader, activate bool, lockfiles []lockfile.File) (versionID string, err error)
}

// Pipeline runs one git build at a time (the caller holds the build slot).
type Pipeline struct {
	Git     Git
	Sandbox Sandbox
	// Runtimes is nil outside apps mode: pass a nil interface, never a nil *runtimes.Manager.
	Runtimes Runtimes
	Handoff  Handoff
	Logs     *LogStore
	// BuildsDir is <data>/builds; GID is npme's gid (G).
	BuildsDir string
	GID       int
	Settings  func() Settings // nil = DefaultSettings
	Now       func() time.Time
	Chown     func(path string, uid, gid int) error      // nil = os.Chown (tests pass a no-op)
	Statfs    func(path string) (free uint64, err error) // nil = syscall.Statfs; tests set it
	// OnStage is called when a stage starts (nil = no call); builds.New sets it to store the stage of the build row.
	OnStage func(buildID string, s Stage)

	// minute is the unit of the timeouts and watchdog intervals (0 = time.Minute); tests shorten it.
	minute time.Duration
}

// Result is the outcome of one build. Plan is nil when detection did not get that far. LogBytes is the size of the
// build log file after Run closed it. EventSent: the target service published *.deploy_failed for the failure.
type Result struct {
	Status    Status
	Stage     Stage
	Error     string
	Plan      *Plan
	Commit    gitsrc.CommitInfo
	VersionID string
	LogBytes  int64
	EventSent bool
}

const (
	minFreeBytes = 1 << 30 // statfs(<data>) below this fails the build (Ruling 7)
	maxErrorText = 500
	// NeedsSandboxText is the failure of a build that runs repository code while the app sandbox is off (Ruling 6).
	NeedsSandboxText = "Builds run code from the repository (install scripts) and need the app sandbox: turn on apps mode (README → Apps) or commit the built files and set the build command to none."
	// outputCheck exits 0 when the folder $2 exists, else prints up to 5 top-level folders of $1 and exits 3
	// (shell built-ins only: the build uid reads the workspace, npme cannot).
	outputCheck = `[ -d "$2" ] && exit 0; cd "$1" 2>/dev/null || exit 3; n=0; for d in * .[!.]*; do ` +
		`if [ -d "$d" ] && [ ! -L "$d" ]; then printf '%s\n' "$d"; n=$((n+1)); [ "$n" -ge 5 ] && break; fi; done; exit 3`
)

var errHandoffEnded = errors.New("the deploy stopped reading the packed output")

func (p *Pipeline) unit() time.Duration {
	if p.minute > 0 {
		return p.minute
	}
	return time.Minute
}

func (p *Pipeline) statfs(path string) (uint64, error) {
	if p.Statfs != nil {
		return p.Statfs(path)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}

// run is the state of one Run.
type run struct {
	p      *Pipeline
	parent context.Context
	cancel context.CancelCauseFunc
	src    Source
	t      Target
	b      Build
	set    Settings
	log    *BuildLog
	plan   Plan
	res    Result
	cur    Stage

	ws              Workspace
	wsReady         bool
	nodeDir, phpDir string
	lockfiles       []lockfile.File // of the commit tree; nil when the tree has none

	errTimeout, errDisk error
}

// Run executes one build (Rulings 5–14) and never returns an error: failures are in Result. The end of ctx cancels
// the build (status cancelled). Run opens the build log, writes every stage into it and closes it with the final
// status.
func (p *Pipeline) Run(ctx context.Context, src Source, t Target, b Build, remote gitsrc.Remote) Result {
	set := DefaultSettings()
	if p.Settings != nil {
		set = p.Settings()
	}
	secrets := []string{src.Token, src.WebhookSecret}
	for _, e := range t.Env {
		if e.Secret {
			secrets = append(secrets, e.Value)
		}
	}
	r := &run{p: p, parent: ctx, src: src, t: t, b: b, set: set, cur: StageFetch,
		errTimeout: fmt.Errorf("the build took longer than %d minutes", set.TimeoutMinutes),
		errDisk:    fmt.Errorf("the build used more than %d MB of disk (workspace_max_mb + cache_max_mb)", set.WorkspaceMaxMB+set.CacheMaxMB)}
	r.log = p.Logs.Open(b.ID, NewScrubber(secrets...))

	bctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	r.cancel = cancel
	timer := time.AfterFunc(time.Duration(set.TimeoutMinutes)*p.unit(), func() { cancel(r.errTimeout) })
	defer timer.Stop()

	stage, err := r.execute(bctx, remote)
	if err == nil {
		r.res.Status, r.res.Stage = StatusSucceeded, StageDone
	} else {
		r.res.Status, r.res.Stage = StatusFailed, stage
		cause := context.Cause(bctx)
		switch {
		case errors.Is(cause, r.errTimeout), errors.Is(cause, r.errDisk):
			err = cause
		case ctx.Err() != nil:
			r.res.Status, err = StatusCancelled, errors.New("the build was cancelled")
		}
		r.res.Error, r.res.EventSent = cut(r.log.sc.Scrub(err.Error()), maxErrorText), apps.EventSent(err)
		r.log.Note(stage, "build %s at stage %s: %s", r.res.Status, stage, r.res.Error)
	}
	if r.wsReady {
		r.afterBuild()
	}
	if r.res.Status != StatusSucceeded && r.t.Kind == TargetApp && r.t.PreviewSlug != "" {
		r.releasePreview()
	}
	r.res.LogBytes = r.log.Close(r.res.Status)
	return r.res
}

// stage starts a stage: one npme line "==> <stage>: <text>".
func (r *run) stage(s Stage, format string, args ...any) {
	r.cur = s
	r.log.Note(s, "==> %s: %s", s, fmt.Sprintf(format, args...))
	if r.p.OnStage != nil {
		r.p.OnStage(r.b.ID, s)
	}
}

func (r *run) activate() bool { return r.src.AutoDeploy && r.b.PreviewSlug == "" }

func needsSandbox(p Plan) bool { return p.InstallCommand != "" || p.BuildCommand != "" || p.Composer }

func (r *run) execute(ctx context.Context, remote gitsrc.Remote) (Stage, error) {
	r.stage(StageFetch, "%s, branch %s", remote.URL.String(), r.b.Branch)
	free, err := r.p.statfs(filepath.Dir(r.p.BuildsDir))
	if err != nil {
		return StageFetch, fmt.Errorf("check the free disk space: %w", err)
	}
	if free < minFreeBytes {
		return StageFetch, fmt.Errorf("%w: less than 1 GiB is free on the data volume", sites.ErrStorageFull)
	}
	snap, err := r.p.Git.Snapshot(ctx, remote, r.b.Branch, int64(r.set.RepoMaxMB)<<20)
	if err != nil {
		if errors.Is(err, gitsrc.ErrTooLarge) {
			err = fmt.Errorf("the repository is larger than %d MB (build settings: repo_max_mb)", r.set.RepoMaxMB)
		}
		return StageFetch, err
	}
	defer snap.Close()
	r.res.Commit = snap.Commit
	r.b.Commit = snap.Commit // the handoff labels the version with the commit really built (Ruling 11)
	r.log.Note(StageFetch, "commit %s: %s", snap.Commit.SHA, snap.Commit.Subject)
	for _, n := range snap.Notes {
		r.log.Note(StageFetch, "%s", n)
	}

	plan, err := Detect(snap.FS, r.t.Kind, r.src.Build)
	if plan.Framework != "" {
		r.plan = plan
		r.res.Plan = &r.plan
		r.log.Note(StageFetch, "detected %s (%s output), package manager %s", plan.Framework, plan.Output, plan.PackageManager)
		for _, n := range plan.Notes {
			r.log.Note(StageFetch, "note: %s", n)
		}
	}
	if err != nil {
		return StageFetch, err
	}
	r.readLockfiles(snap.FS, plan)
	if s, ok := readText(snap.FS, ".gitattributes"); ok && strings.Contains(s, "filter=lfs") && !r.src.LFS {
		r.log.Note(StageFetch, "note: Git LFS is off for this source; LFS files are deployed as pointer files")
	}

	if r.t.Kind == TargetSite && !needsSandbox(r.plan) {
		return r.deployTree(ctx, snap)
	}

	r.stage(StagePrepare, "workspace and source tree")
	if !r.t.SandboxAvailable {
		return StagePrepare, errors.New(NeedsSandboxText)
	}
	if err := r.checkRuntimeKind(); err != nil {
		return StagePrepare, err
	}
	if r.t.Kind == TargetApp && r.b.PreviewSlug != "" {
		// P14-U: an app preview builds as its own uid in its own folder, never as the app uid.
		if err := r.p.ensureOwn(); err != nil {
			return StagePrepare, err
		}
		pb, err := r.p.Sandbox.PrepareAppPreview(ctx, r.t.ID, r.b.PreviewSlug, r.b.Branch)
		if err != nil {
			return StagePrepare, err
		}
		r.t.UID, r.t.PreviewSlug = pb.UID, r.b.PreviewSlug
		r.ws = Workspace{Root: pb.Root, Src: pb.Src, Home: pb.Home, Tmp: pb.Tmp}
	} else if r.ws, err = r.p.ensureWorkspace(ctx, r.src, r.t, r.b.PreviewSlug != ""); err != nil {
		return StagePrepare, err
	}
	r.wsReady = true
	if pr := r.t.Protections; pr.LandlockABI == 0 {
		r.log.Note(StagePrepare, "sandbox: no Landlock on this kernel; the build is isolated by its uid, seccomp and limits")
	}
	for _, d := range []string{r.ws.Src, r.ws.Tmp} {
		if err := r.clean(ctx, d); err != nil {
			return StagePrepare, err
		}
	}
	stopDisk := r.watchDisk(ctx)
	defer stopDisk()
	if err := r.extract(ctx, snap); err != nil {
		return StagePrepare, err
	}

	if err := r.resolveRuntimes(ctx); err != nil {
		return StageRuntime, err
	}

	cmds := Commands(r.plan, r.ws.Home)
	for _, st := range []Stage{StageInstall, StageBuild} {
		ran := false
		for _, c := range cmds {
			if c.Stage != st {
				continue
			}
			ran = true
			if err := r.command(ctx, c); err != nil {
				return st, err
			}
		}
		if !ran {
			r.stage(st, "skipped (no command)")
		}
	}

	r.stage(StagePackage, "output %s", dirLabel(path.Join(r.plan.RootDir, r.plan.OutputDir)))
	for _, c := range cmds {
		if c.Stage == StagePackage {
			if err := r.command(ctx, c); err != nil {
				return StagePackage, err
			}
		}
	}
	if r.sweeps() {
		// Nothing of the build may run while the output is packed.
		r.sweep()
	}
	target, err := r.outputTarget(ctx)
	if err != nil {
		return StagePackage, err
	}
	return r.packAndDeploy(ctx, target)
}

// readLockfiles reads the lockfiles of the commit tree in the plan's root and install folders for the security scan
// (P15 Ruling 2b): the build source is deleted after the build and a static output has none. A problem is one npme
// log line and never fails the build. No lockfile in the tree leaves r.lockfiles nil, so the version's own files are
// scanned (an app's install writes node_modules/.package-lock.json). When FindFS refused every lockfile of the tree,
// the refusals of a site are handed over (File.Refused), so the Security page shows why nothing was scanned; an app
// keeps nil, so the lockfile its install wrote is still scanned (its own refusals show up there).
func (r *run) readLockfiles(fsys fs.FS, plan Plan) {
	files, infos, err := lockfile.FindFS(fsys, plan.RootDir, plan.InstallDir)
	if err != nil {
		r.log.Note(StageFetch, "lockfiles: %v", err)
	}
	var refused []lockfile.File
	for _, in := range infos {
		if in.Error != "" {
			r.log.Note(StageFetch, "lockfiles: %s: %s", in.Path, in.Error)
			refused = append(refused, lockfile.File{Path: in.Path, Refused: in.Error})
		}
	}
	if len(files) > 0 {
		// P18 import check over the install folder (the lockfile covers all of it, also other workspaces), without the
		// build output folder; the result travels with the lockfiles to the security scan.
		root := plan.InstallDir
		if root == "" {
			root = plan.RootDir
		}
		var skip []string
		if plan.OutputDir != "" {
			skip = append(skip, path.Join(plan.RootDir, plan.OutputDir))
		}
		imp := lockfile.ScanImportsFS(fsys, root, skip...)
		if !imp.Complete {
			r.log.Note(StageFetch, "import check: %s, the usage of packages is unknown", imp.Reason)
		}
		for i := range files {
			files[i].Imports = imp
		}
		r.lockfiles = files
	} else if len(refused) > 0 && r.t.Kind == TargetSite {
		r.lockfiles = refused
	}
}

// checkRuntimeKind fails an app build whose plan needs the other runtime (Ruling 8).
func (r *run) checkRuntimeKind() error {
	if r.t.Kind != TargetApp {
		return nil
	}
	php := r.plan.Framework == "php" || r.plan.Framework == "laravel" || r.plan.Composer
	switch {
	case php && r.t.RuntimeKind != string(runtimes.KindPHP):
		return errors.New("This repository needs a PHP app")
	case !php && r.t.RuntimeKind == string(runtimes.KindPHP):
		return errors.New("This repository needs a Node app")
	}
	return nil
}

// deployTree deploys a site whose plan has no install and no build step straight from the tree, without the
// sandbox (Ruling 6: nothing from the repository runs).
func (r *run) deployTree(ctx context.Context, snap *gitsrc.Snapshot) (Stage, error) {
	out := path.Join(r.plan.RootDir, r.plan.OutputDir)
	r.stage(StagePackage, "no install or build step, exporting %s", dirLabel(out))
	if out != "" {
		if fi, err := fs.Stat(snap.FS, out); err != nil || !fi.IsDir() {
			var found []string
			if ents, err := fs.ReadDir(snap.FS, cmpOr(r.plan.RootDir, ".")); err == nil {
				for _, e := range ents {
					if e.IsDir() && len(found) < 5 {
						found = append(found, e.Name())
					}
				}
			}
			return StagePackage, missingOutput(out, found)
		}
	}
	r.stage(StageDeploy, "site version")
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	var stats gitsrc.ExportStats
	go func() {
		var err error
		stats, err = snap.Export(pw, out)
		pw.CloseWithError(err)
		done <- err
	}()
	vid, herr := r.p.Handoff.DeploySite(ctx, r.b, r.t.ID, pr, r.activate(), r.lockfiles)
	pr.CloseWithError(errHandoffEnded)
	eerr := <-done
	r.skippedNotes(stats)
	if eerr != nil && !errors.Is(eerr, errHandoffEnded) {
		return StagePackage, eerr
	}
	if herr != nil {
		return StageDeploy, herr
	}
	r.res.VersionID = vid
	r.stage(StageDone, "version %s", vid)
	return "", nil
}

func cmpOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func (r *run) skippedNotes(st gitsrc.ExportStats) {
	why := "submodules are off for this source"
	if r.src.Submodules {
		why = "not listed in .gitmodules"
	}
	for _, s := range st.Skipped {
		r.log.Note(r.cur, "note: submodule %q skipped (%s)", s, why)
	}
	if more := st.SkippedTotal - len(st.Skipped); more > 0 {
		r.log.Note(r.cur, "note: … and %d more skipped", more)
	}
}

func missingOutput(dir string, found []string) error {
	list := "none"
	if len(found) > 0 {
		list = strings.Join(found, ", ")
	}
	return fmt.Errorf("output folder %s does not exist after the build (folders found: %s)", dirLabel(dir), list)
}

// extract exports the tree into a spool file in <BuildsDir>/.tmp and extracts it into Src/repo as the build uid. The
// spool is capped at what sites.Extract reads of an archive at most (the limits' bytes, 64 MiB and 4 KiB per entry).
func (r *run) extract(ctx context.Context, snap *gitsrc.Snapshot) error {
	f, err := os.CreateTemp(filepath.Join(r.p.BuildsDir, ".tmp"), "export-*.tar")
	if err != nil {
		return fmt.Errorf("builds: spool the tree: %w", err)
	}
	defer func() {
		f.Close()
		os.Remove(f.Name())
	}()
	lim := sites.AppLimits
	lim.NoStrip = true
	stats, err := snap.Export(&capWriter{w: f, left: lim.MaxBytes + 64<<20 + int64(lim.MaxFiles)*4096}, "")
	if err != nil {
		return err
	}
	r.skippedNotes(stats)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("builds: spool the tree: %w", err)
	}
	var out bytes.Buffer
	exit, err := r.p.Sandbox.Run(ctx, r.t, sandbox.Spec{Mode: sandbox.ModeExtract, ExtractDst: r.ws.Repo(), ExtractLimits: lim}, f, &out)
	var le *apps.LaunchError
	switch {
	case errors.As(err, &le) && le.Code == sandbox.ExitNoSpace:
		return fmt.Errorf("%w: %s", sites.ErrStorageFull, le.Text)
	case errors.As(err, &le) && le.Code == sandbox.ExitMode:
		return fmt.Errorf("the repository tree was refused: %s", le.Text)
	case err != nil:
		return err
	case exit.Code != 0:
		return fmt.Errorf("extracting the tree exited with code %d", exit.Code)
	}
	r.log.Note(StagePrepare, "%d files extracted", stats.Files)
	return nil
}

// capWriter fails the write that would take it past left bytes.
type capWriter struct {
	w    io.Writer
	left int64
}

func (c *capWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > c.left {
		return 0, fmt.Errorf("%w: the exported tree is larger than the extraction limit", gitsrc.ErrTooLarge)
	}
	c.left -= int64(len(p))
	return c.w.Write(p)
}

// resolveRuntimes finds the Node and PHP runtime dirs of the build (Ruling 8): sites and the Node part of PHP apps
// match the detected spec, Node apps and the PHP part of PHP apps use the app's runtime.
func (r *run) resolveRuntimes(ctx context.Context) error {
	r.stage(StageRuntime, "runtimes")
	if r.p.Runtimes == nil {
		return errors.New("runtimes are not available (apps mode is off)")
	}
	spec, source := r.plan.NodeSpec, r.plan.NodeSource
	if spec == "" {
		spec, source = "lts/*", "default"
	}
	switch {
	case r.t.Kind == TargetApp && r.t.RuntimeKind == string(runtimes.KindNode):
		dir, ok := r.p.Runtimes.Dir(runtimes.KindNode, r.t.RuntimeVersion)
		if !ok {
			return fmt.Errorf("Node %s of the app is not installed (Apps → Runtimes)", r.t.RuntimeVersion)
		}
		r.nodeDir, r.plan.NodeVersion = dir, r.t.RuntimeVersion
		if r.plan.NodeSpec != "" && source != "default" {
			if _, ok, _ := MatchNode(spec, []NodeRelease{{Version: r.t.RuntimeVersion}}); !ok {
				r.log.Note(StageRuntime, "note: the repository asks for Node %s, the app runs Node %s", spec, r.t.RuntimeVersion)
			}
		}
	case r.t.Kind == TargetApp:
		dir, ok := r.p.Runtimes.Dir(runtimes.KindPHP, r.t.RuntimeVersion)
		if !ok {
			return fmt.Errorf("PHP %s of the app is not installed (Apps → Runtimes)", r.t.RuntimeVersion)
		}
		r.phpDir = dir
		r.log.Note(StageRuntime, "PHP %s", r.t.RuntimeVersion)
		if r.plan.NodeSpec == "" {
			return nil
		}
		fallthrough
	default:
		v, dir, err := r.resolveNode(ctx, spec, source)
		if err != nil {
			return err
		}
		r.nodeDir, r.plan.NodeVersion = dir, v
	}
	r.log.Note(StageRuntime, "Node %s", r.plan.NodeVersion)
	return nil
}

// resolveNode returns the newest installed Node runtime that matches spec ("default" = newest installed LTS); when
// none does and the source allows it, it installs the newest available match and waits up to 10 minutes.
func (r *run) resolveNode(ctx context.Context, spec, source string) (version, dir string, err error) {
	rt := r.p.Runtimes
	var avail []runtimes.Available
	var availErr error
	availLoaded := false
	available := func() ([]runtimes.Available, error) {
		if !availLoaded {
			avail, availErr = rt.Available(ctx, false)
			availLoaded = true
		}
		return avail, availErr
	}
	inst, err := rt.List(ctx)
	if err != nil {
		return "", "", fmt.Errorf("list the installed runtimes: %w", err)
	}
	var installed []NodeRelease
	needLTS := strings.HasPrefix(strings.ToLower(spec), "lts")
	lts := map[string]string{}
	if needLTS {
		if av, err := available(); err == nil {
			for _, a := range av {
				if a.Kind == runtimes.KindNode {
					lts[a.Version] = a.LTS
				}
			}
		}
	}
	for _, i := range inst {
		if i.Kind != runtimes.KindNode || i.Status != runtimes.StatusInstalled || i.Dir == "" {
			continue
		}
		rel := NodeRelease{Version: i.Version}
		if needLTS {
			rel.LTS = lts[i.Version]
			if rel.LTS == "" && availErr != nil && evenMajor(i.Version) {
				rel.LTS = "lts" // index unreachable: Node LTS lines have even major versions
			}
		}
		installed = append(installed, rel)
	}
	if m, ok, err := MatchNode(spec, installed); err != nil {
		return "", "", err
	} else if ok {
		if d, ok := rt.Dir(runtimes.KindNode, m.Version); ok {
			return m.Version, d, nil
		}
	}
	if !r.src.AutoInstallRuntime {
		return "", "", fmt.Errorf("Install Node %s under Apps → Runtimes", spec)
	}
	av, err := available()
	if err != nil {
		return "", "", fmt.Errorf("the Node.js release list could not be loaded: %w", err)
	}
	var list []NodeRelease
	for _, a := range av {
		if a.Kind == runtimes.KindNode {
			list = append(list, NodeRelease{Version: a.Version, LTS: a.LTS})
		}
	}
	m, ok, err := MatchNode(spec, list)
	if err != nil {
		return "", "", err
	}
	if !ok {
		return "", "", fmt.Errorf("no Node.js release matches %q", spec)
	}
	what := "Node " + spec
	if source == "default" {
		what = "the newest Node LTS"
	}
	r.log.Note(StageRuntime, "installing Node %s (%s is not installed)", m.Version, what)
	if err := r.waitInstall(ctx, m.Version, &dir); err != nil {
		return "", "", err
	}
	return m.Version, dir, nil
}

func evenMajor(v string) bool {
	maj, _, _ := strings.Cut(strings.TrimPrefix(v, "v"), ".")
	n, err := strconv.Atoi(maj)
	return err == nil && n%2 == 0
}

// waitInstall starts the install of Node version (again while another install runs) and waits up to 10 minutes
// until it is installed; dir gets its folder.
func (r *run) waitInstall(ctx context.Context, version string, dir *string) error {
	rt := r.p.Runtimes
	deadline := time.Now().Add(10 * r.p.unit())
	pending := true
	for {
		if pending {
			switch err := rt.Install(ctx, runtimes.KindNode, version); {
			case err == nil:
				pending = false
			case !errors.Is(err, runtimes.ErrBusy):
				return fmt.Errorf("install Node %s: %w", version, err)
			}
		}
		if !pending {
			if d, ok := rt.Dir(runtimes.KindNode, version); ok {
				*dir = d
				return nil
			}
			if inst, err := rt.List(ctx); err == nil {
				for _, i := range inst {
					if i.Kind == runtimes.KindNode && i.Version == version && i.Status == runtimes.StatusFailed {
						return fmt.Errorf("installing Node %s failed: %s", version, i.Error)
					}
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("Node %s was not installed within 10 minutes", version)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(r.p.unit() / 30):
		}
	}
}

// env is the environment of a build stage (Ruling 13): built from scratch, NODE_ENV unset, then the target env
// (which cannot replace PATH, HOME, TMPDIR or the NPME_ variables). git (for git+https/git+ssh dependencies and
// Composer vcs repositories, P18) never prompts and reads no system config; its user config is in HOME.
func (r *run) env(extra []string) []string {
	pathDirs := []string{}
	for _, d := range []string{r.nodeDir, r.phpDir} {
		if d != "" {
			pathDirs = append(pathDirs, d+"/bin")
		}
	}
	pathDirs = append(pathDirs, "/usr/bin", "/bin")
	preview := "0"
	if r.b.PreviewSlug != "" {
		preview = "1"
	}
	env := []string{
		"PATH=" + strings.Join(pathDirs, ":"), "HOME=" + r.ws.Home, "TMPDIR=" + r.ws.Tmp, "LANG=C.UTF-8", "CI=true",
		"NPME_BUILD=1", "NPME_GIT_SHA=" + r.res.Commit.SHA, "NPME_GIT_BRANCH=" + r.b.Branch, "NPME_PREVIEW=" + preview,
		"npm_config_cache=" + r.ws.Home + "/.npm", "npm_config_update_notifier=false",
		"NEXT_TELEMETRY_DISABLED=1", "ASTRO_TELEMETRY_DISABLED=1", "NUXT_TELEMETRY_DISABLED=1",
		"GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1",
	}
	if tz := os.Getenv("TZ"); tz != "" {
		env = append(env, "TZ="+tz)
	}
	env = append(env, extra...)
	index := map[string]int{}
	for i, e := range env {
		name, _, _ := strings.Cut(e, "=")
		index[name] = i
	}
	for _, v := range r.t.Env {
		if v.Name == "PATH" || v.Name == "HOME" || v.Name == "TMPDIR" || strings.HasPrefix(v.Name, "NPME_") {
			continue
		}
		if i, ok := index[v.Name]; ok {
			env[i] = v.Name + "=" + v.Value
			continue
		}
		index[v.Name] = len(env)
		env = append(env, v.Name+"="+v.Value)
	}
	return env
}

// ports are the TCP ports a build may connect to: the app's connect_ports or 80 and 443 for sites, plus 53 and 22
// (git over SSH for dependencies, P18).
func (r *run) ports() []int {
	ports := []int{80, 443}
	if r.t.Kind == TargetApp {
		ports = slices.Clone(r.t.ConnectPorts)
	}
	ports = append(ports, 53, 22)
	slices.Sort(ports)
	return slices.Compact(ports)
}

func (r *run) buildSpec(dir string, argv, env []string) sandbox.Spec {
	var ro []string
	for _, d := range []string{r.nodeDir, r.phpDir} {
		if d != "" {
			ro = append(ro, d)
		}
	}
	return sandbox.Spec{
		Mode: sandbox.ModeBuild, Dir: dir, Argv: argv, Env: env, RODirs: ro,
		RWDirs: []string{r.ws.Src, r.ws.Home, r.ws.Tmp}, ConnectPorts: r.ports(),
		Nice: 10, OOMScoreAdj: 1000, IOPrio: true,
	}
}

// command runs one stage command as `/bin/sh -c "set -e; <command>"` with its output in the build log.
func (r *run) command(ctx context.Context, c StageCommand) error {
	r.stage(c.Stage, "%s", c.Command)
	dir := filepath.Join(r.ws.Repo(), filepath.FromSlash(c.Dir))
	spec := r.buildSpec(dir, []string{"/bin/sh", "-c", "set -e; " + c.Command}, r.env(c.Env))
	w := r.log.Writer(c.Stage, "out")
	exit, err := r.p.Sandbox.Run(ctx, r.t, spec, nil, w)
	w.Close()
	switch {
	case err != nil:
		return err
	case exit.Signal != "":
		return fmt.Errorf("%s command was ended by %s", c.Stage, exit.Signal)
	case exit.Code != 0:
		return fmt.Errorf("%s command exited with code %d", c.Stage, exit.Code)
	}
	return nil
}

// outputTarget returns the folder to pack (Ruling 10): <root>/<output> of the tree, or the whole tree for server
// outputs without an output folder. A missing folder fails with the top-level folders of the root dir.
func (r *run) outputTarget(ctx context.Context) (string, error) {
	repo := r.ws.Repo()
	if r.plan.Output == "server" && r.plan.OutputDir == "" {
		return repo, nil
	}
	rel := path.Join(r.plan.RootDir, r.plan.OutputDir)
	target := filepath.Join(repo, filepath.FromSlash(rel))
	if target == repo {
		return repo, nil
	}
	root := filepath.Join(repo, filepath.FromSlash(r.plan.RootDir))
	var out bytes.Buffer
	spec := r.buildSpec(repo, []string{"/bin/sh", "-c", outputCheck, "sh", root, target}, r.env(nil))
	exit, err := r.p.Sandbox.Run(ctx, r.t, spec, nil, &out)
	switch {
	case err != nil:
		return "", err
	case exit.Code == 0:
		return target, nil
	case exit.Code != 3:
		return "", fmt.Errorf("checking the output folder exited with code %d", exit.Code)
	}
	var found []string
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l != "" && len(found) < 5 {
			found = append(found, cut(l, 100))
		}
	}
	return "", missingOutput(rel, found)
}

// packOut is the out of mode pack: the tar goes into the pipe to the handoff, the pack notes into the build log.
type packOut struct {
	w     io.Writer
	notes io.Writer
}

func (p *packOut) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *packOut) Notes() io.Writer            { return p.notes }

// packAndDeploy packs target as the build uid and streams the tar into the target service.
func (r *run) packAndDeploy(ctx context.Context, target string) (Stage, error) {
	r.stage(StageDeploy, "%s version", r.t.Kind)
	pr, pw := io.Pipe()
	notes := r.log.Writer(StagePackage, "npme")
	packDone := make(chan error, 1)
	go func() {
		exit, err := r.p.Sandbox.Run(ctx, r.t, sandbox.Spec{Mode: sandbox.ModePack, Dir: r.ws.Src, Target: target}, nil, &packOut{w: pw, notes: notes})
		if err == nil && exit.Code != 0 {
			err = fmt.Errorf("packing the output exited with code %d", exit.Code)
		}
		packDone <- err // before the pipe ends: a handoff that fails on a pack error finds it below
		pw.CloseWithError(err)
	}()
	var vid string
	var herr error
	if r.t.Kind == TargetApp {
		vid, herr = r.p.Handoff.DeployApp(ctx, r.b, r.t.ID, pr, r.activate(), r.lockfiles)
	} else {
		vid, herr = r.p.Handoff.DeploySite(ctx, r.b, r.t.ID, pr, r.activate(), r.lockfiles)
	}
	var perr error
	packFirst := false
	select {
	case perr = <-packDone:
		packFirst = true
	default:
		// The handoff stopped first: the pack's writes fail now, so RunBuild returns.
		pr.CloseWithError(errHandoffEnded)
		perr = <-packDone
	}
	pr.CloseWithError(errHandoffEnded)
	notes.Close()
	switch {
	case herr != nil && packFirst && perr != nil:
		return StagePackage, perr
	case herr != nil:
		return StageDeploy, herr
	case perr != nil:
		return StagePackage, perr
	}
	r.res.VersionID = vid
	r.stage(StageDone, "version %s", vid)
	return "", nil
}

// clean empties dir as the build uid.
func (r *run) clean(ctx context.Context, dir string) error {
	exit, err := r.p.Sandbox.Run(ctx, r.t, sandbox.Spec{Mode: sandbox.ModeClean, Target: dir}, nil, io.Discard)
	if err == nil && exit.Code != 0 {
		err = fmt.Errorf("exit code %d", exit.Code)
	}
	if err != nil {
		return fmt.Errorf("empty %s: %w", filepath.Base(dir), err)
	}
	return nil
}

// du returns the bytes below dir, counted as the build uid.
func (r *run) du(ctx context.Context, dir string) (int64, error) {
	var out bytes.Buffer
	exit, err := r.p.Sandbox.Run(ctx, r.t, sandbox.Spec{Mode: sandbox.ModeDU, Target: dir}, nil, &out)
	if err == nil && exit.Code != 0 {
		err = fmt.Errorf("exit code %d", exit.Code)
	}
	if err != nil {
		return 0, err
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var u sandbox.Usage
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &u); err != nil {
		return 0, fmt.Errorf("du: %w", err)
	}
	return u.Bytes, nil
}

// watchDisk sums src, tmp and home every half minute and cancels the build above workspace_max_mb + cache_max_mb
// (r.errDisk). A folder du cannot measure counts as over the limit.
func (r *run) watchDisk(ctx context.Context) (stop func()) {
	limit := int64(r.set.WorkspaceMaxMB+r.set.CacheMaxMB) << 20
	wctx, wcancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(r.p.unit() / 2)
		defer tick.Stop()
		for {
			select {
			case <-wctx.Done():
				return
			case <-tick.C:
			}
			var sum int64
			for _, d := range []string{r.ws.Src, r.ws.Tmp, r.ws.Home} {
				n, err := r.du(wctx, d)
				var le *apps.LaunchError
				if errors.As(err, &le) && le.Code == sandbox.ExitMode {
					n = limit + 1 // a folder du could not read (mode du failed)
				}
				sum += n
			}
			if sum > limit {
				r.cancel(r.errDisk)
				return
			}
		}
	}()
	return func() {
		wcancel()
		<-done
	}
}

// sweeps reports whether leftover processes of the build are ended (site builds and app preview builds; a production
// app build runs as the app uid, whose processes are the app's instances).
func (r *run) sweeps() bool { return r.t.Kind == TargetSite || r.t.PreviewSlug != "" }

func (r *run) sweep() {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.parent), r.p.unit())
	defer cancel()
	if n, err := r.p.Sandbox.Sweep(ctx, r.t); err != nil {
		r.log.Note(r.cur, "stopping leftover build processes failed: %v", err)
	} else if n > 0 {
		r.log.Note(r.cur, "stopped %d leftover build processes", n)
	}
}

// previewReleaser is the optional part of Sandbox that gives back the row and uid slot of an app preview whose first
// build did not deploy (apps.Service.ReleaseFailedPreview; a preview with a version is kept).
type previewReleaser interface {
	ReleaseFailedAppPreview(ctx context.Context, appID, slug string) error
}

func (r *run) releasePreview() {
	rel, ok := r.p.Sandbox.(previewReleaser)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.parent), 10*r.p.unit())
	defer cancel()
	if err := rel.ReleaseFailedAppPreview(ctx, r.t.ID, r.t.PreviewSlug); err != nil {
		r.log.Note(r.cur, "cleanup: removing the preview that never deployed failed: %v", err)
	}
}

// afterBuild runs after every sandboxed build, also a cancelled one: leftover processes of a site or app preview
// build are stopped, src and tmp emptied, and the cache in home emptied above cache_max_mb (Ruling 7).
func (r *run) afterBuild() {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.parent), 10*r.p.unit())
	defer cancel()
	if r.sweeps() {
		r.sweep()
	}
	for _, d := range []string{r.ws.Src, r.ws.Tmp} {
		if err := r.clean(ctx, d); err != nil {
			r.log.Note(r.cur, "cleanup: %v", err)
		}
	}
	limit := int64(r.set.CacheMaxMB) << 20
	n, err := r.du(ctx, r.ws.Home)
	why := fmt.Sprintf("%d MB is above the limit of %d MB (cache_max_mb)", n>>20, r.set.CacheMaxMB)
	var le *apps.LaunchError
	switch {
	case errors.As(err, &le) && le.Code == sandbox.ExitMode:
		n, why = limit+1, "a folder in it could not be measured" // never kept unmeasured
	case err != nil:
		r.log.Note(r.cur, "cleanup: measuring the build cache failed: %v", err)
		return
	}
	if n > limit {
		if err := r.clean(ctx, r.ws.Home); err != nil {
			r.log.Note(r.cur, "cleanup: %v", err)
			return
		}
		r.log.Note(r.cur, "build cache emptied: %s", why)
	}
}

// cut returns s cut to at most max runes.
func cut(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max])
}
