package apps

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// Version statuses (Ruling 16) and the stage a failed version stopped at.
const (
	VersionExtracting = "extracting"
	VersionBuilding   = "building"
	VersionReady      = "ready"
	VersionFailed     = "failed"

	StageExtract = "extract"
	StageBuild   = "build"
	StageStart   = "start"  // deploy: the new instance did not start
	StageHealth  = "health" // deploy: the new instance did not become healthy
	StageSwitch  = "switch" // deploy: storing the switch (nginx) failed
)

const (
	maxBuildLog    = 5 << 20 // build-<vid>.log is cut here
	maxVersionErr  = 500     // characters of Version.Error
	buildLogPrefix = "build-"
)

// buildJob is one queued build. The app's claim passes to the job: release ends it.
type buildJob struct {
	appID, versionID string
	activate         bool
	actor            Actor
	release          func()
}

// readErrReader remembers the last read error that is not io.EOF.
type readErrReader struct {
	r   io.Reader
	err error
}

func (r *readErrReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if err != nil && err != io.EOF {
		r.err = err
	}
	return n, err
}

// spoolErr maps a Spool error: size and disk errors stay, a read error of the body becomes ErrUploadInterrupted.
func spoolErr(err, readErr error) error {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) || errors.Is(err, sites.ErrStorageFull) || readErr == nil {
		return err
	}
	return fmt.Errorf("%w: %v", ErrUploadInterrupted, readErr)
}

func validSource(src sites.Source) bool {
	switch src {
	case sites.SourceUpload, sites.SourceUploadURL, sites.SourcePush, sites.SourceGit:
		return true
	}
	return false
}

func createdBy(p authz.Principal) string {
	if p.Label != "" {
		return p.Label
	}
	return string(p.Kind)
}

// opContext is ctx, also cancelled when Shutdown begins.
func (s *Service) opContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.opCtx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

// Upload reads body (already limited by the caller), extracts it as the app uid in the sandbox and stores it as a
// new version: ready at once, or building when the app has a build command and the upload is not Prebuilt (the
// build is queued; ErrBuildBusy when 20 builds wait or run). With Activate the version goes live once ready
// (asynchronously, AppView.Deploy). The app is claimed (ErrBusy) until all of that has ended. Errors: *ArchiveError
// (422), *http.MaxBytesError (413), an error wrapping sites.ErrStorageFull (507), ErrUploadInterrupted (400),
// *hosts.ValidationError for the label. A refused archive is stored as a failed version (stage extract) and raises
// app.deploy_failed.
func (s *Service) Upload(ctx context.Context, actor Actor, ref string, body io.Reader, o DeployOptions) (Version, error) {
	return s.upload(ctx, actor, ref, o, func(tmp string) (*os.File, int64, string, func(), error) {
		rr := &readErrReader{r: body}
		f, size, sum, err := sites.Spool(rr, tmp)
		if err != nil {
			return nil, 0, "", nil, spoolErr(err, rr.err)
		}
		return f, size, sum, func() {
			f.Close()
			os.Remove(f.Name())
		}, nil
	}, false)
}

// UploadFile is Upload for an archive the caller has spooled itself (the Git build pipeline: its export may be as
// large as sites.AppLimits, more than the upload spool takes). f is positioned at its start, size and sum are its
// length and SHA-256 hex; the caller closes and removes it after UploadFile returned. Unlike Upload, the end of ctx
// also stops the extraction (a git build ends at the shutdown of npme before the apps do); the version is then
// stored as failed without app.deploy_failed.
func (s *Service) UploadFile(ctx context.Context, actor Actor, ref string, f *os.File, size int64, sum string, o DeployOptions) (Version, error) {
	return s.upload(ctx, actor, ref, o, func(string) (*os.File, int64, string, func(), error) {
		return f, size, sum, func() {}, nil
	}, true)
}

// spoolFunc returns the archive (spooled into tmp when it reads a body), its size and SHA-256 hex and its cleanup.
type spoolFunc func(tmp string) (f *os.File, size int64, sum string, cleanup func(), err error)

// upload stores an archive as a new version. With followCaller the extraction ends with ctx, else only on shutdown.
func (s *Service) upload(ctx context.Context, actor Actor, ref string, o DeployOptions, spool spoolFunc, followCaller bool) (Version, error) {
	if err := s.mutable(); err != nil {
		return Version{}, err
	}
	if !validSource(o.Source) {
		return Version{}, fmt.Errorf("apps: unknown source %q", o.Source)
	}
	if err := sites.ValidateLabel(o.Label); err != nil {
		return Version{}, err
	}
	a, err := s.Resolve(ctx, ref)
	if err != nil {
		return Version{}, err
	}
	release, err := s.claim(a.ID, "upload")
	if err != nil {
		return Version{}, err
	}
	handed := false // the claim passed to a build or a deploy
	defer func() {
		if !handed {
			release()
		}
	}()
	// A delete may have finished between Resolve and the claim; none can start now.
	if a, err = s.repo.Get(ctx, s.st.DB, a.ID); err != nil {
		return Version{}, err
	}
	build := a.Config.BuildCommand != "" && !o.Prebuilt
	if build && !o.DryRun {
		if !s.reserveBuild() {
			return Version{}, ErrBuildBusy
		}
		defer func() {
			if !handed {
				s.unreserveBuild()
			}
		}()
	}
	if o.BeforeRead != nil {
		if err := o.BeforeRead(); err != nil {
			return Version{}, err
		}
	}
	if err := s.layout.Ensure(a); err != nil {
		return Version{}, err
	}
	tmp := filepath.Join(s.layout.AppsDir, ".tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return Version{}, fmt.Errorf("apps: create %s: %w", tmp, err)
	}
	f, size, sum, cleanup, err := spool(tmp)
	if err != nil {
		return Version{}, err
	}
	defer cleanup()
	// The archive is spooled: extraction no longer depends on the request, only on shutdown (or on the caller).
	callerCtx, xbase := ctx, context.WithoutCancel(ctx)
	if followCaller {
		xbase = ctx
	}
	xctx, cancel := s.opContext(xbase)
	defer cancel()

	vid, err := newID()
	if err != nil {
		return Version{}, err
	}
	v := Version{
		ID: vid, AppID: a.ID, Source: o.Source, SourceRef: o.SourceRef, Label: o.Label, Status: VersionExtracting,
		SizeBytes: size, SHA256: sum, CreatedBy: createdBy(actor.Principal),
	}
	if o.DryRun {
		u, err := s.extract(xctx, a, vid, f, false, o.Prebuilt)
		s.removeVersionFiles(context.WithoutCancel(ctx), a, vid)
		if err != nil {
			return Version{}, err
		}
		v.ID, v.Status, v.Files, v.SizeBytes = "", VersionReady, int(u.Files), u.Bytes
		return v, nil
	}
	if err := s.write(ctx, false, func(tx *sql.Tx) error { return s.repo.InsertVersion(ctx, tx, &v) }); err != nil {
		return Version{}, err
	}
	// The version row exists: what follows must not stop when the request ends.
	ctx = context.WithoutCancel(ctx)
	u, xerr := s.extract(xctx, a, vid, f, true, o.Prebuilt)
	if xerr != nil {
		s.removeVersionFiles(ctx, a, vid)
		if s.opCtx.Err() != nil {
			return Version{}, xerr // shutdown: Load marks the version failed
		}
		v.Status, v.Stage, v.Error = VersionFailed, StageExtract, shortErr(xerr)
		if err := s.repo.UpdateVersion(ctx, s.st.DB, v); err != nil {
			s.log.Error("storing a failed app version failed", "app", a.Name, "version", v.ID, "error", err)
		}
		if followCaller && callerCtx.Err() != nil {
			return Version{}, xerr // the caller stopped (cancelled build): no event
		}
		s.deployFailed(a, v, StageExtract, xerr, "The live version did not change.")
		return Version{}, MarkEventSent(xerr)
	}
	v.Files, v.SizeBytes, v.Status = int(u.Files), u.Bytes, VersionReady
	if build {
		v.Status = VersionBuilding
	}
	if err := s.repo.UpdateVersion(ctx, s.st.DB, v); err != nil {
		s.removeVersionFiles(ctx, a, vid)
		return Version{}, err
	}
	if !build {
		s.versionReady(a, v, o.Lockfiles)
	}
	s.auditLog(ctx, actor, "app.version_deployed", a.ID, map[string]any{
		"version_id": v.ID, "number": v.Number, "source": string(v.Source), "source_ref": v.SourceRef, "label": v.Label,
		"files": v.Files, "size_bytes": v.SizeBytes, "sha256": v.SHA256, "activate": o.Activate,
	})
	switch {
	case build:
		s.setDeploy(a.ID, Deploy{VersionID: v.ID, Stage: DeployQueued, StartedAt: s.stamp()})
		s.enqueueBuild(buildJob{appID: a.ID, versionID: v.ID, activate: o.Activate, actor: actor, release: release})
		handed = true
	case o.Activate:
		s.prune(ctx, a.ID)
		handed = s.goSwitch(a.ID, v.ID, switchActivate, actor, release)
	default:
		s.prune(ctx, a.ID)
		now := s.stamp()
		s.setDeploy(a.ID, Deploy{VersionID: v.ID, Stage: DeployDone, StartedAt: now, FinishedAt: now})
	}
	return v, nil
}

// extract creates the version folder and extracts the spooled archive f into <vid>/app as the app uid. A Node
// archive needs package.json at its top (or in its only top folder); a PHP archive keeps an only top folder that is
// its document root (public/). A prebuilt archive (a Git build's packed output) keeps its layout as it is (NoStrip, no
// root file). With keep (not in a dry run) the storage folder of a Laravel app is kept in <app>/data/storage (Ruling
// P13-L).
func (s *Service) extract(ctx context.Context, a App, vid string, f *os.File, keep, prebuilt bool) (sandbox.Usage, error) {
	if err := s.layout.NewVersionDir(a, vid); err != nil {
		return sandbox.Usage{}, err
	}
	storage := ""
	if keep && a.Runtime == RuntimePHP {
		storage = s.layout.StorageDir(a.ID)
	}
	return s.extractInto(ctx, a.ID, a, s.layout.VersionDir(a.ID, vid), f, appLimits(a, prebuilt), storage)
}

// appLimits are the extraction limits of an archive of app a.
func appLimits(a App, prebuilt bool) sites.Limits {
	lim := sites.AppLimits
	switch {
	case prebuilt:
		lim.NoStrip = true
	case a.Runtime == RuntimeNode:
		lim.RootFile = "package.json"
	default:
		lim.KeepTop, _, _ = strings.Cut(a.Config.PHP.DocumentRoot, "/")
	}
	return lim
}

// extractInto extracts f into <versionDir>/app as a.UID under key (the app ID or a previewKey), keeping a Laravel
// storage folder in storage when it is set.
func (s *Service) extractInto(ctx context.Context, key string, a App, versionDir string, f *os.File, lim sites.Limits, storage string) (sandbox.Usage, error) {
	// The in-process executor reads f from its offset; f may be extracted twice (a preview).
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return sandbox.Usage{}, fmt.Errorf("apps: extract: %w", err)
	}
	var out bytes.Buffer
	spec := sandbox.Spec{Mode: sandbox.ModeExtract, ExtractDst: filepath.Join(versionDir, "app"), ExtractLimits: lim, KeepStorage: storage}
	exit, err := s.runModeAs(ctx, key, a, spec, f, &out)
	var le *LaunchError
	switch {
	case errors.As(err, &le) && le.Code == sandbox.ExitNoSpace:
		return sandbox.Usage{}, fmt.Errorf("%w: %s", sites.ErrStorageFull, le.Text)
	case errors.As(err, &le) && le.Code == sandbox.ExitMode:
		return sandbox.Usage{}, &ArchiveError{Reason: le.Text}
	case err != nil:
		return sandbox.Usage{}, fmt.Errorf("apps: extract: %w", err)
	case exit.Code != 0:
		return sandbox.Usage{}, fmt.Errorf("apps: extract: exit code %d", exit.Code)
	}
	var u sandbox.Usage
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &u); err != nil {
		return sandbox.Usage{}, fmt.Errorf("apps: extract: no usage line: %w", err)
	}
	return u, nil
}

// Build builds a version again (not the active one) with the app's build command; the build is queued. The version
// is building until the build ends, then ready or failed.
func (s *Service) Build(ctx context.Context, actor Actor, ref, versionRef string, dryRun bool) (Version, error) {
	if err := s.mutable(); err != nil {
		return Version{}, err
	}
	a, err := s.Resolve(ctx, ref)
	if err != nil {
		return Version{}, err
	}
	release, err := s.claim(a.ID, "build")
	if err != nil {
		return Version{}, err
	}
	handed := false
	defer func() {
		if !handed {
			release()
		}
	}()
	if a, err = s.repo.Get(ctx, s.st.DB, a.ID); err != nil {
		return Version{}, err
	}
	if a.Config.BuildCommand == "" {
		return Version{}, &hosts.ValidationError{Field: "build_command", Reason: "is empty: the app has nothing to build"}
	}
	v, err := s.repo.Version(ctx, s.st.DB, a.ID, versionRef)
	if err != nil {
		return Version{}, err
	}
	switch {
	case v.ID == a.ActiveVersionID:
		return Version{}, ErrVersionActive
	case v.Status == VersionExtracting || v.Status == VersionBuilding:
		return Version{}, ErrBusy
	case v.Status == VersionFailed && v.Stage == StageExtract:
		return Version{}, ErrNotReady // no files
	}
	if dryRun {
		return v, nil
	}
	if !s.reserveBuild() {
		return Version{}, ErrBuildBusy
	}
	v.Status, v.Stage, v.Error = VersionBuilding, "", ""
	v.BuildStartedAt, v.BuildFinishedAt = time.Time{}, time.Time{}
	if err := s.repo.UpdateVersion(ctx, s.st.DB, v); err != nil {
		s.unreserveBuild()
		return Version{}, err
	}
	s.setDeploy(a.ID, Deploy{VersionID: v.ID, Stage: DeployQueued, StartedAt: s.stamp()})
	s.enqueueBuild(buildJob{appID: a.ID, versionID: v.ID, actor: actor, release: release})
	handed = true
	s.auditLog(ctx, actor, "app.build_started", a.ID, map[string]any{"version_id": v.ID, "number": v.Number})
	return v, nil
}

func (s *Service) reserveBuild() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.buildCount >= maxQueuedBuilds {
		return false
	}
	s.buildCount++
	return true
}

func (s *Service) unreserveBuild() {
	s.mu.Lock()
	s.buildCount--
	s.mu.Unlock()
}

func (s *Service) enqueueBuild(j buildJob) {
	s.mu.Lock()
	s.builds = append(s.builds, j)
	s.mu.Unlock()
	select {
	case s.buildWake <- struct{}{}:
	default:
	}
}

// buildWorker runs the queued builds one after another (FIFO) until ctx ends. Builds still queued then keep their
// rows "building" (Load marks them failed at the next start).
func (s *Service) buildWorker(ctx context.Context) {
	for {
		s.mu.Lock()
		var job *buildJob
		if len(s.builds) > 0 && !s.closed {
			j := s.builds[0]
			s.builds = s.builds[1:]
			job = &j
		}
		s.mu.Unlock()
		if job == nil {
			select {
			case <-ctx.Done():
				s.mu.Lock()
				queued := s.builds
				s.builds = nil
				s.mu.Unlock()
				for _, j := range queued {
					j.release()
				}
				return
			case <-s.buildWake:
			}
			continue
		}
		s.runBuild(*job)
		s.unreserveBuild()
	}
}

// runBuild runs one build in the sandbox (mode build: nice 10, oom_score_adj 1000, timeout from the settings) with
// its output in build-<vid>.log, then marks the version ready (and activates it when asked) or failed.
func (s *Service) runBuild(j buildJob) {
	ctx := context.Background()
	handed := false
	defer func() {
		if !handed {
			j.release()
		}
	}()
	a, err := s.repo.Get(ctx, s.st.DB, j.appID)
	if err != nil {
		s.log.Error("app build: loading the app failed", "app_id", j.appID, "error", err)
		return
	}
	v, err := s.repo.Version(ctx, s.st.DB, a.ID, j.versionID)
	if err != nil {
		s.log.Error("app build: loading the version failed", "app", a.Name, "version", j.versionID, "error", err)
		return
	}
	st, err := s.repo.LoadSettings(ctx)
	if err != nil {
		st = DefaultSettings()
	}
	// One build at a time in the instance, git builds included (the deploy stays queued until then).
	releaseSlot, err := s.slot.Acquire(s.opCtx, fmt.Sprintf("app %s v%d", a.Name, v.Number))
	if err != nil {
		return // shutdown: Load marks the version failed at the next start
	}
	s.updateDeploy(a.ID, v.ID, func(d *Deploy) { d.Stage = DeployBuilding })
	v.BuildStartedAt = s.stamp()
	if err := s.repo.UpdateVersion(ctx, s.st.DB, v); err != nil {
		s.log.Error("app build: storing the start failed", "app", a.Name, "version", v.ID, "error", err)
	}
	exitErr := s.build(a, v, time.Duration(st.BuildTimeoutMinutes)*time.Minute)
	releaseSlot()
	if s.opCtx.Err() != nil {
		return // shutdown: Load marks the version failed at the next start
	}
	v.BuildFinishedAt = s.stamp()
	result := "ok"
	if exitErr != nil {
		result = "failed"
		v.Status, v.Stage, v.Error = VersionFailed, StageBuild, shortErr(exitErr)
	} else {
		v.Status = VersionReady
	}
	if s.metrics != nil {
		s.metrics.AppBuild(result)
	}
	if err := s.repo.UpdateVersion(ctx, s.st.DB, v); err != nil {
		s.log.Error("app build: storing the result failed", "app", a.Name, "version", v.ID, "error", err)
		return
	}
	if exitErr != nil {
		// The event first: finishDeploy wakes WaitDeploy, and a waiter must find the event already published (the
		// switch path does the same).
		s.deployFailed(a, v, StageBuild, exitErr, "The live version did not change.")
		s.finishDeploy(a.ID, v.ID, exitErr, j.release)
		return
	}
	s.versionReady(a, v, nil)
	s.prune(ctx, a.ID)
	if j.activate {
		handed = s.goSwitch(a.ID, v.ID, switchActivate, j.actor, j.release)
		return
	}
	s.finishDeploy(a.ID, v.ID, nil, j.release)
}

// versionReady tells the lockfile hook about a version that became ready (P15), also a preview version (P17b). The
// version's app folder (a preview's own copy for a preview version) is read only when the deploy brought no lockfiles
// of its own.
func (s *Service) versionReady(a App, v Version, lockfiles []lockfile.File) {
	info := lockfile.VersionInfo{TargetKind: lockfile.KindApp, TargetID: a.ID, VersionID: v.ID, Preview: v.PreviewSlug, Files: lockfiles}
	if lockfiles == nil {
		info.Dir = filepath.Join(s.layout.VersionDir(a.ID, v.ID), "app")
		if v.PreviewSlug != "" {
			info.Dir = filepath.Join(s.layout.PreviewDirs(a.ID, v.PreviewSlug, v.ID).Version, "app")
		}
	}
	s.lockHook.VersionReady(info)
}

// build runs the build command of a in version v's app folder.
func (s *Service) build(a App, v Version, timeout time.Duration) error {
	rt, err := s.runtimeDir(a)
	if err != nil {
		return err
	}
	logPath := filepath.Join(s.layout.LogsDir(a.ID), buildLogPrefix+v.ID+".log")
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("apps: build log: %w", err)
	}
	defer f.Close()
	dir := s.layout.AppDir(a.ID)
	appDir := filepath.Join(s.layout.VersionDir(a.ID, v.ID), "app")
	home, tmp := filepath.Join(dir, "home"), filepath.Join(dir, "tmp")
	env := append([]string{"PATH=" + rt + "/bin:/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + tmp, "CI=true"}, envList(a.Env)...)
	spec := sandbox.Spec{
		Mode: sandbox.ModeBuild, Dir: appDir, Argv: []string{"/bin/sh", "-c", a.Config.BuildCommand}, Env: env,
		RODirs: []string{rt}, RWDirs: []string{appDir, home, tmp}, ConnectPorts: a.Config.ConnectPorts,
	}
	// A Laravel version links storage to the kept folder: artisan storage:link, config:cache and view:cache write there.
	// The grant is the parent <app>/data, never the storage folder itself: the app may replace storage with a symlink
	// (to /, for example), and Landlock would follow it; <app>/data lives in npme's folder, so the app cannot replace it.
	if storage := s.layout.StorageDir(a.ID); a.Runtime == RuntimePHP {
		if target, err := os.Readlink(filepath.Join(appDir, "storage")); err == nil && target == storage {
			spec.RWDirs = append(spec.RWDirs, filepath.Dir(storage))
		}
	}
	ctx, cancel := context.WithTimeout(s.opCtx, timeout)
	defer cancel()
	exit, err := s.runMode(ctx, a, spec, nil, &capWriter{w: f, left: maxBuildLog})
	switch {
	case errors.Is(err, ErrMemoryGuard):
		_, _ = io.WriteString(f, "\nnpme: "+err.Error()+"\n")
		return err
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("the build did not finish within %d minutes", int(timeout/time.Minute))
	case err != nil:
		return err
	case exit.Signal != "":
		return fmt.Errorf("the build command was ended by %s", exit.Signal)
	case exit.Code != 0:
		return fmt.Errorf("the build command exited with code %d", exit.Code)
	}
	return nil
}

// capWriter writes up to left bytes, then one note, then nothing.
type capWriter struct {
	w    io.Writer
	left int
	cut  bool
}

func (c *capWriter) Write(p []byte) (int, error) {
	n := len(p)
	if c.cut {
		return n, nil
	}
	if len(p) > c.left {
		_, _ = c.w.Write(p[:c.left])
		_, _ = io.WriteString(c.w, "\nnpme: the build log was cut at 5 MiB\n")
		c.cut = true
		return n, nil
	}
	c.left -= len(p)
	_, _ = c.w.Write(p)
	return n, nil
}

// shortErr is err's text cut to 500 characters.
func shortErr(err error) string {
	msg := strings.ReplaceAll(err.Error(), "\n", " ")
	if r := []rune(msg); len(r) > maxVersionErr {
		msg = string(r[:maxVersionErr])
	}
	return msg
}

// Versions lists an app's versions, newest first.
func (s *Service) Versions(ctx context.Context, ref string) ([]Version, error) {
	a, err := s.Resolve(ctx, ref)
	if err != nil {
		return nil, err
	}
	return s.repo.Versions(ctx, s.st.DB, a.ID)
}

// BuildLog returns the build output of a version ("" when it was never built).
func (s *Service) BuildLog(ctx context.Context, ref, versionRef string) (string, error) {
	a, err := s.Resolve(ctx, ref)
	if err != nil {
		return "", err
	}
	v, err := s.repo.Version(ctx, s.st.DB, a.ID, versionRef)
	if err != nil {
		return "", err
	}
	f, err := os.Open(filepath.Join(s.layout.LogsDir(a.ID), buildLogPrefix+v.ID+".log"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxBuildLog+256))
	return string(b), err
}

// DeleteVersion deletes a version that is not active (ErrVersionActive) and not being extracted or built (ErrBusy).
// Deleting the previous version leaves the app without one (Rollback then gives ErrNoPrevious).
func (s *Service) DeleteVersion(ctx context.Context, actor Actor, ref, versionRef string, dryRun bool) (Version, error) {
	if err := s.mutable(); err != nil {
		return Version{}, err
	}
	a, err := s.Resolve(ctx, ref)
	if err != nil {
		return Version{}, err
	}
	release, err := s.claim(a.ID, "delete_version")
	if err != nil {
		return Version{}, err
	}
	defer release()
	if a, err = s.repo.Get(ctx, s.st.DB, a.ID); err != nil {
		return Version{}, err
	}
	v, err := s.repo.Version(ctx, s.st.DB, a.ID, versionRef)
	if err != nil {
		return Version{}, err
	}
	if v.ID == a.ActiveVersionID {
		return Version{}, ErrVersionActive
	}
	if v.Status == VersionExtracting || v.Status == VersionBuilding {
		return Version{}, ErrBusy
	}
	if used, err := s.previewVersions(ctx, a.ID); err != nil {
		return Version{}, err
	} else if used[v.ID] {
		return Version{}, ErrVersionActive // a preview runs it: DeletePreview removes it
	}
	if dryRun {
		return v, nil
	}
	if err := s.deleteVersions(ctx, a, []Version{v}); err != nil {
		return Version{}, err
	}
	s.auditLog(ctx, actor, "app.version_deleted", a.ID, map[string]any{"version_id": v.ID, "number": v.Number})
	return v, nil
}

// deleteVersions removes version rows (clearing previous_version_id when it is one of them) and then their files.
func (s *Service) deleteVersions(ctx context.Context, a App, vs []Version) error {
	err := s.write(ctx, false, func(tx *sql.Tx) error {
		cur, err := s.repo.Get(ctx, tx, a.ID)
		if err != nil {
			return err
		}
		clearPrev := false
		for _, v := range vs {
			if err := s.repo.DeleteVersion(ctx, tx, v.ID); err != nil {
				return err
			}
			clearPrev = clearPrev || v.ID == cur.PreviousVersionID
		}
		if !clearPrev {
			return nil
		}
		at := s.stamp()
		if cur.ActiveVersionID != "" {
			av, err := s.repo.Version(ctx, tx, a.ID, cur.ActiveVersionID)
			if err != nil {
				return err
			}
			if !av.ActivatedAt.IsZero() {
				at = av.ActivatedAt // keep the live version's activation time
			}
		}
		return s.repo.SetActive(ctx, tx, a.ID, cur.ActiveVersionID, "", at)
	})
	if err != nil {
		return err
	}
	ctx = context.WithoutCancel(ctx)
	for _, v := range vs {
		s.removeVersionFiles(ctx, a, v.ID)
		_ = os.Remove(filepath.Join(s.layout.LogsDir(a.ID), buildLogPrefix+v.ID+".log"))
	}
	return nil
}

// prune deletes the oldest versions beyond keep_versions, never the active, previous, extracting or building one.
// Preview versions are neither counted nor deleted (P14), nor is a version a preview runs. The caller holds the app's
// claim. Errors are only logged.
func (s *Service) prune(ctx context.Context, appID string) {
	a, err := s.repo.Get(ctx, s.st.DB, appID)
	if err != nil {
		s.log.Error("pruning app versions failed", "app_id", appID, "error", err)
		return
	}
	vs, err := s.repo.Versions(ctx, s.st.DB, appID)
	if err != nil {
		s.log.Error("pruning app versions failed", "app", a.Name, "error", err)
		return
	}
	used, err := s.previewVersions(ctx, appID)
	if err != nil {
		s.log.Error("pruning app versions failed", "app", a.Name, "error", err)
		return
	}
	var drop []Version
	i := 0
	for _, v := range vs {
		if v.PreviewSlug != "" {
			continue
		}
		if i >= a.Config.KeepVersions && v.ID != a.ActiveVersionID && v.ID != a.PreviousVersionID && !used[v.ID] &&
			v.Status != VersionExtracting && v.Status != VersionBuilding {
			drop = append(drop, v)
		}
		i++
	}
	if len(drop) == 0 {
		return
	}
	if err := s.deleteVersions(ctx, a, drop); err != nil {
		s.log.Error("pruning app versions failed", "app", a.Name, "error", err)
	}
}

// removeVersionFiles empties a version folder as the app uid (its files belong to the app) and removes the folder.
func (s *Service) removeVersionFiles(ctx context.Context, a App, vid string) {
	s.removeOwned(ctx, a, s.layout.VersionDir(a.ID, vid), true)
}

// removeAppFiles removes everything of an app: the folders of each preview as the preview's uid (previewUIDs, else
// the owner of its folders), then the app-owned folders as the app uid.
func (s *Service) removeAppFiles(ctx context.Context, a App, previewUIDs map[string]int) {
	dir := s.layout.AppDir(a.ID)
	if ents, err := os.ReadDir(filepath.Join(dir, "previews")); err == nil {
		for _, e := range ents {
			uid := previewUIDs[e.Name()]
			if uid == 0 {
				uid = dirUID(s.layout.PreviewDir(a.ID, e.Name()))
			}
			s.removePreviewFiles(ctx, a, e.Name(), uid)
		}
	}
	if ents, err := os.ReadDir(filepath.Join(dir, "versions")); err == nil {
		for _, e := range ents {
			s.removeVersionFiles(ctx, a, e.Name())
		}
	}
	for _, sub := range []string{"data", "home", "tmp"} {
		s.removeOwned(ctx, a, filepath.Join(dir, sub), false)
	}
	if err := os.RemoveAll(dir); err != nil {
		s.log.Error("removing the files of an app failed (tried again at the next start)", "app_id", a.ID, "error", err)
	}
}

// removeOwned empties dir with the sandbox mode clean as the app uid and, with remove, removes dir itself.
func (s *Service) removeOwned(ctx context.Context, a App, dir string, remove bool) {
	s.removeOwnedAs(ctx, a.ID, a, dir, remove)
}

// removeOwnedAs is removeOwned as a.UID under key (a previewKey for the folders of a preview).
func (s *Service) removeOwnedAs(ctx context.Context, key string, a App, dir string, remove bool) {
	if _, err := os.Lstat(dir); err != nil {
		return
	}
	if a.UID > UIDBase && a.UID <= UIDBase+maxSlot {
		exit, err := s.runModeAs(ctx, key, a, sandbox.Spec{Mode: sandbox.ModeClean, Target: dir}, nil, io.Discard)
		if err == nil && exit.Code != 0 {
			err = fmt.Errorf("exit code %d", exit.Code)
		}
		if err != nil {
			s.log.Warn("emptying an app folder failed", "path", dir, "error", err)
		}
	}
	if remove {
		if err := os.RemoveAll(dir); err != nil {
			s.log.Warn("removing an app folder failed (tried again at the next start)", "path", dir, "error", err)
		}
	}
}

// deployFailed publishes app.deploy_failed (key = app ID) and writes the reason into the app's log. note says what
// serves traffic now (it differs between a live switch and a start of a stopped app).
func (s *Service) deployFailed(a App, v Version, stage string, err error, note string) {
	msg := shortErr(err)
	s.npmeLine(a.ID, fmt.Sprintf("version %d: %s failed: %s", v.Number, stage, msg))
	s.mu.Lock()
	s.deployFailedOpen[a.ID] = true
	s.mu.Unlock()
	s.events.Publish(events.Event{
		Type: events.AppDeployFailed, Key: a.ID, HostIDs: s.hostIDs(context.Background(), a.ID),
		Title:   fmt.Sprintf("App deploy failed: %s #%d", a.Name, v.Number),
		Message: fmt.Sprintf("Version %d of %s failed at stage %s: %s %s", v.Number, a.Name, stage, msg, note),
		Fields: map[string]string{
			"app_id": a.ID, "app_name": a.Name, "version_id": v.ID, "version_number": fmt.Sprint(v.Number), "stage": stage, "error": msg,
		},
		Path: "/apps/" + a.ID,
		Time: s.now(),
	})
}
