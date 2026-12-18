package apps

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// App previews (P14 Rulings 17–20, P14-U): a preview is an extra instance of the app for one branch. It runs as its
// own uid from the app uid range (stored in app_previews), from its own copy of the version
// (<app>/previews/<slug>/versions/<vid>, extracted as the preview uid) with its own data, home and tmp folders, and
// gets only the variables marked preview. Production files are not readable by the preview uid and the preview's
// files not by the app uid, so no kernel feature beyond those of apps is needed. The version is also extracted as the
// app uid into <app>/versions/<vid>, so Activate can promote it like any version. A preview has a supervisor of its
// own (restart policy on-failure, no events) and its health marker <RunDir>/apps/<app id>~<slug>.up. It runs while
// the app should run: Start and Stop of the app start and stop its previews.

// previewKey is the key of preview slug of app appID in the service's maps (ports, locks, mode runs, supervisors).
func previewKey(appID, slug string) string { return appID + "~" + slug }

// previewMemoryLimitMB is the memory limit of the preview instances of an app with config c: preview_memory_mb,
// else memory_limit_mb (0 = none).
func previewMemoryLimitMB(c Config) int {
	if c.PreviewMemoryMB > 0 {
		return c.PreviewMemoryMB
	}
	return c.MemoryLimitMB
}

// previewApp is app a as preview p runs it: the preview's own uid, only the variables marked preview, and the
// preview limits (preview_memory_mb as memory limit, preview_connect_ports as connect ports) where the app sets them.
func previewApp(a App, p Preview) App {
	a.UID = p.UID
	a.Config.MemoryLimitMB = previewMemoryLimitMB(a.Config)
	if len(a.Config.PreviewConnectPorts) > 0 {
		a.Config.ConnectPorts = slices.Clone(a.Config.PreviewConnectPorts)
	}
	var env []EnvVar
	for _, e := range a.Env {
		if e.Preview {
			env = append(env, e)
		}
	}
	a.Env = env
	return a
}

// PreviewsAvailable reports whether app previews can be deployed: whenever apps can be used (a preview runs as its
// own uid, Ruling P14-U, so it needs no kernel feature beyond those of apps).
func (s *Service) PreviewsAvailable() (ok bool, reason string) {
	if !s.available {
		return false, s.reason
	}
	return true, ""
}

// Previews lists the previews of an app by slug with the state of their instances.
func (s *Service) Previews(ctx context.Context, ref string) ([]Preview, error) {
	a, err := s.resolve(ctx, ref)
	if err != nil {
		return nil, err
	}
	ps, err := s.repo.Previews(ctx, s.st.DB, a.ID)
	if err != nil {
		return nil, err
	}
	for i := range ps {
		ps[i].State = StateStopped
		if r := s.previewRun(previewKey(a.ID, ps[i].Slug)); r != nil {
			ps[i].State = r.sup.Snapshot().State
		}
	}
	return ps, nil
}

// DeployPreview stores the prebuilt archive f (spooled by the caller and positioned at its start; size and sum are
// its length and SHA-256 hex; the caller removes it) as the preview slug of branch. The archive is extracted as the
// app uid into <app>/versions/<vid> (Activate can promote it) and as the preview uid into the preview's own folder.
// Then the old instance of the preview stops, the preview row points to the new version (ChangeApps: nginx follows)
// and, while the app should run, the new instance starts (a changed port is stored through ChangeApps) and
// DeployPreview waits until it runs. An error after the version was stored says why the instance did not start; the
// version stays the preview's. The previous version of the preview is removed unless it was promoted. The first
// deploy of a slug takes a uid slot (MaxApps counts apps and previews; PreviewBuild may have taken it before). Preview
// deploys publish and resolve no event (Ruling 24). The app is claimed (ErrBusy) meanwhile. Errors as Upload; a
// refused archive stores nothing. The end of ctx (or Shutdown) stops the extraction and the wait for the instance;
// what was stored stays consistent.
func (s *Service) DeployPreview(ctx context.Context, actor Actor, ref, slug, branch string, f *os.File, size int64, sum string, o DeployOptions) (Version, error) {
	if err := s.mutable(); err != nil {
		return Version{}, err
	}
	if !validSource(o.Source) {
		return Version{}, fmt.Errorf("apps: unknown source %q", o.Source)
	}
	if err := sites.ValidateLabel(o.Label); err != nil {
		return Version{}, err
	}
	if err := sites.ValidatePreviewSlug(slug); err != nil {
		return Version{}, err
	}
	if err := validateBranch(branch); err != nil {
		return Version{}, err
	}
	a, err := s.resolve(ctx, ref)
	if err != nil {
		return Version{}, err
	}
	release, err := s.claim(a.ID, "preview")
	if err != nil {
		return Version{}, err
	}
	defer release()
	// A delete may have finished between resolve and the claim; none can start now.
	if a, err = s.repo.Get(ctx, s.st.DB, a.ID); err != nil {
		return Version{}, err
	}
	if err := s.layout.Ensure(a); err != nil {
		return Version{}, err
	}
	p, created, err := s.takePreview(ctx, a.ID, slug, branch)
	if err != nil {
		return Version{}, err
	}
	// The preview row exists: its bookkeeping must not stop when the caller ends; the extraction and the wait do
	// (a git build stops at the shutdown of npme before the apps do).
	callerCtx := ctx
	ctx = context.WithoutCancel(ctx)
	stored := false
	defer func() {
		if created && !stored {
			if err := s.dropPreview(ctx, a, p); err != nil {
				s.log.Error("removing a preview whose first deploy failed failed", "app", a.Name, "preview", slug, "error", err)
			}
		}
	}()
	if err := s.layout.EnsurePreview(a.ID, slug, p.UID); err != nil {
		return Version{}, err
	}
	xctx, cancel := s.opContext(callerCtx)
	defer cancel()

	vid, err := newID()
	if err != nil {
		return Version{}, err
	}
	v := Version{
		ID: vid, AppID: a.ID, Source: o.Source, SourceRef: o.SourceRef, Label: o.Label, Status: VersionExtracting,
		SizeBytes: size, SHA256: sum, CreatedBy: createdBy(actor.Principal), PreviewSlug: slug,
	}
	if err := s.write(ctx, false, func(tx *sql.Tx) error { return s.repo.InsertVersion(ctx, tx, &v) }); err != nil {
		return Version{}, err
	}
	u, err := s.extractPreview(xctx, a, p, vid, f)
	if err == nil {
		v.Files, v.SizeBytes, v.Status = int(u.Files), u.Bytes, VersionReady
		err = s.repo.UpdateVersion(ctx, s.st.DB, v)
	}
	if err != nil {
		s.dropPreviewVersion(ctx, a, p, vid)
		return Version{}, err
	}
	s.versionReady(a, v, o.Lockfiles)
	s.auditLog(ctx, actor, "app.version_deployed", a.ID, map[string]any{
		"version_id": v.ID, "number": v.Number, "source": string(v.Source), "source_ref": v.SourceRef, "label": v.Label,
		"files": v.Files, "size_bytes": v.SizeBytes, "sha256": v.SHA256, "preview_slug": slug,
	})

	// The old instance stops first: both run as the preview uid with the same folders (Ruling 19).
	key := previewKey(a.ID, slug)
	r := s.previewRun(key)
	if r != nil {
		<-r.sup.Stop(0)
	}
	run := a.DesiredState == DesiredRunning && a.StopReason == ""
	old := p.VersionID
	p.Branch, p.VersionID = branch, vid
	err = s.hosts.ChangeApps(ctx, "app "+a.Name+" preview "+slug, func(ctx context.Context, tx *sql.Tx, _ hosts.State) error {
		return s.repo.PutPreview(ctx, tx, &p)
	})
	if err != nil {
		if cur, ferr := s.findPreview(ctx, a.ID, slug); ferr != nil || cur.VersionID != vid {
			p.VersionID = old
			s.dropPreviewVersion(ctx, a, p, vid)
			if r != nil && old != "" && run {
				r.sup.Start() // the old version again
			}
			return Version{}, err
		}
		// Stored, but nginx did not reload (nginx.reload_failed is raised by the proxy service).
		s.log.Error("app preview stored but nginx was not reloaded", "app", a.Name, "preview", slug, "error", err)
	}
	stored = true
	if old != "" && old != vid {
		s.dropPreviewVersion(ctx, a, p, old)
	}
	// A Stop of the app meanwhile wins (it does not take the claim).
	if cur, err := s.repo.Get(ctx, s.st.DB, a.ID); err != nil || cur.DesiredState != DesiredRunning || cur.StopReason != "" || !run {
		return v, nil
	}
	if r = s.ensurePreviewRun(a, p); r == nil {
		return v, nil // before Run or during Shutdown: Run starts it
	}
	if err := s.awaitPreview(xctx, a, r); err != nil {
		return v, fmt.Errorf("the preview did not start: %w", err)
	}
	return v, nil
}

// ListPreviewVersions lists the previews of every app that show a version (the security scan lists them; also outside
// apps mode).
func (s *Service) ListPreviewVersions(ctx context.Context) ([]sites.PreviewVersion, error) {
	ps, err := s.repo.AllPreviews(ctx, s.st.DB)
	if err != nil {
		return nil, err
	}
	out := make([]sites.PreviewVersion, 0, len(ps))
	for _, p := range ps {
		if p.VersionID == "" {
			continue
		}
		v, err := s.repo.Version(ctx, s.st.DB, p.AppID, p.VersionID)
		if errors.Is(err, ErrVersionNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, sites.PreviewVersion{TargetID: p.AppID, Slug: p.Slug, VersionID: v.ID,
			VersionLabel: strings.TrimSpace(fmt.Sprintf("#%d %s", v.Number, v.Label))})
	}
	return out, nil
}

// DeletePreview stops the preview slug of an app, removes its files and its row (its uid slot is free again) and its
// version unless that was promoted. ErrPreviewNotFound when the app has no such preview.
func (s *Service) DeletePreview(ctx context.Context, ref, slug string) error {
	if err := s.mutable(); err != nil {
		return err
	}
	a, err := s.resolve(ctx, ref)
	if err != nil {
		return err
	}
	release, err := s.claim(a.ID, "delete_preview")
	if err != nil {
		return err
	}
	defer release()
	p, err := s.findPreview(ctx, a.ID, slug)
	if err != nil {
		return err
	}
	return s.dropPreview(context.WithoutCancel(ctx), a, p)
}

func validateBranch(branch string) error {
	if branch == "" || len(branch) > 255 || !utf8.ValidString(branch) || strings.ContainsFunc(branch, unicode.IsControl) {
		return &hosts.ValidationError{Field: "branch", Reason: "must be 1–255 bytes of UTF-8 without control characters"}
	}
	return nil
}

// PreviewBuild is where and as whom a git build of an app preview runs (P14-U): the preview's own uid and its
// build workspace <preview>/build/{src,home,tmp}. Nothing of it is shared with production or another preview.
type PreviewBuild struct {
	UID                  int
	Root, Src, Home, Tmp string
}

// PrepareBuild prepares a git build of preview slug (branch) of app ref: it stores the preview (no version yet, with
// the smallest free uid slot; MaxApps counts it) when the slug has none, and creates the preview's folders and its
// build workspace. A preview whose first build fails gives its row and slot back through ReleaseFailedPreview.
func (s *Service) PrepareBuild(ctx context.Context, ref, slug, branch string) (PreviewBuild, error) {
	if err := s.mutable(); err != nil {
		return PreviewBuild{}, err
	}
	if err := sites.ValidatePreviewSlug(slug); err != nil {
		return PreviewBuild{}, err
	}
	if err := validateBranch(branch); err != nil {
		return PreviewBuild{}, err
	}
	a, err := s.resolve(ctx, ref)
	if err != nil {
		return PreviewBuild{}, err
	}
	if err := s.layout.Ensure(a); err != nil {
		return PreviewBuild{}, err
	}
	p, _, err := s.takePreview(ctx, a.ID, slug, branch)
	if err != nil {
		return PreviewBuild{}, err
	}
	if err := s.layout.EnsurePreview(a.ID, slug, p.UID); err != nil {
		return PreviewBuild{}, err
	}
	if err := s.layout.EnsurePreviewBuild(a.ID, slug, p.UID); err != nil {
		return PreviewBuild{}, err
	}
	root := s.layout.PreviewBuildDir(a.ID, slug)
	return PreviewBuild{UID: p.UID, Root: root, Src: filepath.Join(root, "src"), Home: filepath.Join(root, "home"),
		Tmp: filepath.Join(root, "tmp")}, nil
}

// releaseRetryEvery is the pause between tries of a ReleaseFailedPreview that found the app busy.
var releaseRetryEvery = 15 * time.Second

// ReleaseFailedPreview removes preview slug of app appID when it has no version yet (its first build failed): its
// row, its folders and its uid slot. A preview that serves a version, or one that is gone, is left alone. While
// another operation of the app runs (ErrBusy), it tries again every 15 s in the background until it gets the app or
// npme stops (the next start removes such a preview too) and returns nil.
func (s *Service) ReleaseFailedPreview(ctx context.Context, appID, slug string) error {
	if err := s.mutable(); err != nil {
		return err
	}
	release, err := s.claim(appID, "delete_preview")
	if errors.Is(err, ErrBusy) {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return ErrShuttingDown
		}
		s.wg.Add(1)
		s.mu.Unlock()
		s.log.Info("the app is busy: removing the preview that never deployed is tried again later", "app", appID, "preview", slug)
		go func() {
			defer s.wg.Done()
			t := time.NewTicker(releaseRetryEvery)
			defer t.Stop()
			for {
				select {
				case <-s.opCtx.Done():
					return
				case <-t.C:
				}
				rel, err := s.claim(appID, "delete_preview")
				if errors.Is(err, ErrBusy) {
					continue
				}
				if err != nil {
					return
				}
				err = s.releaseFailedPreview(s.opCtx, appID, slug)
				rel()
				if err != nil && s.opCtx.Err() == nil {
					s.log.Warn("removing the preview that never deployed failed", "app", appID, "preview", slug, "error", err)
				}
				return
			}
		}()
		return nil
	}
	if err != nil {
		return err
	}
	defer release()
	return s.releaseFailedPreview(ctx, appID, slug)
}

// releaseFailedPreview is ReleaseFailedPreview with the app claimed.
func (s *Service) releaseFailedPreview(ctx context.Context, appID, slug string) error {
	a, err := s.repo.Get(ctx, s.st.DB, appID)
	if err != nil {
		return err
	}
	p, err := s.findPreview(ctx, appID, slug)
	if errors.Is(err, ErrPreviewNotFound) || (err == nil && p.VersionID != "") {
		return nil
	}
	if err != nil {
		return err
	}
	return s.dropPreview(context.WithoutCancel(ctx), a, p)
}

// RunPreviewBuild is RunBuild for a git build of preview slug of app appID: it runs as the preview uid under the
// preview's key (the preview's tmp is not emptied and its uid not swept meanwhile; the memory guard of the preview
// cancels it). A build command connects to the app's preview_connect_ports when it sets them.
func (s *Service) RunPreviewBuild(ctx context.Context, appID, slug string, spec sandbox.Spec, stdin *os.File, out io.Writer) (Exit, error) {
	if !s.available {
		return Exit{}, ErrDisabled
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return Exit{}, ErrShuttingDown
	}
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	ctx, cancel := s.opContext(ctx)
	defer cancel()
	a, err := s.repo.Get(ctx, s.st.DB, appID)
	if err != nil {
		return Exit{}, err
	}
	p, err := s.findPreview(ctx, appID, slug)
	if err != nil {
		return Exit{}, err
	}
	if spec.Mode == sandbox.ModeBuild && len(a.Config.PreviewConnectPorts) > 0 {
		// the build pipeline set the app's connect_ports; a preview build connects to the preview's (DNS stays)
		ports := append(slices.Clone(a.Config.PreviewConnectPorts), 53)
		slices.Sort(ports)
		spec.ConnectPorts = slices.Compact(ports)
	}
	return s.runModeAs(ctx, previewKey(appID, slug), previewApp(a, p), spec, stdin, out)
}

// SweepPreviewBuild ends the processes of the preview uid that a git build of preview slug left behind: every
// process of the uid outside the tree of the preview's running instance. It does nothing while the preview's
// instance is starting.
func (s *Service) SweepPreviewBuild(ctx context.Context, appID, slug string) error {
	p, err := s.findPreview(ctx, appID, slug)
	if err != nil {
		return err
	}
	s.sweepOthers(previewKey(appID, slug), p.UID)
	return nil
}

// findPreview returns the preview slug of app appID (ErrPreviewNotFound).
func (s *Service) findPreview(ctx context.Context, appID, slug string) (Preview, error) {
	ps, err := s.repo.Previews(ctx, s.st.DB, appID)
	if err != nil {
		return Preview{}, err
	}
	for _, p := range ps {
		if p.Slug == slug {
			return p, nil
		}
	}
	return Preview{}, ErrPreviewNotFound
}

// previewVersions returns the versions the previews of an app run.
func (s *Service) previewVersions(ctx context.Context, appID string) (map[string]bool, error) {
	ps, err := s.repo.Previews(ctx, s.st.DB, appID)
	if err != nil {
		return nil, err
	}
	used := make(map[string]bool, len(ps))
	for _, p := range ps {
		if p.VersionID != "" {
			used[p.VersionID] = true
		}
	}
	return used, nil
}

// takePreview returns the preview slug of app appID, or stores a new one (no version, no port) with the smallest free
// uid slot; created says which. Under s.mu: uid slots are picked one at a time (like Create).
func (s *Service) takePreview(ctx context.Context, appID, slug, branch string) (p Preview, created bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, err = s.findPreview(ctx, appID, slug); !errors.Is(err, ErrPreviewNotFound) {
		return p, false, err
	}
	p = Preview{AppID: appID, Slug: slug, Branch: branch}
	if err := s.write(ctx, false, func(tx *sql.Tx) error { return s.repo.PutPreview(ctx, tx, &p) }); err != nil {
		return Preview{}, false, err
	}
	return p, true, nil
}

// extractPreview extracts f twice: as the app uid into <app>/versions/<vid> (promotable; the Laravel storage of
// production is linked only when it exists, so a branch never creates it) and as the preview uid into the preview's
// own copy (its Laravel storage is kept in the preview's data folder). It returns the usage of the first.
func (s *Service) extractPreview(ctx context.Context, a App, p Preview, vid string, f *os.File) (sandbox.Usage, error) {
	if err := s.layout.NewVersionDir(a, vid); err != nil {
		return sandbox.Usage{}, err
	}
	storage, previewStorage := "", ""
	if a.Runtime == RuntimePHP {
		if _, err := os.Lstat(s.layout.StorageDir(a.ID)); err == nil {
			storage = s.layout.StorageDir(a.ID)
		}
		previewStorage = filepath.Join(s.layout.PreviewDir(a.ID, p.Slug), "data", "storage")
	}
	u, err := s.extractInto(ctx, a.ID, a, s.layout.VersionDir(a.ID, vid), f, appLimits(a, true), storage)
	if err != nil {
		return sandbox.Usage{}, err
	}
	if err := s.layout.NewPreviewVersionDir(a.ID, p.Slug, vid, p.UID); err != nil {
		return sandbox.Usage{}, err
	}
	dirs := s.layout.PreviewDirs(a.ID, p.Slug, vid)
	if _, err := s.extractInto(ctx, previewKey(a.ID, p.Slug), previewApp(a, p), dirs.Version, f, appLimits(a, true), previewStorage); err != nil {
		return sandbox.Usage{}, err
	}
	return u, nil
}

// dropPreviewVersion removes the preview's copy of version vid and the version itself (row and files) unless it was
// promoted (its preview slug is cleared) or is the app's active or previous version.
func (s *Service) dropPreviewVersion(ctx context.Context, a App, p Preview, vid string) {
	s.removeOwnedAs(ctx, previewKey(a.ID, p.Slug), previewApp(a, p), s.layout.PreviewDirs(a.ID, p.Slug, vid).Version, true)
	cur, err := s.repo.Get(ctx, s.st.DB, a.ID)
	if err != nil {
		s.log.Error("removing a preview version failed", "app", a.Name, "version", vid, "error", err)
		return
	}
	v, err := s.repo.Version(ctx, s.st.DB, a.ID, vid)
	if err != nil {
		if errors.Is(err, ErrVersionNotFound) {
			s.removeVersionFiles(ctx, a, vid)
		} else {
			s.log.Error("removing a preview version failed", "app", a.Name, "version", vid, "error", err)
		}
		return
	}
	if v.PreviewSlug != p.Slug || v.ID == cur.ActiveVersionID || v.ID == cur.PreviousVersionID {
		return
	}
	if err := s.deleteVersions(ctx, a, []Version{v}); err != nil {
		s.log.Error("removing a preview version failed", "app", a.Name, "version", vid, "error", err)
	}
}

// dropPreview stops preview p, removes its files as its uid, then its row (nginx follows when it served) and its
// version (dropPreviewVersion). The uid slot is held until its processes are swept and its files are gone; when that
// fails it stays held until the next start (Load).
func (s *Service) dropPreview(ctx context.Context, a App, p Preview) error {
	key := previewKey(a.ID, p.Slug)
	s.holdUID(p.UID)
	s.mu.Lock()
	r := s.previewRuns[key]
	delete(s.previewRuns, key)
	s.mu.Unlock()
	if r != nil {
		<-r.sup.Stop(0)
		r.cancel()
		<-r.done
	}
	swept := s.sweepIfAlone(key, p.UID)
	s.removePreviewFiles(ctx, a, p.Slug, p.UID)
	if swept && gone(s.layout.PreviewDir(a.ID, p.Slug)) {
		defer s.releaseUID(p.UID) // after the row is gone (or kept: then the row holds the slot)
	} else {
		s.log.Warn("the uid of a deleted app preview stays reserved until its files are removed (tried again at the next start)", "app", a.Name, "preview", p.Slug, "uid", p.UID)
	}
	_ = os.Remove(s.layout.PreviewMarkerPath(a.ID, p.Slug))
	del := func(ctx context.Context, tx *sql.Tx) error { return s.repo.DeletePreview(ctx, tx, a.ID, p.Slug) }
	var err error
	if p.Port > 0 && p.VersionID != "" {
		err = s.hosts.ChangeApps(ctx, "app "+a.Name+" preview "+p.Slug+" delete", func(ctx context.Context, tx *sql.Tx, _ hosts.State) error {
			return del(ctx, tx)
		})
		if err != nil {
			if _, ferr := s.findPreview(ctx, a.ID, p.Slug); errors.Is(ferr, ErrPreviewNotFound) {
				s.log.Error("app preview deleted but nginx was not reloaded", "app", a.Name, "preview", p.Slug, "error", err)
				err = nil
			}
		}
	} else {
		err = s.write(ctx, false, func(tx *sql.Tx) error { return del(ctx, tx) })
	}
	if err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.appLocks, key)
	s.mu.Unlock()
	if p.VersionID != "" {
		s.dropPreviewVersion(ctx, a, p, p.VersionID)
	}
	return nil
}

// removePreviewFiles empties the folders of preview slug (also its build workspace) as its uid and removes the
// preview folder.
func (s *Service) removePreviewFiles(ctx context.Context, a App, slug string, uid int) {
	pa := a
	pa.UID = uid
	key := previewKey(a.ID, slug)
	dir := s.layout.PreviewDir(a.ID, slug)
	if ents, err := os.ReadDir(filepath.Join(dir, "versions")); err == nil {
		for _, e := range ents {
			s.removeOwnedAs(ctx, key, pa, filepath.Join(dir, "versions", e.Name()), true)
		}
	}
	for _, sub := range []string{"data", "home", "tmp", "build/src", "build/home", "build/tmp"} {
		s.removeOwnedAs(ctx, key, pa, filepath.Join(dir, sub), false)
	}
	if err := os.RemoveAll(dir); err != nil {
		s.log.Warn("removing the files of a preview failed (tried again at the next start)", "path", dir, "error", err)
	}
}

// loadPreviews prepares the previews of app a at start-up: a preview whose first deploy a restart interrupted is
// removed, the folders of the others are created, copies of other versions and folders without a preview row are
// removed, and so are preview versions no preview runs (a deploy interrupted by a restart).
func (s *Service) loadPreviews(ctx context.Context, a App) error {
	ps, err := s.repo.Previews(ctx, s.st.DB, a.ID)
	if err != nil {
		return err
	}
	known, used := map[string]bool{}, map[string]bool{}
	for _, p := range ps {
		if p.VersionID == "" {
			if err := s.dropPreview(ctx, a, p); err != nil {
				s.log.Warn("removing an unfinished app preview failed", "app", a.Name, "preview", p.Slug, "error", err)
			}
			continue
		}
		known[p.Slug], used[p.VersionID] = true, true
		if err := s.layout.EnsurePreview(a.ID, p.Slug, p.UID); err != nil {
			s.log.Error("creating the folders of an app preview failed", "app", a.Name, "preview", p.Slug, "error", err)
			continue
		}
		versions := filepath.Join(s.layout.PreviewDir(a.ID, p.Slug), "versions")
		ents, err := os.ReadDir(versions)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if e.Name() != p.VersionID {
				s.removeOwnedAs(ctx, previewKey(a.ID, p.Slug), previewApp(a, p), filepath.Join(versions, e.Name()), true)
			}
		}
	}
	if ents, err := os.ReadDir(filepath.Join(s.layout.AppDir(a.ID), "previews")); err == nil {
		for _, e := range ents {
			if !known[e.Name()] {
				dir := s.layout.PreviewDir(a.ID, e.Name())
				uid := dirUID(dir)
				s.holdUID(uid)
				swept := appUID(uid) && s.sweepIfAlone(previewKey(a.ID, e.Name()), uid)
				s.removePreviewFiles(ctx, a, e.Name(), uid)
				if swept && gone(dir) {
					s.releaseUID(uid)
				}
			}
		}
	}
	vs, err := s.repo.Versions(ctx, s.st.DB, a.ID)
	if err != nil {
		return err
	}
	var drop []Version
	for _, v := range vs {
		if v.PreviewSlug != "" && !used[v.ID] && v.ID != a.ActiveVersionID && v.ID != a.PreviousVersionID {
			drop = append(drop, v)
		}
	}
	if len(drop) > 0 {
		return s.deleteVersions(ctx, a, drop)
	}
	return nil
}

// ---- preview instances ----

func (s *Service) previewRun(key string) *appRun {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.previewRuns[key]
}

// previewRunsOf returns the supervisors of the previews of an app.
func (s *Service) previewRunsOf(appID string) []*appRun {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*appRun
	for key, r := range s.previewRuns {
		if strings.HasPrefix(key, appID+"~") {
			out = append(out, r)
		}
	}
	return out
}

// cancelPreviewHeavy cancels the running builds and extractions of the previews of an app (their own uids) with
// ErrMemoryGuard and returns how many.
func (s *Service) cancelPreviewHeavy(appID string) int {
	s.mu.Lock()
	var keys []string
	for key := range s.heavy {
		if strings.HasPrefix(key, appID+"~") {
			keys = append(keys, key)
		}
	}
	s.mu.Unlock()
	n := 0
	for _, key := range keys {
		n += s.cancelHeavy(key)
	}
	return n
}

// stopPreviews asks every preview of an app to stop and returns the channels that close once they have.
func (s *Service) stopPreviews(appID string) []<-chan struct{} {
	var done []<-chan struct{}
	for _, r := range s.previewRunsOf(appID) {
		done = append(done, r.sup.Stop(0))
	}
	return done
}

// startPreviews starts every preview of app a that has a version (once Run has started).
func (s *Service) startPreviews(ctx context.Context, a App) {
	ps, err := s.repo.Previews(ctx, s.st.DB, a.ID)
	if err != nil {
		s.log.Error("listing the previews of an app failed; none is started", "app", a.Name, "error", err)
		return
	}
	for _, p := range ps {
		if p.VersionID == "" {
			continue
		}
		if r := s.ensurePreviewRun(a, p); r != nil {
			r.sup.Start()
		}
	}
}

// ensurePreviewRun creates and starts the supervisor of preview p of app a (once Run has started; nil before or
// after Shutdown): restart policy on-failure, no events, the preview's marker; its sweep ends the preview uid.
func (s *Service) ensurePreviewRun(a App, p Preview) *appRun {
	key := previewKey(a.ID, p.Slug)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runCtx == nil || s.closed {
		return nil
	}
	if r := s.previewRuns[key]; r != nil {
		return r
	}
	appID, slug, uid := a.ID, p.Slug, p.UID
	sup := NewSupervisor(key, RestartOnFailure, s.layout.PreviewMarkerPath(appID, slug), s.checker(a), Hooks{
		Start: func(ctx context.Context) (*Instance, error) { return s.previewStartHook(ctx, appID, slug) },
		Sweep: func() { s.sweepIfAlone(key, uid) },
	}, nil, s.log)
	if s.supTimings != nil {
		sup.m.timings = *s.supTimings
	}
	sup.Configure("", nil, s.startTimeoutOf(a), stopTimeoutOf(a))
	ctx, cancel := context.WithCancel(s.runCtx)
	r := &appRun{sup: sup, cancel: cancel, done: make(chan struct{})}
	s.previewRuns[key] = r
	s.runWG.Add(1)
	go func() {
		defer s.runWG.Done()
		defer close(r.done)
		sup.Run(ctx)
	}()
	return r
}

// previewStartHook starts an instance of a preview for its supervisor; a failure is also written to the app's log.
func (s *Service) previewStartHook(ctx context.Context, appID, slug string) (*Instance, error) {
	inst, err := s.startPreview(ctx, appID, slug)
	if err != nil {
		s.npmeLine(appID, "preview "+slug+": start failed: "+err.Error())
	}
	return inst, err
}

// startPreview starts the stored version of a preview on its stored port when that is free (else a new port is
// stored through ChangeApps first), as the preview uid with the preview's folders and variables.
func (s *Service) startPreview(ctx context.Context, appID, slug string) (*Instance, error) {
	if s.isClosed() {
		return nil, ErrShuttingDown
	}
	a, err := s.repo.Get(ctx, s.st.DB, appID)
	if err != nil {
		return nil, err
	}
	p, err := s.findPreview(ctx, appID, slug)
	if err != nil {
		return nil, err
	}
	if p.VersionID == "" {
		return nil, errors.New("the preview has no version")
	}
	v, err := s.repo.Version(ctx, s.st.DB, appID, p.VersionID)
	if err != nil {
		return nil, err
	}
	rt, err := s.runtimeDir(a)
	if err != nil {
		return nil, err
	}
	if err := s.layout.EnsurePreview(appID, slug, p.UID); err != nil {
		return nil, err
	}
	select {
	case s.startSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-s.startSlots }()
	key := previewKey(appID, slug)
	port, err := s.allocPort(ctx, key, p.Port)
	if err != nil {
		return nil, err
	}
	if port != p.Port {
		err := s.hosts.ChangeApps(ctx, "app "+a.Name+" preview "+slug+" port", func(ctx context.Context, tx *sql.Tx, _ hosts.State) error {
			return s.repo.SetPreviewPort(ctx, tx, appID, slug, port)
		})
		if err != nil {
			if cur, ferr := s.findPreview(ctx, appID, slug); ferr != nil || cur.Port != port {
				s.releasePort(port, nil)
				return nil, fmt.Errorf("store the port: %w", err)
			}
		}
	}
	pa := previewApp(a, p)
	return s.startOn(ctx, key, pa, v, rt, port, envList(pa.Env), s.layout.PreviewDirs(appID, slug, v.ID))
}

// awaitPreview starts the preview supervisor r and waits until its instance runs or its start failed.
func (s *Service) awaitPreview(ctx context.Context, a App, r *appRun) error {
	t0 := time.Now()
	r.sup.Start()
	limit := time.After(s.startTimeoutOf(a) + 30*time.Second)
	tick := time.NewTicker(max(s.poll/10, 10*time.Millisecond))
	defer tick.Stop()
	for {
		snap := r.sup.Snapshot()
		if !snap.Since.Before(t0) {
			switch snap.State {
			case StateRunning:
				return nil
			case StateBackoff, StateCrashed, StateStopped:
				msg := "the instance did not start"
				if snap.LastExit != nil {
					msg += " (" + exitText(*snap.LastExit) + ")"
				}
				return errors.New(msg)
			}
		}
		select {
		case <-tick.C:
		case <-limit:
			return errors.New("the instance did not become healthy in time")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
