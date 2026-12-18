package apps

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/runtimes"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// Backups of app files (P18): the backup packs the folders as the app uid (PackFolder), a restore leaves one tar per
// folder in Options.RestoredDir (<data>/restore/apps-pending/<app id>/{data.tar,versions/<vid>.tar}), which Load
// extracts as the app uid (loadRestored). Runtimes are not in backups: Run installs every missing runtime an app uses
// (reinstallRuntimes) and starts the app once it is ready.

// packOutput is the out of a mode pack run: the tar to w, the notes to notes.
type packOutput struct {
	w     io.Writer
	notes io.Writer
}

func (p packOutput) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p packOutput) Notes() io.Writer            { return p.notes }

// packSpec is the spec of a backup pack: target (dir or below it), entries removed meanwhile skipped.
func packSpec(dir, target string) sandbox.Spec {
	return sandbox.Spec{Mode: sandbox.ModePack, Dir: dir, Target: target, PackSkipGone: true,
		Limits: limitsOf(DefaultConfig(RuntimeNode))}
}

func packResult(exit Exit, err error) error {
	switch {
	case err != nil:
		return err
	case exit.Signal != "":
		return fmt.Errorf("apps: pack ended by %s", exit.Signal)
	case exit.Code != 0:
		return fmt.Errorf("apps: pack exit code %d", exit.Code)
	}
	return nil
}

// PackFolder writes a tar of target (dir or a folder below it, both inside the app's folder) as the app uid to w; notes
// gets one line per skipped entry (backup.AppFiles). The app's uid sweeps wait while it runs. ErrDisabled outside
// apps mode.
func (s *Service) PackFolder(ctx context.Context, appID string, uid int, dir, target string, w, notes io.Writer) error {
	if !s.available {
		return ErrDisabled
	}
	a := App{ID: appID, UID: uid}
	return packResult(s.runModeAs(ctx, appID, a, packSpec(dir, target), nil, packOutput{w, notes}))
}

// PackFolderWith is PackFolder through an executor without a service (npme backup --apps, a second process next to
// npme serve).
func PackFolderWith(ctx context.Context, ex Executor, appID string, uid int, dir, target string, w, notes io.Writer) error {
	a := App{ID: appID, UID: uid}
	return packResult(ex.RunMode(ctx, a, packSpec(dir, target), nil, packOutput{w, notes}))
}

// restoreDataLimits bound the extraction of a restored data folder (it came from this instance's own backup).
var restoreDataLimits = sites.Limits{MaxFiles: 5_000_000, MaxBytes: 1 << 40, Symlinks: true, KeepExec: true, NoStrip: true}

// restoreVersionLimits are the app limits without stripping a top folder (the backup holds the extracted layout).
func restoreVersionLimits() sites.Limits {
	lim := sites.AppLimits
	lim.NoStrip = true
	return lim
}

// loadRestored extracts the app files a restore left (Ruling P18-1): per app first the data folder (emptied as the
// app uid, then extracted and merged into it), then each version that has no files yet (a new version folder, the
// Laravel storage folder linked again). A version that fails is marked failed. The tars are removed afterwards; a
// tar of an app or version without a row is dropped.
func (s *Service) loadRestored(ctx context.Context, list []App) {
	root := s.restoredDir
	if root == "" {
		return
	}
	ents, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		s.log.Error("reading the app files of a restore failed", "dir", root, "error", err)
		return
	}
	byID := map[string]App{}
	for _, a := range list {
		byID[a.ID] = a
	}
	for _, e := range ents {
		dir := filepath.Join(root, e.Name())
		a, ok := byID[e.Name()]
		if !ok || !e.IsDir() {
			if err := os.RemoveAll(dir); err != nil {
				s.log.Warn("removing restored app files without an app failed", "path", dir, "error", err)
			}
			continue
		}
		s.restoreApp(ctx, a, dir)
		if err := os.RemoveAll(dir); err != nil {
			s.log.Warn("removing the restored app files failed", "path", dir, "error", err)
		}
	}
	if err := os.Remove(root); err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.log.Warn("removing the folder of the restored app files failed", "path", root, "error", err)
	}
}

func (s *Service) restoreApp(ctx context.Context, a App, dir string) {
	dirs := s.layout.Dirs(a, "")
	if tarPath := filepath.Join(dir, "data.tar"); isFile(tarPath) {
		s.removeOwned(ctx, a, dirs.Data, false)
		spec := sandbox.Spec{Mode: sandbox.ModeExtract, ExtractDst: filepath.Join(dirs.Data, ".npme-restore"),
			ExtractLimits: restoreDataLimits, ExtractMerge: true}
		if emptyTar(tarPath) {
			s.log.Info("app data restored from a backup (empty data folder)", "app", a.Name)
		} else if err := s.extractTar(ctx, a, tarPath, spec); err != nil {
			s.log.Error("restoring the data folder of an app failed; it is empty", "app", a.Name, "error", err)
			s.npmeLine(a.ID, "restore: the data folder could not be restored: "+shortErr(err))
		} else {
			s.log.Info("app data restored from a backup", "app", a.Name)
		}
	}
	vents, _ := os.ReadDir(filepath.Join(dir, "versions"))
	for _, ve := range vents {
		vid, ok := strings.CutSuffix(ve.Name(), ".tar")
		if !ok || !ve.Type().IsRegular() {
			continue
		}
		v, err := s.repo.Version(ctx, s.st.DB, a.ID, vid)
		if err != nil || v.ID != vid || v.PreviewSlug != "" {
			continue // no such version (deleted meanwhile)
		}
		vdir := s.layout.VersionDir(a.ID, vid)
		if isDir(filepath.Join(vdir, "app")) {
			continue // the live copy of the same version is still there (versions never change)
		}
		if !gone(vdir) {
			s.removeVersionFiles(ctx, a, vid)
		}
		err = s.layout.NewVersionDir(a, vid)
		if err == nil {
			spec := sandbox.Spec{Mode: sandbox.ModeExtract, ExtractDst: filepath.Join(vdir, "app"), ExtractLimits: restoreVersionLimits()}
			if a.Runtime == RuntimePHP {
				spec.KeepStorage = s.layout.StorageDir(a.ID)
			}
			err = s.extractTar(ctx, a, filepath.Join(dir, "versions", ve.Name()), spec)
		}
		if err != nil {
			s.removeVersionFiles(ctx, a, vid)
			v.Status, v.Stage, v.Error = VersionFailed, StageExtract, shortErr(fmt.Errorf("restoring the files from the backup failed: %w", err))
			if uerr := s.repo.UpdateVersion(ctx, s.st.DB, v); uerr != nil {
				s.log.Error("storing a failed app version failed", "app", a.Name, "version", vid, "error", uerr)
			}
			s.log.Error("restoring an app version failed", "app", a.Name, "version", vid, "error", err)
			continue
		}
		s.log.Info("app version restored from a backup", "app", a.Name, "version", v.Number)
	}
}

// extractTar runs the extraction of the tar at p as the app uid.
func (s *Service) extractTar(ctx context.Context, a App, p string, spec sandbox.Spec) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	exit, err := s.runMode(ctx, a, spec, f, io.Discard)
	var le *LaunchError
	switch {
	case errors.As(err, &le):
		return errors.New(le.Text)
	case err != nil:
		return err
	case exit.Code != 0:
		return fmt.Errorf("exit code %d", exit.Code)
	}
	return nil
}

// emptyTar reports whether the tar at p has no entry (an empty data folder: the extraction would refuse it as no
// archive). An unreadable tar is not empty: the extraction names the error.
func emptyTar(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	_, err = tar.NewReader(f).Next()
	return err == io.EOF
}

func isFile(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular()
}

func isDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir()
}

// runtimeKey is one runtime version.
type runtimeKey struct {
	kind    runtimes.Kind
	version string
}

// missingRuntimes returns the runtimes the apps use that are not installed, with their apps.
func (s *Service) missingRuntimes(list []App) map[runtimeKey][]App {
	out := map[runtimeKey][]App{}
	if s.runtimes == nil {
		return out
	}
	for _, a := range list {
		if a.Runtime != RuntimeNode && a.Runtime != RuntimePHP || a.RuntimeVersion == "" {
			continue
		}
		k := runtimeKey{runtimes.Kind(a.Runtime), a.RuntimeVersion}
		if _, ok := s.runtimes.Dir(k.kind, k.version); !ok {
			out[k] = append(out[k], a)
		}
	}
	return out
}

// runtimeActor is the audit actor of the automatic runtime install.
var runtimeActor = Actor{Principal: authz.Principal{Kind: authz.PrincipalSystem, Label: "runtime reinstall"}, IP: "local"}

// reinstallRuntimes installs the missing runtimes one after another (download and verification as an install from
// the UI) and starts the apps of each runtime once it is installed (Ruling P18-2: runtimes are not in backups). A
// failed install is logged and written into the apps' logs; the apps stay stopped until an install from the UI.
func (s *Service) reinstallRuntimes(ctx context.Context, missing map[runtimeKey][]App) {
	keys := make([]runtimeKey, 0, len(missing))
	for k := range missing {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b runtimeKey) int {
		return strings.Compare(string(a.kind)+" "+a.version, string(b.kind)+" "+b.version)
	})
	for _, k := range keys {
		names := make([]string, 0, len(missing[k]))
		for _, a := range missing[k] {
			names = append(names, a.Name)
		}
		s.log.Info("installing a missing runtime the apps use", "kind", k.kind, "version", k.version, "apps", strings.Join(names, ", "))
		err := s.installAndWait(ctx, k)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.log.Error("installing a missing runtime failed; its apps stay stopped (install it under Apps → Runtimes)",
				"kind", k.kind, "version", k.version, "error", err)
			for _, a := range missing[k] {
				s.npmeLine(a.ID, fmt.Sprintf("runtime %s %s is missing and could not be installed: %s", k.kind, k.version, shortErr(err)))
			}
			continue
		}
		s.auditRuntime(ctx, runtimeActor, "runtime.installed", k.kind, k.version)
		for _, a := range missing[k] {
			cur, err := s.repo.Get(ctx, s.st.DB, a.ID)
			if err != nil || cur.DesiredState != DesiredRunning || cur.ActiveVersionID == "" || cur.StopReason != "" {
				continue
			}
			if run := s.runOf(a.ID); run != nil {
				run.sup.Start()
			}
			s.startPreviews(ctx, cur)
		}
	}
}

// installAndWait starts the install of k (waiting while another install runs) and waits until its row is installed or
// failed.
func (s *Service) installAndWait(ctx context.Context, k runtimeKey) error {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		err := s.runtimes.Install(ctx, k.kind, k.version)
		if err == nil {
			break
		}
		if !errors.Is(err, runtimes.ErrBusy) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
	for {
		if _, ok := s.runtimes.Dir(k.kind, k.version); ok {
			return nil
		}
		rows, err := s.runtimes.List(ctx)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if r.Kind == k.kind && r.Version == k.version && r.Status == runtimes.StatusFailed {
				return errors.New(r.Error)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// ---- folders outside <data>/apps (the app folders a restore moved aside) ----

// foreignRunner runs mode clean or du as an app uid on a folder below root (Runner.RunIn).
type foreignRunner interface {
	RunIn(ctx context.Context, uid int, root string, s sandbox.Spec, out io.Writer) (Exit, error)
}

// ForeignUsage returns the bytes below root, a folder of app folders outside <data>/apps (Ruling P18-4: the app
// folders a restore moved aside). Folders of an app uid are measured as that uid (sandbox du); complete is false when a
// part could not be measured (apps mode off, or an error).
func (s *Service) ForeignUsage(ctx context.Context, root string) (bytes int64, complete bool) {
	complete = true
	fr, ok := s.exec.(foreignRunner)
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			complete = false
			if p == root {
				return err
			}
			return nil
		}
		if d.IsDir() && p != root {
			if uid, owned := ownerUID(p); owned && appUID(uid) {
				if !s.available || !ok {
					complete = false
					return fs.SkipDir
				}
				var out strings.Builder
				exit, err := fr.RunIn(ctx, uid, root, sandbox.Spec{Mode: sandbox.ModeDU, Target: p}, &out)
				var u sandbox.Usage
				if err != nil || exit.Code != 0 || jsonLast(out.String(), &u) != nil {
					complete = false
				}
				bytes += u.Bytes
				return fs.SkipDir
			}
		}
		if d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				bytes += fi.Size()
			}
		}
		return nil
	})
	return bytes, complete
}

// RemoveForeign removes root (see ForeignUsage): every folder of an app uid is emptied as that uid first (sandbox
// clean), then npme removes the rest. Without apps mode a folder of an app uid cannot be emptied: ErrDisabled.
func (s *Service) RemoveForeign(ctx context.Context, root string) error {
	fr, ok := s.exec.(foreignRunner)
	var owned []struct {
		path string
		uid  int
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == root {
				return err
			}
			return nil // unreadable: an owned folder below a folder npme cannot list fails RemoveAll below
		}
		if d.IsDir() && p != root {
			if uid, o := ownerUID(p); o && appUID(uid) {
				owned = append(owned, struct {
					path string
					uid  int
				}{p, uid})
				return fs.SkipDir
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(owned) > 0 && (!s.available || !ok) {
		return fmt.Errorf("%w: the folders belong to app users; turn apps mode on (NPME_APPS=on) to delete them", ErrDisabled)
	}
	for _, o := range owned {
		exit, err := fr.RunIn(ctx, o.uid, root, sandbox.Spec{Mode: sandbox.ModeClean, Target: o.path}, io.Discard)
		if err == nil && exit.Code != 0 {
			err = fmt.Errorf("exit code %d", exit.Code)
		}
		if err != nil {
			return fmt.Errorf("apps: empty %s: %w", o.path, err)
		}
	}
	return os.RemoveAll(root)
}

// jsonLast decodes the last line of out (the usage line of mode du).
func jsonLast(out string, v any) error {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	return json.Unmarshal([]byte(lines[len(lines)-1]), v)
}
