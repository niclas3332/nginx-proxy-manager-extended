package apps

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// Layout is the file layout of apps mode (Ruling 12). AppsDir = <data>/apps, RunDir = npme's run folder (health
// markers in <RunDir>/apps), RuntimesDir = <data>/runtimes, BuildsDir = <data>/builds (P14 git build workspaces; the
// sandbox may read and write below it), GID = npme's gid (G).
type Layout struct {
	AppsDir, RunDir, RuntimesDir, BuildsDir string
	GID                                     int
	// Chown gives a folder npme just created to an app uid; nil = os.Chown. The in-process test executor
	// (appstest) sets a no-op: outside apps mode npme may not chown.
	Chown func(path string, uid, gid int) error
}

// AppDir is <data>/apps/<id>.
func (l Layout) AppDir(id string) string { return filepath.Join(l.AppsDir, id) }

// VersionDir is <data>/apps/<app id>/versions/<vid>; the launcher extracts the upload into its folder "app".
func (l Layout) VersionDir(appID, vid string) string {
	return filepath.Join(l.AppDir(appID), "versions", vid)
}

// StorageDir is <data>/apps/<id>/data/storage: the storage folder of a Laravel app, kept across versions
// (Ruling P13-L).
func (l Layout) StorageDir(id string) string { return filepath.Join(l.AppDir(id), "data", "storage") }

// LogsDir is <data>/apps/<id>/logs (app.log and the build logs).
func (l Layout) LogsDir(id string) string { return filepath.Join(l.AppDir(id), "logs") }

// MarkerPath is <RunDir>/apps/<id>.up: nginx routes to the app only while it exists.
func (l Layout) MarkerPath(id string) string { return filepath.Join(l.RunDir, "apps", id+".up") }

// InstanceDirs are the folders of one instance: Version is the version folder (the code is in its folder "app"),
// Data, Home and Tmp are writable, Marker is the health marker (nginx routes to the instance only while it exists).
type InstanceDirs struct{ Version, Data, Home, Tmp, Marker string }

// Dirs are the folders of a production instance of version vid of app a: <app>/versions/<vid>, <app>/{data,home,tmp}
// and <RunDir>/apps/<id>.up.
func (l Layout) Dirs(a App, vid string) InstanceDirs {
	dir := l.AppDir(a.ID)
	return InstanceDirs{
		Version: l.VersionDir(a.ID, vid), Data: filepath.Join(dir, "data"), Home: filepath.Join(dir, "home"),
		Tmp: filepath.Join(dir, "tmp"), Marker: l.MarkerPath(a.ID),
	}
}

// PreviewDir is <data>/apps/<app id>/previews/<slug> (P14).
func (l Layout) PreviewDir(appID, slug string) string {
	return filepath.Join(l.AppDir(appID), "previews", slug)
}

// PreviewMarkerPath is <RunDir>/apps/<app id>~<slug>.up.
func (l Layout) PreviewMarkerPath(appID, slug string) string {
	return filepath.Join(l.RunDir, "apps", appID+"~"+slug+".up")
}

// PreviewDirs are the folders of the preview slug of app appID running version vid: its own copy of the version in
// <preview>/versions/<vid> (extracted as the preview uid), <preview>/{data,home,tmp} and the marker <id>~<slug>.up.
func (l Layout) PreviewDirs(appID, slug, vid string) InstanceDirs {
	dir := l.PreviewDir(appID, slug)
	return InstanceDirs{
		Version: filepath.Join(dir, "versions", vid), Data: filepath.Join(dir, "data"), Home: filepath.Join(dir, "home"),
		Tmp: filepath.Join(dir, "tmp"), Marker: l.PreviewMarkerPath(appID, slug),
	}
}

func (l Layout) chown(path string, uid, gid int) error {
	if l.Chown != nil {
		return l.Chown(path, uid, gid)
	}
	return os.Chown(path, uid, gid)
}

// Ensure creates the folders of app a that are missing: <app> and <app>/versions (npme, 0711: traverse only),
// <app>/logs (npme, 0700), <app>/data (app uid and group G, 0710: nginx may pass through to the kept Laravel
// storage, Ruling P13-L; other apps may not) and <app>/{home,tmp} (app uid and gid, 0700). Only folders it creates
// are given to the app uid; existing ones are left as they are (never a chown over app content).
func (l Layout) Ensure(a App) error {
	dir := l.AppDir(a.ID)
	for _, d := range []struct {
		path  string
		mode  fs.FileMode
		owned bool // given to the app uid
		gid   int  // group of an owned folder
	}{
		{dir, 0o711, false, 0},
		{filepath.Join(dir, "versions"), 0o711, false, 0},
		{filepath.Join(dir, "logs"), 0o700, false, 0},
		{filepath.Join(dir, "data"), 0o710, true, l.GID},
		{filepath.Join(dir, "home"), 0o700, true, a.UID},
		{filepath.Join(dir, "tmp"), 0o700, true, a.UID},
	} {
		created, err := l.mkdir(d.path, d.mode)
		if err != nil {
			return err
		}
		if created && d.owned || d.owned && d.gid != a.UID && groupOf(d.path) != d.gid {
			// An existing data folder of an app created before Ruling P13-L has group = app gid: it gets group G (the
			// launcher's Laravel step sets 0710, as the app uid). Never recursive.
			if err := l.chown(d.path, a.UID, d.gid); err != nil {
				return fmt.Errorf("apps: chown %s: %w", d.path, err)
			}
		}
	}
	return nil
}

// EnsurePreview creates the folders of preview slug of app appID that are missing (Ensure of the app ran before):
// <app>/previews, <preview> and <preview>/versions (npme, 0711), <preview>/data (preview uid and group G, 0710) and
// <preview>/{home,tmp} (preview uid and gid, 0700). The preview uid owns nothing of production and production nothing
// of the preview (Ruling P14-U).
func (l Layout) EnsurePreview(appID, slug string, uid int) error {
	dir := l.PreviewDir(appID, slug)
	for _, d := range []struct {
		path  string
		mode  fs.FileMode
		owned bool
		gid   int
	}{
		{filepath.Dir(dir), 0o711, false, 0},
		{dir, 0o711, false, 0},
		{filepath.Join(dir, "versions"), 0o711, false, 0},
		{filepath.Join(dir, "data"), 0o710, true, l.GID},
		{filepath.Join(dir, "home"), 0o700, true, uid},
		{filepath.Join(dir, "tmp"), 0o700, true, uid},
	} {
		created, err := l.mkdir(d.path, d.mode)
		if err != nil {
			return err
		}
		if created && d.owned {
			if err := l.chown(d.path, uid, d.gid); err != nil {
				return fmt.Errorf("apps: chown %s: %w", d.path, err)
			}
		}
	}
	return nil
}

// PreviewBuildDir is <preview>/build, the workspace of the git builds of a preview (P14-U): src, home and tmp below
// it belong to the preview uid.
func (l Layout) PreviewBuildDir(appID, slug string) string {
	return filepath.Join(l.PreviewDir(appID, slug), "build")
}

// EnsurePreviewBuild creates the build workspace of preview slug: <preview>/build (npme, 0711) and its src, home and
// tmp (the preview uid, 0700). A folder npme still owns (an interrupted chown) is given to uid; a folder of any other
// owner is an error. Call it after EnsurePreview.
func (l Layout) EnsurePreviewBuild(appID, slug string, uid int) error {
	dir := l.PreviewBuildDir(appID, slug)
	if _, err := l.mkdir(dir, 0o711); err != nil {
		return err
	}
	for _, sub := range []string{"src", "home", "tmp"} {
		p := filepath.Join(dir, sub)
		created, err := l.mkdir(p, 0o700)
		if err != nil {
			return err
		}
		owner, _ := ownerUID(p)
		if !created && owner == uid {
			continue
		}
		if !created && owner != os.Getuid() {
			return fmt.Errorf("apps: %s belongs to uid %d, not to the preview uid %d", p, owner, uid)
		}
		if err := os.Chmod(p, 0o700); err != nil {
			return fmt.Errorf("apps: %w", err)
		}
		if err := l.chown(p, uid, uid); err != nil {
			return fmt.Errorf("apps: chown %s: %w", p, err)
		}
	}
	return nil
}

// NewVersionDir creates the empty version folder <vid> for the launcher's extraction: mkdir, then chmod to setgid +
// 0750 (Go's 0o2750 literal has no setgid meaning and mkdir ignores S_ISGID), then chown to app uid : G. The chmod
// comes first: after the chown npme no longer owns the folder (no CAP_FOWNER); Linux keeps setgid across chown. The
// setgid bit gives every extracted file group G, so nginx (uid U, gid G) can read PHP static files.
func (l Layout) NewVersionDir(a App, vid string) error {
	return l.newVersionDir(l.VersionDir(a.ID, vid), a.UID)
}

// NewPreviewVersionDir is NewVersionDir for the preview's own copy of version vid, owned by the preview uid.
func (l Layout) NewPreviewVersionDir(appID, slug, vid string, uid int) error {
	return l.newVersionDir(l.PreviewDirs(appID, slug, vid).Version, uid)
}

func (l Layout) newVersionDir(p string, uid int) error {
	if err := os.Mkdir(p, 0o750); err != nil {
		return fmt.Errorf("apps: version folder: %w", err)
	}
	if err := os.Chmod(p, os.ModeSetgid|0o750); err != nil {
		return fmt.Errorf("apps: version folder: %w", err)
	}
	if err := l.chown(p, uid, l.GID); err != nil {
		return fmt.Errorf("apps: version folder: %w", err)
	}
	return nil
}

// MigrateGroup gives the version folders of app appID and of its previews (with everything below them) and the data
// folders of its previews group G where they have another group: P18 moved nginx in apps mode to its own user, so G
// changed from npme's gid to the nginx gid (the production data folder is moved by Ensure). Only the group changes,
// never the owner; links are changed themselves, never followed. The in-process test executor (Chown set) skips it.
func (l Layout) MigrateGroup(appID string) error {
	if l.Chown != nil {
		return nil
	}
	dir := l.AppDir(appID)
	var errs []error
	data, _ := filepath.Glob(filepath.Join(dir, "previews", "*", "data"))
	for _, d := range data {
		if g := groupOf(d); g >= 0 && g != l.GID {
			errs = append(errs, os.Lchown(d, -1, l.GID))
		}
	}
	vs, _ := filepath.Glob(filepath.Join(dir, "versions", "*"))
	pvs, _ := filepath.Glob(filepath.Join(dir, "previews", "*", "versions", "*"))
	for _, root := range append(vs, pvs...) {
		if g := groupOf(root); g < 0 || g == l.GID {
			continue
		}
		// the version folder itself last: a walk that stops halfway is done again at the next start
		err := filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
			if err != nil || p == root {
				return err
			}
			return os.Lchown(p, -1, l.GID)
		})
		if err == nil {
			err = os.Lchown(root, -1, l.GID)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// mkdir creates path with mode (chmod after mkdir: the umask must not change it) and reports whether it did. An
// existing folder is kept; anything else at path is an error.
func (l Layout) mkdir(path string, mode fs.FileMode) (bool, error) {
	err := os.Mkdir(path, mode)
	if errors.Is(err, fs.ErrExist) {
		fi, err := os.Lstat(path)
		if err != nil {
			return false, fmt.Errorf("apps: %w", err)
		}
		if !fi.IsDir() {
			return false, fmt.Errorf("apps: %s exists and is not a folder", path)
		}
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("apps: %w", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		return false, fmt.Errorf("apps: %w", err)
	}
	return true, nil
}

// groupOf returns the group of path (not following a link), or -1.
func groupOf(path string) int {
	fi, err := os.Lstat(path)
	if err != nil {
		return -1
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Gid)
	}
	return -1
}
