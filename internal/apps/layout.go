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

// NewVersionDir creates the empty version folder <vid> for the launcher's extraction: mkdir, then chmod to setgid +
// 0750 (Go's 0o2750 literal has no setgid meaning and mkdir ignores S_ISGID), then chown to app uid : G. The chmod
// comes first: after the chown npme no longer owns the folder (no CAP_FOWNER); Linux keeps setgid across chown. The
// setgid bit gives every extracted file group G, so nginx (uid U, gid G) can read PHP static files.
func (l Layout) NewVersionDir(a App, vid string) error {
	p := l.VersionDir(a.ID, vid)
	if err := os.Mkdir(p, 0o750); err != nil {
		return fmt.Errorf("apps: version folder: %w", err)
	}
	if err := os.Chmod(p, os.ModeSetgid|0o750); err != nil {
		return fmt.Errorf("apps: version folder: %w", err)
	}
	if err := l.chown(p, a.UID, l.GID); err != nil {
		return fmt.Errorf("apps: version folder: %w", err)
	}
	return nil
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
