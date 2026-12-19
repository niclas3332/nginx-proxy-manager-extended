package backup

import (
	"archive/tar"
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// App files in backups (P18): the active and previous version of every app (files/apps/<id>/versions/<vid>/app/…)
// and its data folder (files/apps/<id>/data/…). npme cannot read the app folders (they belong to the app uids), so
// AppFiles packs them as the app uid (sandbox mode pack). A restore never unpacks them as npme: Prepare writes one tar
// per folder into the stage (apps/<id>/data.tar, apps/<id>/versions/<vid>.tar), ApplyPending moves those to
// <data>/restore/apps-pending, and the apps service extracts them as the app uid at its next start (Load).

// AppFiles reads app folders for a backup.
type AppFiles interface {
	// Pack writes a tar of target, dir or a folder below dir, as the app's uid to w (sandbox mode pack, entries removed
	// meanwhile skipped); dir is a folder the app cannot replace. notes gets one line per skipped entry.
	Pack(ctx context.Context, appID string, uid int, dir, target string, w, notes io.Writer) error
}

// PendingAppsDir is the folder in <data>/restore that holds the app files of an applied restore until the apps service
// extracted them (<app id>/data.tar, <app id>/versions/<vid>.tar). removeStages keeps it.
const PendingAppsDir = "apps-pending"

// PendingAppsPath is <data>/restore/apps-pending.
func PendingAppsPath(dataDir string) string { return filepath.Join(dataDir, "restore", PendingAppsDir) }

// stageAppsDir is the folder of the app tars in a stage.
const stageAppsDir = "apps"

// appRow is an app of the config snapshot.
type appRow struct {
	id, active, previous string
	uid                  int
}

func appRows(ctx context.Context, q Querier) ([]appRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, uid, active_version_id, previous_version_id FROM apps ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("read apps: %w", err)
	}
	defer rows.Close()
	var out []appRow
	for rows.Next() {
		var a appRow
		if err := rows.Scan(&a.id, &a.uid, &a.active, &a.previous); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// appsDiskBytes estimates the app files of a backup: the stored size of every active and previous version plus the
// stored disk use of the apps (the data folders are not measured before the backup).
func appsDiskBytes(ctx context.Context, q Querier) int64 {
	var total int64
	for _, query := range []string{
		`SELECT SUM(size_bytes) FROM app_versions WHERE id IN (SELECT active_version_id FROM apps UNION SELECT previous_version_id FROM apps)`,
		`SELECT SUM(disk_bytes) FROM apps`,
	} {
		var n sql.NullInt64
		if err := q.QueryRowContext(ctx, query).Scan(&n); err == nil {
			total += n.Int64
		}
	}
	return total
}

// appsWalk adds the app files of apps to w: per app its data folder and its active and previous version. A folder
// that does not exist is skipped silently (an app never deployed); entries the pack skipped (links out of the folder,
// files removed meanwhile) and names a restore would refuse are missing lines. A failed pack fails the backup: a
// backup with half of an app's data would restore it silently broken.
func appsWalk(ctx context.Context, w *Writer, files AppFiles, dataDir string, apps []appRow) (AppsInfo, []string, error) {
	var info AppsInfo
	var missing []string
	appsDir := filepath.Join(dataDir, "apps")
	for _, a := range apps {
		if !siteIDRe.MatchString(a.id) {
			missing = append(missing, "apps/"+a.id+": not an app id")
			continue
		}
		appDir := filepath.Join(appsDir, a.id)
		base := "files/apps/" + a.id
		had := false
		if isDir(filepath.Join(appDir, "data")) {
			dir := filepath.Join(appDir, "data")
			if err := packInto(ctx, w, files, a, dir, dir, base+"/data", &info, &missing); err != nil {
				return info, missing, fmt.Errorf("app %s: data: %w", a.id, err)
			}
			info.Data++
			had = true
		}
		for _, vid := range []string{a.active, a.previous} {
			if vid == "" || !siteIDRe.MatchString(vid) || (vid == a.previous && a.previous == a.active) {
				continue
			}
			vdir := filepath.Join(appDir, "versions", vid)
			if !isDir(filepath.Join(vdir, "app")) {
				missing = append(missing, "apps/"+a.id+"/versions/"+vid+": no files")
				continue
			}
			prefix := base + "/versions/" + vid + "/app"
			// Dir is the version folder (the app uid's, 0750): <app>/versions is npme's with mode 0711, which the app
			// uid may pass through but not open. The app uid cannot rename the version folder (its parent is npme's).
			if err := packInto(ctx, w, files, a, vdir, filepath.Join(vdir, "app"), prefix, &info, &missing); err != nil {
				return info, missing, fmt.Errorf("app %s: version %s: %w", a.id, vid, err)
			}
			// A Laravel version links storage to <app>/data/storage (absolute, so the pack skips it): an empty storage
			// folder in the backup lets the restore link it again (the extraction's KeepStorage step).
			if t, err := os.Readlink(filepath.Join(vdir, "app", "storage")); err == nil && t == filepath.Join(appDir, "data", "storage") {
				if err := w.Dir(prefix + "/storage"); err != nil {
					return info, missing, err
				}
			}
			info.Versions++
			had = true
		}
		if had {
			info.Apps++
		}
	}
	return info, missing, nil
}

func isDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir()
}

// noteCounter counts the lines of the pack notes.
type noteCounter struct{ n int }

func (c *noteCounter) Write(p []byte) (int, error) {
	c.n += strings.Count(string(p), "\n")
	return len(p), nil
}

// packInto packs target as the app uid and copies its entries below prefix into w.
func packInto(ctx context.Context, w *Writer, files AppFiles, a appRow, dir, target, prefix string, info *AppsInfo, missing *[]string) error {
	if err := w.Dir(prefix); err != nil {
		return err
	}
	pr, pw := io.Pipe()
	notes := &noteCounter{}
	done := make(chan error, 1)
	go func() {
		err := files.Pack(ctx, a.id, a.uid, dir, target, pw, notes)
		_ = pw.CloseWithError(err)
		done <- err
	}()
	err := copyTar(w, tar.NewReader(bufio.NewReaderSize(pr, 256<<10)), prefix, info, missing)
	_ = pr.CloseWithError(errors.New("backup: the copy stopped"))
	perr := <-done
	if err == nil {
		err = perr
	}
	if err != nil {
		return err
	}
	if notes.n > 0 {
		*missing = append(*missing, fmt.Sprintf("%s: %d entries skipped (links out of the folder, other file types, or removed during the backup)",
			strings.TrimPrefix(prefix, "files/"), notes.n))
	}
	return nil
}

// copyTar copies the entries of a pack tar below prefix (archivable names only; links checked like a restore does).
func copyTar(w *Writer, tr *tar.Reader, prefix string, info *AppsInfo, missing *[]string) error {
	skip := func(rel, why string) {
		*missing = append(*missing, strings.TrimPrefix(prefix, "files/")+"/"+rel+": "+why)
	}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		rel := path.Clean(strings.TrimSuffix(h.Name, "/"))
		if rel == "." || !filepath.IsLocal(rel) {
			continue
		}
		if !archivable(rel) {
			skip(rel, "name not supported")
			continue
		}
		name := prefix + "/" + rel
		switch h.Typeflag {
		case tar.TypeDir:
			err = w.Dir(name)
		case tar.TypeSymlink:
			if checkLink(nil, rel, h.Linkname) != nil {
				skip(rel, "link leaves the folder")
				continue
			}
			err = w.Symlink(name, h.Linkname)
		case tar.TypeReg:
			mode := int64(0o644)
			if h.Mode&0o111 != 0 {
				mode = 0o755
			}
			if err = w.FileMode(name, h.Size, mode, tr); err == nil {
				info.Files++
				info.Bytes += h.Size
			}
		default:
			skip(rel, "file type not supported")
		}
		if err != nil {
			return err
		}
	}
}

// ---- restore side ----

// appSpools writes the app entries of an archive into one tar per folder in the stage.
type appSpools struct {
	root  *os.Root
	open  map[string]*appSpool
	order []string
}

type appSpool struct {
	f  *os.File
	bw *bufio.Writer
	tw *tar.Writer
}

func newAppSpools(root *os.Root) *appSpools {
	return &appSpools{root: root, open: map[string]*appSpool{}}
}

// spoolOf returns the stage tar of an entry and the entry's name inside it ("" for the folder itself); key "" means
// the entry is a folder above every root (files/apps, files/apps/<id>, …/versions, …/versions/<vid>).
func spoolOf(name string) (key, rel string) {
	parts := strings.Split(name, "/")
	base, _ := appBase(parts) // checked by checkEntry
	switch {
	case len(parts) < base:
		return "", ""
	case base == 4 && parts[3] == "data":
		return path.Join(stageAppsDir, parts[2], "data.tar"), strings.Join(parts[4:], "/")
	case base == 6:
		return path.Join(stageAppsDir, parts[2], "versions", parts[4]+".tar"), strings.Join(parts[6:], "/")
	}
	return "", ""
}

func (s *appSpools) add(e Entry, content io.Reader, check func(int64) error) error {
	key, rel := spoolOf(e.Name)
	if key == "" {
		return nil
	}
	sp := s.open[key]
	if sp == nil {
		if err := s.root.MkdirAll(path.Dir(key), 0o700); err != nil {
			return err
		}
		f, err := s.root.OpenFile(key, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		bw := bufio.NewWriterSize(f, 256<<10)
		sp = &appSpool{f: f, bw: bw, tw: tar.NewWriter(bw)}
		s.open[key] = sp
		s.order = append(s.order, key)
	}
	if rel == "" {
		return nil // the root folder itself: the restore creates it
	}
	h := &tar.Header{Name: rel, Typeflag: e.Type}
	switch e.Type {
	case tar.TypeDir:
		h.Name, h.Mode = rel+"/", 0o755
		return sp.tw.WriteHeader(h)
	case tar.TypeSymlink:
		h.Linkname, h.Mode = e.Target, 0o777
		return sp.tw.WriteHeader(h)
	}
	h.Size, h.Mode = e.Size, 0o644
	if e.Exec {
		h.Mode = 0o755
	}
	if err := sp.tw.WriteHeader(h); err != nil {
		return err
	}
	buf := make([]byte, 256<<10)
	for {
		n, rerr := content.Read(buf)
		if n > 0 {
			if err := check(int64(n)); err != nil {
				return err
			}
			if _, err := sp.tw.Write(buf[:n]); err != nil {
				return err
			}
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

// finish closes every tar (a complete tar ends with its trailer).
func (s *appSpools) finish() error {
	for _, k := range s.order {
		sp := s.open[k]
		err := sp.tw.Close()
		if err == nil {
			err = sp.bw.Flush()
		}
		if err == nil {
			err = sp.f.Sync()
		}
		if cerr := sp.f.Close(); err == nil {
			err = cerr
		}
		delete(s.open, k)
		if err != nil {
			return err
		}
	}
	return nil
}

// close closes what finish did not (an error path).
func (s *appSpools) close() {
	for _, sp := range s.open {
		_ = sp.f.Close()
	}
}

// hasPendingVersion reports whether a restore left the files of version vid of app id for the apps service.
func (e *Engine) hasPendingVersion(appID, vid string) bool {
	if !localName(appID) || !localName(vid) {
		return false
	}
	fi, err := os.Lstat(filepath.Join(PendingAppsPath(e.Paths.DataDir), appID, "versions", vid+".tar"))
	return err == nil && fi.Mode().IsRegular()
}

// moveAppFiles runs before the commit: the app tars of the stage move to <data>/restore/apps-pending. App files of an
// earlier restore that the apps service has not extracted yet are kept in the stage as apps-pending.old until the
// restore is done (a failed restore moves them back). Steps already done are skipped.
func (e *Engine) moveAppFiles(dir string) error {
	staged := filepath.Join(dir, stageAppsDir)
	pending := PendingAppsPath(e.Paths.DataDir)
	old := filepath.Join(dir, PendingAppsDir+".old")
	ok, err := exists(staged)
	if err != nil || !ok {
		return err // none, or moved before
	}
	if pOK, err := exists(pending); err != nil {
		return err
	} else if pOK {
		if oOK, err := exists(old); err != nil || oOK {
			return fmt.Errorf("%s and %s both exist", pending, old)
		}
		if err := os.Rename(pending, old); err != nil {
			return err
		}
	}
	return os.Rename(staged, pending)
}

// unmoveAppFiles undoes moveAppFiles after a failed restore.
func (e *Engine) unmoveAppFiles(dir string) error {
	staged := filepath.Join(dir, stageAppsDir)
	pending := PendingAppsPath(e.Paths.DataDir)
	old := filepath.Join(dir, PendingAppsDir+".old")
	sOK, err := exists(staged)
	if err != nil {
		return err
	}
	if !sOK {
		if pOK, err := exists(pending); err != nil {
			return err
		} else if pOK {
			if err := os.Rename(pending, staged); err != nil {
				return err
			}
		}
	}
	if oOK, err := exists(old); err != nil || !oOK {
		return err
	}
	if pOK, err := exists(pending); err != nil || pOK {
		return errors.Join(err, fmt.Errorf("%s exists", pending))
	}
	return os.Rename(old, pending)
}

// stageHasAppFiles reports whether a stage holds app tars.
func stageHasAppFiles(dir string) bool {
	ents, err := os.ReadDir(filepath.Join(dir, stageAppsDir))
	return err == nil && len(ents) > 0 || err != nil && !errors.Is(err, fs.ErrNotExist)
}
