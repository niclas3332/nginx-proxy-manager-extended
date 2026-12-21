package backup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/adminnet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// kv keys of the backup feature itself: a restore keeps the live values (F12).
const (
	StateKey       = "backup.state"
	LastRestoreKey = "backup.last_restore"
	// commitKey is written in the restore transaction with the stage id: a retry that finds it knows the
	// configuration is already restored and never moves site files back.
	commitKey = "backup.restore_stage"
)

// Texts of the app fix-up (Ruling 12).
const (
	appFilesMissing   = "Files are not part of backups: deploy this app again."
	appRestoredReason = "restored from a backup without app files"
)

// Result is the outcome of an applied restore, stored in kv backup.last_restore.
type Result struct {
	Status           string    `json:"status"` // ok | partial (config restored, analytics failed) | failed
	Backup           string    `json:"backup"`
	PreRestore       string    `json:"pre_restore"`
	Error            string    `json:"error"`
	At               time.Time `json:"at"`
	IncludeAnalytics bool      `json:"include_analytics"`
	// AppsMovedAside are the apps the backup does not have: their folders were moved to Path (Ruling C-1).
	AppsMovedAside []OrphanedApp `json:"apps_moved_aside,omitempty"`
	// NginxChecked is set by the first nginx apply after the restore (NoteNginxOutcome); Warning is its problem
	// code (nginx_config_invalid, nginx_reload_failed) and WarningDetail nginx's output, both empty when nginx
	// loaded the restored configuration (Ruling I-1).
	NginxChecked bool `json:"nginx_checked,omitempty"`
	// NginxPending is set when the result is stored after a restore that changed the configuration; the first nginx
	// apply clears it (NoteNginxOutcome).
	NginxPending  bool   `json:"nginx_pending,omitempty"`
	Warning       string `json:"warning,omitempty"`
	WarningDetail string `json:"warning_detail,omitempty"`
}

// OrphanedApp is an app of the live instance that the backup does not have. Without a row the apps service would
// delete its folder <data>/apps/<id> (with the app's own data) at the next start, so the restore moves the folder to
// Path in <data>/restore/orphaned-apps-<time> (Ruling C-1). Path is empty when the app has no folder.
type OrphanedApp struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path,omitempty"`
}

const (
	// orphanedPrefix names the folders in <data>/restore that hold moved app folders; removeStages keeps them.
	orphanedPrefix = "orphaned-apps-"
	// orphanedFile in the stage lists the apps the restore moves aside (written before the first move, so a failed
	// restore can move them back and a resumed one can report them).
	orphanedFile = "orphaned-apps.json"
	// maxWarningDetail caps the nginx output stored with a restore warning.
	maxWarningDetail = 4000
)

// ErrDatabaseUnreachable: ApplyPending could not open the database; it changed nothing and runs again at the next
// start.
var ErrDatabaseUnreachable = errors.New("restore: the database is not reachable")

// errCrash is returned by the applyFail test hook: ApplyPending stops as if the process died there.
var errCrash = errors.New("backup: simulated crash")

// ApplyPending runs a confirmed restore (Ruling 8) while npme does not serve and holds <data>/npme.lock. Without
// pending.json it removes every stage folder and returns false, nil. Each step checks its own state first, so a
// restore interrupted by a crash or a cancelled ctx keeps pending.json and completes at the next call. A failure
// before the commit moves the site files back, renames pending.json to failed-<time>.json and returns the error;
// after the commit the configuration stays restored (a failed analytics copy gives status partial). audit (may be
// nil) is called with the live store and the result once the restore is finished or failed.
func (e *Engine) ApplyPending(ctx context.Context, audit func(ctx context.Context, st *store.Store, p Pending, r Result)) (bool, error) {
	b, err := os.ReadFile(e.pendingPath())
	if errors.Is(err, fs.ErrNotExist) {
		return false, e.removeStages()
	}
	if err != nil {
		return false, fmt.Errorf("read the restore request: %w", err)
	}
	st, err := store.Open(ctx, e.DB.Driver, e.DB.DSN)
	if err != nil {
		// nothing changed yet; the next start tries again
		return false, fmt.Errorf("%w: %v", ErrDatabaseUnreachable, err)
	}
	defer st.Close()

	var p Pending
	if err := json.Unmarshal(b, &p); err != nil {
		return false, e.fail(ctx, st, p, "", fmt.Errorf("restore: unreadable restore request: %w", err), audit)
	}
	dir, err := e.stageDir(p.StageID)
	if err != nil {
		return false, e.fail(ctx, st, p, "", err, audit)
	}
	mark, _, err := st.KVGet(ctx, commitKey)
	if err != nil {
		return false, fmt.Errorf("restore: read the restore state: %w", err)
	}
	committed := mark == p.StageID
	e.log().Info("restore: applying", "backup", p.Backup, "stage", p.StageID, "resumed_after_commit", committed)
	res := Result{Backup: p.Backup, PreRestore: p.PreRestore, IncludeAnalytics: p.IncludeAnalytics}
	committed, err = e.apply(ctx, st, p, dir, committed, &res)
	if err != nil {
		if errors.Is(err, errCrash) || committed || ctx.Err() != nil ||
			errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			// interrupted (or failed after the commit): pending.json stays, the next start continues
			e.log().Warn("restore interrupted; it continues at the next start", "backup", p.Backup, "err", err)
			return committed, err
		}
		// A commit error can come after the commit itself (a connection lost during COMMIT): the marker decides.
		// Moving the site files back without knowing would leave the restored database without its sites.
		mark, _, merr := st.KVGet(context.WithoutCancel(ctx), commitKey)
		if merr != nil {
			e.log().Warn("restore interrupted; it continues at the next start", "backup", p.Backup, "err", err)
			return false, fmt.Errorf("%w; the restore state cannot be read (%v): the restore runs again at the next start", err, merr)
		}
		if mark == p.StageID {
			e.log().Warn("restore: the configuration is restored despite the error; the rest finishes at the next start",
				"backup", p.Backup, "err", err)
			return true, err
		}
		return false, e.fail(ctx, st, p, dir, err, audit)
	}

	// (d) finish: the old site files go, the result is recorded, then the request, the commit marker and the stage
	// are removed. These short steps also run when ctx was cancelled meanwhile.
	dctx := context.WithoutCancel(ctx)
	if err := os.RemoveAll(filepath.Join(dir, "sites.old")); err != nil {
		e.log().Warn("restore: remove the old site files", "err", err)
	}
	res.At = e.now().UTC()
	if res.Status == "" {
		res.Status = "ok"
	}
	e.recordResult(dctx, st, p, res, audit)
	if err := os.Remove(e.pendingPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return true, fmt.Errorf("restore: remove the restore request: %w", err)
	}
	if _, err := st.DB.ExecContext(dctx, st.Rebind(`DELETE FROM kv WHERE key = ?`), commitKey); err != nil {
		e.log().Warn("restore: remove the commit marker", "err", err)
	}
	if err := e.removeStages(); err != nil {
		e.log().Warn("restore: remove the stage", "err", err)
	}
	e.log().Info("restore applied", "backup", p.Backup, "status", res.Status, "apps_moved_aside", len(res.AppsMovedAside))
	return true, nil
}

// apply runs steps (a) to (c) of Ruling 8. done says the configuration transaction committed in an earlier run:
// then (a) and (b) are skipped. committed reports whether the configuration is restored.
func (e *Engine) apply(ctx context.Context, st *store.Store, p Pending, dir string, done bool, res *Result) (committed bool, err error) {
	var stage Stage
	b, err := os.ReadFile(filepath.Join(dir, stageInfoFile))
	if err == nil {
		err = json.Unmarshal(b, &stage)
	}
	if err != nil {
		if !done {
			return false, fmt.Errorf("restore: the prepared restore is gone: %w", err)
		}
		e.log().Warn("restore: the stage is gone after the commit; analytics are not restored", "err", err)
		res.IncludeAnalytics = false
		return true, nil
	}
	if !done {
		if err := e.swapSites(dir); err != nil {
			return false, fmt.Errorf("restore: swap the site files: %w", err)
		}
		if e.applyFail == "after_sites_swap" {
			return false, errCrash
		}
		if err := e.moveOrphanedApps(ctx, st, dir, p); err != nil {
			return false, fmt.Errorf("restore: move aside the folders of apps that are not in the backup: %w", err)
		}
		if err := e.moveAppFiles(dir); err != nil {
			return false, fmt.Errorf("restore: hand over the app files: %w", err)
		}
		if e.applyFail == "cancel_before_commit" {
			c, cancel := context.WithCancel(ctx)
			cancel()
			ctx = c
		}
		if err := e.replaceConfig(ctx, st, dir, p.StageID, stage.Manifest.InstallationIDs); err != nil {
			return false, err
		}
		if e.applyFail == "after_commit" {
			return true, errCrash
		}
	}
	res.AppsMovedAside = movedApps(dir)
	if p.IncludeAnalytics && stage.Manifest.AnalyticsSchema > 0 {
		if err := e.replaceAnalytics(ctx, dir); err != nil {
			if ctx.Err() != nil {
				return true, err
			}
			e.log().Error("restore: analytics restore failed; the configuration is restored, run the restore again for analytics", "err", err)
			res.Status = "partial"
			res.Error = "the configuration was restored, analytics failed: " + err.Error()
		}
	} else {
		res.IncludeAnalytics = false
	}
	return true, nil
}

// fail handles a restore that failed before its commit: site files back, pending.json renamed, result recorded.
// When the site files cannot be moved back, pending.json stays so the next start runs the restore again.
func (e *Engine) fail(ctx context.Context, st *store.Store, p Pending, dir string, cause error, audit func(context.Context, *store.Store, Pending, Result)) error {
	if dir != "" {
		if err := e.unswapSites(dir); err != nil {
			return fmt.Errorf("%w; moving the site files back failed (%v): the restore runs again at the next start", cause, err)
		}
		if err := e.unmoveApps(dir); err != nil {
			return fmt.Errorf("%w; moving the app folders back failed (%v): the restore runs again at the next start", cause, err)
		}
		if err := e.unmoveAppFiles(dir); err != nil {
			return fmt.Errorf("%w; moving the app files back failed (%v): the restore runs again at the next start", cause, err)
		}
	}
	failed := filepath.Join(e.restoreDir(), "failed-"+e.now().UTC().Format(nameTimeLayout)+".json")
	if err := os.Rename(e.pendingPath(), failed); err != nil {
		e.log().Warn("restore: rename the restore request", "err", err)
	}
	e.pruneFailed()
	if err := e.removeStages(); err != nil {
		e.log().Warn("restore: remove the stage", "err", err)
	}
	e.log().Error("restore failed; nothing was changed", "backup", p.Backup, "err", cause)
	e.recordResult(ctx, st, p, Result{Status: "failed", Backup: p.Backup, PreRestore: p.PreRestore, Error: cause.Error(),
		At: e.now().UTC(), IncludeAnalytics: p.IncludeAnalytics}, audit)
	return cause
}

func (e *Engine) recordResult(ctx context.Context, st *store.Store, p Pending, r Result, audit func(context.Context, *store.Store, Pending, Result)) {
	ctx = context.WithoutCancel(ctx) // the result and the audit entry are always stored
	r.NginxPending = r.Status != "failed"
	if b, err := json.Marshal(r); err == nil {
		if err := st.KVSet(ctx, LastRestoreKey, string(b)); err != nil {
			e.log().Warn("restore: store the result", "err", err)
		}
	}
	if audit != nil {
		audit(ctx, st, p, r)
	}
}

// keepFailed is the number of failed-*.json files kept in <data>/restore.
const keepFailed = 5

// pruneFailed removes all but the newest keepFailed failed-*.json files (the names sort by time).
func (e *Engine) pruneFailed() {
	ents, err := os.ReadDir(e.restoreDir())
	if err != nil {
		return
	}
	var failed []string
	for _, d := range ents {
		if n := d.Name(); strings.HasPrefix(n, "failed-") && strings.HasSuffix(n, ".json") && d.Type().IsRegular() {
			failed = append(failed, n)
		}
	}
	sort.Strings(failed)
	for len(failed) > keepFailed {
		if err := os.Remove(filepath.Join(e.restoreDir(), failed[0])); err != nil && !errors.Is(err, fs.ErrNotExist) {
			e.log().Warn("restore: remove an old failed restore request", "err", err)
		}
		failed = failed[1:]
	}
}

// removeStages removes every stage folder (and a leftover temp file) in <data>/restore. failed-*.json, the
// orphaned-apps-* folders (app data the owner deletes) and apps-pending (app files the apps service extracts) stay.
func (e *Engine) removeStages() error {
	ents, err := os.ReadDir(e.restoreDir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, d := range ents {
		if strings.HasPrefix(d.Name(), orphanedPrefix) || d.Name() == PendingAppsDir {
			continue
		}
		if d.IsDir() || d.Name() == pendingFile+".tmp" {
			if err := os.RemoveAll(filepath.Join(e.restoreDir(), d.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

func exists(p string) (bool, error) {
	_, err := os.Lstat(p)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// swapSites is step (a): <data>/sites → <stage>/sites.old (an empty sites.old when there is none), then
// <stage>/files/sites → <data>/sites. Steps already done are skipped.
func (e *Engine) swapSites(dir string) error {
	live := filepath.Join(e.Paths.DataDir, "sites")
	staged := filepath.Join(dir, "files", "sites")
	old := filepath.Join(dir, "sites.old")
	if ok, err := exists(staged); err != nil || !ok {
		return err // done before
	}
	oldOK, err := exists(old)
	if err != nil {
		return err
	}
	if !oldOK {
		liveOK, err := exists(live)
		if err != nil {
			return err
		}
		if liveOK {
			err = os.Rename(live, old)
		} else {
			err = os.Mkdir(old, 0o755)
		}
		if err != nil {
			return err
		}
	}
	if err := os.Rename(staged, live); err != nil {
		return err
	}
	return syncDir(e.Paths.DataDir)
}

// unswapSites moves the site files back after a failed restore: <data>/sites → <stage>/files/sites (when the swap
// was done), <stage>/sites.old → <data>/sites. Without sites.old nothing was moved.
func (e *Engine) unswapSites(dir string) error {
	live := filepath.Join(e.Paths.DataDir, "sites")
	staged := filepath.Join(dir, "files", "sites")
	old := filepath.Join(dir, "sites.old")
	if ok, err := exists(old); err != nil || !ok {
		return err
	}
	stagedOK, err := exists(staged)
	if err != nil {
		return err
	}
	liveOK, err := exists(live)
	if err != nil {
		return err
	}
	if !stagedOK && liveOK {
		if err := os.Rename(live, staged); err != nil {
			return err
		}
	} else if liveOK {
		return fmt.Errorf("%s and %s both exist", live, old)
	}
	if err := os.Rename(old, live); err != nil {
		return err
	}
	return syncDir(e.Paths.DataDir)
}

// replaceConfig is step (b): one transaction replaces every config table with the stage, keeps the live
// backup.state and backup.last_restore, sets the admin port to network (F12), runs the app fix-up (Ruling 12) and
// writes the commit marker.
func (e *Engine) replaceConfig(ctx context.Context, st *store.Store, dir, stageID string, backupIDs []string) error {
	// store.Open migrates the stage too, in case npme was updated between preparing and applying
	stage, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(dir, stageConfigDB))
	if err != nil {
		return fmt.Errorf("restore: open the stage: %w", err)
	}
	defer stage.Close()
	src := stage.DB
	kept := map[string]*string{}
	// the installation IDs belong to this installation (never in a backup), a restore keeps them and adds the
	// backup's IDs to the previous ones (below); the LAN addresses belong to this machine, a restore keeps them too
	for _, k := range []string{StateKey, LastRestoreKey, store.InstallationIDKey, store.PreviousInstallationIDsKey, store.LANAddressesKey} {
		v, ok, err := st.KVGet(ctx, k)
		if err != nil {
			return err
		}
		if ok {
			kept[k] = &v
		} else {
			kept[k] = nil
		}
	}
	// the fleet.* keys belong to this instance, a restore keeps them
	frows, err := st.DB.QueryContext(ctx, `SELECT key, value FROM kv WHERE key LIKE 'fleet.%'`)
	if err != nil {
		return err
	}
	for frows.Next() {
		var k, v string
		if err := frows.Scan(&k, &v); err != nil {
			_ = frows.Close()
			return err
		}
		kept[k] = &v
	}
	if err := frows.Close(); err != nil {
		return err
	}
	if err := frows.Err(); err != nil {
		return err
	}
	tables, err := AllTables(ctx, st.DB, st.Dialect, ConfigSet)
	if err != nil {
		return err
	}
	tx, err := st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	fleetTokens, err := readFleetTokens(ctx, tx)
	if err != nil {
		return fmt.Errorf("restore: read the fleet tokens: %w", err)
	}
	if err := ReplaceTables(ctx, src, tx, st.Dialect, tables); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	if err := fleetTokens.restore(ctx, tx, st.Rebind); err != nil {
		return fmt.Errorf("restore: keep the fleet tokens: %w", err)
	}
	for k, v := range kept {
		if _, err := tx.ExecContext(ctx, st.Rebind(`DELETE FROM kv WHERE key = ?`), k); err != nil {
			return err
		}
		if v != nil {
			if err := st.KVSetTx(ctx, tx, k, *v); err != nil {
				return err
			}
		}
	}
	if len(backupIDs) > 0 {
		own, prev := "", ""
		if v := kept[store.InstallationIDKey]; v != nil {
			own = *v
		}
		if v := kept[store.PreviousInstallationIDsKey]; v != nil {
			prev = *v
		}
		if err := st.KVSetTx(ctx, tx, store.PreviousInstallationIDsKey, store.MergePreviousInstallationIDs(prev, own, backupIDs)); err != nil {
			return err
		}
	}
	if err := st.KVSetTx(ctx, tx, adminnet.AccessKey, string(adminnet.AccessNetwork)); err != nil {
		return err
	}
	if err := st.KVSetTx(ctx, tx, commitKey, stageID); err != nil {
		return err
	}
	names := map[string]bool{}
	for _, t := range tables {
		names[t.Name] = true
	}
	if err := e.fixApps(ctx, tx, st.Dialect, names); err != nil {
		return fmt.Errorf("restore: app fix-up: %w", err)
	}
	if names["builds"] {
		// queued or running builds of the backup must not run again after the restore (they would deploy an old
		// commit): status cancelled of internal/builds
		if _, err := tx.ExecContext(ctx, st.Rebind(`UPDATE builds SET status = ?, error = ?, finished_at = ? WHERE status IN (?, ?)`),
			"cancelled", "the build was cancelled by a restore", e.now().UnixMilli(), "queued", "running"); err != nil {
			return fmt.Errorf("restore: cancel the restored builds: %w", err)
		}
	}
	if e.applyFail == "fail_before_commit" {
		return errors.New("restore: simulated failure before the commit")
	}
	return tx.Commit()
}

// replaceAnalytics is step (c): the an_ tables are replaced in chunks, one writer transaction per chunk.
func (e *Engine) replaceAnalytics(ctx context.Context, dir string) error {
	if e.DB.AnalyticsDSN == "" {
		return errors.New("the analytics database is not configured")
	}
	stage, err := analytics.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(dir, stageAnalyticsDB))
	if err != nil {
		return fmt.Errorf("open the stage: %w", err)
	}
	defer stage.Close()
	src := stage.W
	adb, err := analytics.Open(ctx, e.DB.Driver, e.DB.AnalyticsDSN)
	if err != nil {
		return err
	}
	defer adb.Close()
	tables, err := AllTables(ctx, adb.W, e.DB.Driver, AnalyticsSet)
	if err != nil {
		return err
	}
	exec := func(ctx context.Context, fn func(context.Context, *sql.Tx) error) error {
		tx, err := adb.W.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if err := fn(ctx, tx); err != nil {
			_ = tx.Rollback()
			return err
		}
		return tx.Commit()
	}
	return CopyTablesChunked(ctx, src, exec, e.DB.Driver, tables)
}

// localName reports whether s can be used as one path element.
func localName(s string) bool {
	return s != "" && s != "." && s != ".." && filepath.Base(s) == s && filepath.IsLocal(s)
}

// missing reports whether p does not exist. Only "does not exist" counts: a folder npme may not read (a preview
// uid's) is there.
func missing(p string) bool {
	_, err := os.Stat(p)
	return errors.Is(err, fs.ErrNotExist)
}

// fixApps is the fix-up of Ruling 12 (with F9) inside the restore transaction: app versions without files are
// failed, apps whose active version failed are stopped, previews of such versions are deleted and runtimes without
// files are deleted. Tables that do not exist are skipped.
func (e *Engine) fixApps(ctx context.Context, tx *sql.Tx, d config.DBDriver, tables map[string]bool) error {
	layout := apps.Layout{AppsDir: filepath.Join(e.Paths.DataDir, "apps")}
	failed := map[string]bool{}
	if tables["app_versions"] {
		type ver struct{ id, app, slug string }
		var vs []ver
		rows, err := tx.QueryContext(ctx, `SELECT id, app_id, preview_slug FROM app_versions WHERE status <> 'failed' ORDER BY id`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var v ver
			if err := rows.Scan(&v.id, &v.app, &v.slug); err != nil {
				_ = rows.Close()
				return err
			}
			vs = append(vs, v)
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, v := range vs {
			gone := true
			if localName(v.id) && localName(v.app) && (v.slug == "" || localName(v.slug)) {
				dir := layout.VersionDir(v.app, v.id)
				if v.slug != "" {
					dir = layout.PreviewDirs(v.app, v.slug, v.id).Version
				}
				gone = missing(filepath.Join(dir, "app")) && (v.slug != "" || !e.hasPendingVersion(v.app, v.id))
			}
			if !gone {
				continue
			}
			if _, err := tx.ExecContext(ctx, store.Rebind(d, `UPDATE app_versions SET status = 'failed', error = ? WHERE id = ?`),
				appFilesMissing, v.id); err != nil {
				return err
			}
			failed[v.id] = true
		}
	}
	if len(failed) > 0 && tables["apps"] {
		ids, err := pairs(ctx, tx, `SELECT id, active_version_id FROM apps ORDER BY id`)
		if err != nil {
			return err
		}
		for _, a := range ids {
			if failed[a[1]] {
				if _, err := tx.ExecContext(ctx, store.Rebind(d, `UPDATE apps SET desired_state = 'stopped', stop_reason = ? WHERE id = ?`),
					appRestoredReason, a[0]); err != nil {
					return err
				}
			}
		}
	}
	if len(failed) > 0 && tables["app_previews"] {
		rows, err := tx.QueryContext(ctx, `SELECT app_id, slug, version_id FROM app_previews ORDER BY app_id, slug`)
		if err != nil {
			return err
		}
		var del [][2]string
		for rows.Next() {
			var app, slug, vid string
			if err := rows.Scan(&app, &slug, &vid); err != nil {
				_ = rows.Close()
				return err
			}
			if failed[vid] {
				del = append(del, [2]string{app, slug})
			}
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, k := range del {
			if _, err := tx.ExecContext(ctx, store.Rebind(d, `DELETE FROM app_previews WHERE app_id = ? AND slug = ?`), k[0], k[1]); err != nil {
				return err
			}
		}
	}
	if tables["runtimes"] {
		rts, err := pairs(ctx, tx, `SELECT kind, version FROM runtimes ORDER BY kind, version`)
		if err != nil {
			return err
		}
		for _, r := range rts {
			gone := true
			if localName(r[0]) && localName(r[1]) {
				gone = missing(filepath.Join(e.Paths.DataDir, "runtimes", r[0], r[1]))
			}
			if gone {
				if _, err := tx.ExecContext(ctx, store.Rebind(d, `DELETE FROM runtimes WHERE kind = ? AND version = ?`), r[0], r[1]); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// pairs reads a two-column text query completely (the transaction's connection is free again afterwards).
func pairs(ctx context.Context, tx *sql.Tx, q string) ([][2]string, error) {
	rows, err := tx.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var p [2]string
		if err := rows.Scan(&p[0], &p[1]); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// AppsNotInBackup lists the apps of the live instance that the prepared backup does not have, by name. A restore
// moves their folders aside (Ruling C-1); the restore summary shows them in advance.
func (e *Engine) AppsNotInBackup(ctx context.Context, live *store.Store, st *Stage) ([]OrphanedApp, error) {
	if st == nil {
		return nil, nil
	}
	dir, err := e.stageDir(st.ID)
	if err != nil {
		return nil, err
	}
	return e.missingApps(ctx, live.DB, dir)
}

// missingApps compares the apps table of the live database with the stage.
func (e *Engine) missingApps(ctx context.Context, live *sql.DB, dir string) ([]OrphanedApp, error) {
	sdb, err := openStageSQL(filepath.Join(dir, stageConfigDB))
	if err != nil {
		return nil, err
	}
	defer sdb.Close()
	staged := map[string]bool{}
	rows, err := sdb.QueryContext(ctx, `SELECT id FROM apps`)
	if err != nil {
		return nil, fmt.Errorf("read the apps of the backup: %w", err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		staged[id] = true
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = live.QueryContext(ctx, `SELECT id, name FROM apps ORDER BY name, id`)
	if err != nil {
		return nil, fmt.Errorf("read the apps: %w", err)
	}
	defer rows.Close()
	var out []OrphanedApp
	for rows.Next() {
		var a OrphanedApp
		if err := rows.Scan(&a.ID, &a.Name); err != nil {
			return nil, err
		}
		if !staged[a.ID] {
			out = append(out, a)
		}
	}
	return out, rows.Err()
}

// moveOrphanedApps runs before the commit: the folder <data>/apps/<id> of every live app the backup does not have
// moves to <data>/restore/orphaned-apps-<request time>/<id> (same file system; <data>/restore is 0700, so no app
// reaches it). The list is written to the stage first; moves already done are skipped.
func (e *Engine) moveOrphanedApps(ctx context.Context, st *store.Store, dir string, p Pending) error {
	list, err := e.missingApps(ctx, st.DB, dir)
	if err != nil {
		return err
	}
	dest := filepath.Join(e.restoreDir(), orphanedPrefix+p.RequestedAt.UTC().Format(nameTimeLayout))
	for i := range list {
		a := &list[i]
		if !localName(a.ID) {
			continue
		}
		to := filepath.Join(dest, a.ID)
		srcOK, err := exists(filepath.Join(e.Paths.DataDir, "apps", a.ID))
		if err != nil {
			return err
		}
		toOK, err := exists(to)
		if err != nil {
			return err
		}
		if srcOK || toOK {
			a.Path = to
		}
	}
	if err := writeJSONFile(filepath.Join(dir, orphanedFile), list); err != nil {
		return err
	}
	for _, a := range list {
		if a.Path == "" {
			continue
		}
		src := filepath.Join(e.Paths.DataDir, "apps", a.ID)
		srcOK, err := exists(src)
		if err != nil {
			return err // only a missing folder counts as moved before
		}
		if !srcOK {
			continue // moved before
		}
		if ok, err := exists(a.Path); err != nil || ok {
			return fmt.Errorf("app %s: %s already exists", a.ID, a.Path)
		}
		if err := os.MkdirAll(dest, 0o700); err != nil {
			return err
		}
		if err := os.Rename(src, a.Path); err != nil {
			return err
		}
		e.log().Warn("restore: the app is not in the backup; its folder was moved aside", "app", a.Name, "id", a.ID, "path", a.Path)
	}
	return nil
}

// readOrphaned reads the list moveOrphanedApps wrote (nil without one).
func readOrphaned(dir string) []OrphanedApp {
	b, err := os.ReadFile(filepath.Join(dir, orphanedFile))
	if err != nil {
		return nil
	}
	var list []OrphanedApp
	if json.Unmarshal(b, &list) != nil {
		return nil
	}
	return list
}

// movedApps returns the moved apps of the stage (with a path that exists) for the restore result.
func movedApps(dir string) []OrphanedApp {
	var out []OrphanedApp
	for _, a := range readOrphaned(dir) {
		if a.Path == "" {
			continue
		}
		if ok, _ := exists(a.Path); ok {
			out = append(out, a)
		}
	}
	return out
}

// unmoveApps moves the app folders back after a failed restore and removes the then empty orphaned-apps folder.
func (e *Engine) unmoveApps(dir string) error {
	for _, a := range readOrphaned(dir) {
		if a.Path == "" || !localName(a.ID) {
			continue
		}
		src := filepath.Join(e.Paths.DataDir, "apps", a.ID)
		movedOK, err := exists(a.Path)
		if err != nil {
			return err
		}
		srcOK, err := exists(src)
		if err != nil {
			return err
		}
		if movedOK && !srcOK {
			if err := os.Rename(a.Path, src); err != nil {
				return err
			}
		}
		_ = os.Remove(filepath.Dir(a.Path)) // only when empty
	}
	return nil
}

// NoteNginxOutcome records the first nginx apply after a restore in backup.last_restore (Ruling I-1): warning is
// empty when nginx loaded the restored configuration, else nginx_config_invalid or nginx_reload_failed with nginx's
// output (capped). Later applies, failed restores, results without NginxPending (written before this rule, so an old
// restore never gets today's outcome) and instances without a restore change nothing.
func NoteNginxOutcome(ctx context.Context, st *store.Store, warning, detail string) error {
	v, ok, err := st.KVGet(ctx, LastRestoreKey)
	if err != nil || !ok {
		return err
	}
	var r Result
	if json.Unmarshal([]byte(v), &r) != nil || r.Status == "failed" || r.NginxChecked || !r.NginxPending {
		return nil
	}
	r.NginxPending = false
	if len(detail) > maxWarningDetail {
		detail = strings.ToValidUTF8(detail[:maxWarningDetail], "") + "…"
	}
	r.NginxChecked, r.Warning, r.WarningDetail = true, warning, detail
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return st.KVSet(ctx, LastRestoreKey, string(b))
}

// fleetTokenCols are the api_tokens columns a restore keeps for the fleet tokens.
const fleetTokenCols = "id, name, secret_hash, created_by, created_at, expires_at, last_used_at, last_used_ip, revoked_at, kind, oauth_client_id, oauth_redirect_uri, root_id"

// fleetTokens are the live api_tokens rows of kind fleet with their grants. A fleet token is the link of this
// instance to its controller (kv fleet.membership names it, and the fleet.* keys stay), so a restore keeps the live
// rows and drops the fleet tokens of the backup: else a restore (also one the controller started through the fleet)
// would cut the instance off its fleet or bring back a fleet token that was revoked since.
type fleetTokens struct {
	tokens [][]any
	grants [][]any
}

func readFleetTokens(ctx context.Context, tx *sql.Tx) (fleetTokens, error) {
	var f fleetTokens
	read := func(q string, n int, into *[][]any) error {
		rows, err := tx.QueryContext(ctx, q)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			vals := make([]any, n)
			ptrs := make([]any, n)
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				return err
			}
			*into = append(*into, vals)
		}
		return rows.Err()
	}
	if err := read("SELECT "+fleetTokenCols+" FROM api_tokens WHERE kind = 'fleet'", 13, &f.tokens); err != nil {
		return f, err
	}
	err := read("SELECT token_id, scope, resource_kind, resource_id FROM token_grants WHERE token_id IN "+
		"(SELECT id FROM api_tokens WHERE kind = 'fleet')", 4, &f.grants)
	return f, err
}

// restore replaces the fleet tokens the restored tables hold with the live ones.
func (f fleetTokens) restore(ctx context.Context, tx *sql.Tx, rebind func(string) string) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM token_grants WHERE token_id IN (SELECT id FROM api_tokens WHERE kind = 'fleet')"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM api_tokens WHERE kind = 'fleet'"); err != nil {
		return err
	}
	for _, row := range f.tokens {
		// a restored token of another kind with the same ID (practically impossible: UUIDv7) gives way
		if _, err := tx.ExecContext(ctx, rebind("DELETE FROM token_grants WHERE token_id = ?"), row[0]); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, rebind("DELETE FROM api_tokens WHERE id = ?"), row[0]); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, rebind("INSERT INTO api_tokens ("+fleetTokenCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"), row...); err != nil {
			return err
		}
	}
	for _, row := range f.grants {
		if _, err := tx.ExecContext(ctx, rebind("INSERT INTO token_grants (token_id, scope, resource_kind, resource_id) VALUES (?, ?, ?, ?)"), row...); err != nil {
			return err
		}
	}
	return nil
}
