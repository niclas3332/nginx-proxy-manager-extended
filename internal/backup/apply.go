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
}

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
		return false, fmt.Errorf("restore: open the database: %w", err)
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
	e.log().Info("restore applied", "backup", p.Backup, "status", res.Status)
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
		if e.applyFail == "cancel_before_commit" {
			c, cancel := context.WithCancel(ctx)
			cancel()
			ctx = c
		}
		if err := e.replaceConfig(ctx, st, dir, p.StageID); err != nil {
			return false, err
		}
		if e.applyFail == "after_commit" {
			return true, errCrash
		}
	}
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
	}
	failed := filepath.Join(e.restoreDir(), "failed-"+e.now().UTC().Format(nameTimeLayout)+".json")
	if err := os.Rename(e.pendingPath(), failed); err != nil {
		e.log().Warn("restore: rename the restore request", "err", err)
	}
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
	if b, err := json.Marshal(r); err == nil {
		if err := st.KVSet(ctx, LastRestoreKey, string(b)); err != nil {
			e.log().Warn("restore: store the result", "err", err)
		}
	}
	if audit != nil {
		audit(ctx, st, p, r)
	}
}

// removeStages removes every stage folder (and a leftover temp file) in <data>/restore. failed-*.json stay.
func (e *Engine) removeStages() error {
	ents, err := os.ReadDir(e.restoreDir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, d := range ents {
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
	return os.Rename(staged, live)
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
	return os.Rename(old, live)
}

// replaceConfig is step (b): one transaction replaces every config table with the stage, keeps the live
// backup.state and backup.last_restore, sets the admin port to network (F12), runs the app fix-up (Ruling 12) and
// writes the commit marker.
func (e *Engine) replaceConfig(ctx context.Context, st *store.Store, dir, stageID string) error {
	// store.Open migrates the stage too, in case npme was updated between preparing and applying
	stage, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(dir, stageConfigDB))
	if err != nil {
		return fmt.Errorf("restore: open the stage: %w", err)
	}
	defer stage.Close()
	src := stage.DB
	kept := map[string]*string{}
	for _, k := range []string{StateKey, LastRestoreKey} {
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
	tables, err := AllTables(ctx, st.DB, st.Dialect, ConfigSet)
	if err != nil {
		return err
	}
	tx, err := st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := ReplaceTables(ctx, src, tx, st.Dialect, tables); err != nil {
		return fmt.Errorf("restore: %w", err)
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
				gone = missing(filepath.Join(dir, "app"))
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
