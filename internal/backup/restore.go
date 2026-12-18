package backup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"modernc.org/sqlite"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// ErrVersionUnsupported: the backup was made by a newer npme (archive format or schema version above this binary's).
var ErrVersionUnsupported = errors.New("backup: made by a newer npme")

const (
	stageConfigDB    = "stage-config.db"
	stageAnalyticsDB = "stage-analytics.db"
	stageInfoFile    = "stage.json"
	pendingFile      = "pending.json"
)

// summaryTables are the tables whose row counts a restore summary shows.
var summaryTables = []string{"hosts", "certificates", "users", "api_tokens", "sites", "apps", "notify_channels", "uptime_monitors"}

// Summary describes a prepared restore.
type Summary struct {
	Backup        string           `json:"backup"`
	CreatedAt     time.Time        `json:"created_at"`
	NPMEVersion   string           `json:"npme_version"`
	ConfigSchema  int64            `json:"config_schema"`
	CurrentSchema int64            `json:"current_schema"`
	Counts        map[string]int64 `json:"counts"` // hosts, certificates, users, api_tokens, sites, apps, notify_channels, uptime_monitors
	SitesBytes    int64            `json:"sites_bytes"`
	HasAnalytics  bool             `json:"has_analytics"`
	AnalyticsRows int64            `json:"analytics_rows"`
	// AppsMovedAside are the live apps the backup does not have (AppsNotInBackup; set by the caller of Prepare):
	// the restore moves their folders to <data>/restore/orphaned-apps-<time> (Ruling C-1).
	AppsMovedAside []OrphanedApp `json:"apps_moved_aside"`
	// Apps counts the app files in the backup (P18): the restore gives them to the apps service, which extracts them
	// as the app uids at the next start.
	Apps AppsInfo `json:"apps"`
}

// Stage is a backup unpacked into <data>/restore/<ID> (Ruling 6): stage-config.db, stage-analytics.db (when the
// backup has analytics), files/sites and stage.json.
type Stage struct {
	ID        string    `json:"id"`
	Dir       string    `json:"dir"`
	Backup    string    `json:"backup"`
	Manifest  Manifest  `json:"manifest"`
	Summary   Summary   `json:"summary"`
	CreatedAt time.Time `json:"created_at"`
}

// Pending is <data>/restore/pending.json: a confirmed restore that ApplyPending runs while npme does not serve.
type Pending struct {
	StageID          string    `json:"stage_id"`
	Backup           string    `json:"backup"`
	PreRestore       string    `json:"pre_restore"`
	IncludeAnalytics bool      `json:"include_analytics"`
	ActorKind        string    `json:"actor_kind"`
	ActorID          string    `json:"actor_id"`
	ActorLabel       string    `json:"actor_label"`
	IP               string    `json:"ip"`
	RequestedAt      time.Time `json:"requested_at"`
}

func (e *Engine) restoreDir() string  { return filepath.Join(e.Paths.DataDir, "restore") }
func (e *Engine) pendingPath() string { return filepath.Join(e.restoreDir(), pendingFile) }

func (e *Engine) stageDir(id string) (string, error) {
	if !siteIDRe.MatchString(id) {
		return "", fmt.Errorf("backup: invalid stage id %q", id)
	}
	return filepath.Join(e.restoreDir(), id), nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// Prepare unpacks a backup (a name in the backup folder, or an absolute path for the CLI) into a new stage and
// builds the stage databases at the current schema (Ruling 6). Errors: ErrNotFound, ErrKeyMismatch, ErrInvalid,
// ErrVersionUnsupported, ErrStorageFull. A failed preparation leaves nothing behind.
func (e *Engine) Prepare(ctx context.Context, name string) (*Stage, error) {
	src := name
	if !filepath.IsAbs(name) {
		p, err := e.Path(name)
		if err != nil {
			return nil, err
		}
		src = p
	}
	f, err := os.Open(src)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, ErrNotFound
	}

	id, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(e.restoreDir(), 0o700); err != nil {
		return nil, fmt.Errorf("create restore folder: %w", err)
	}
	dir := filepath.Join(e.restoreDir(), id.String())
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create restore folder: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(dir)
		}
	}()

	m, err := Extract(ctxReader{ctx, f}, e.MasterKey, dir, func() (int64, error) { return e.free(dir) })
	if err != nil {
		return nil, err
	}
	st := &Stage{ID: id.String(), Dir: dir, Backup: name, Manifest: m, CreatedAt: e.now().UTC()}
	if st.Summary, err = e.buildStage(ctx, dir, m); err != nil {
		return nil, err
	}
	st.Summary.Backup = name
	// The apply always swaps the site folder, so the restored state has exactly the backup's site files.
	if err := os.MkdirAll(filepath.Join(dir, "files", "sites"), 0o755); err != nil {
		return nil, err
	}
	if err := writeJSONFile(filepath.Join(dir, stageInfoFile), st); err != nil {
		return nil, err
	}
	ok = true
	e.log().Info("restore prepared", "backup", name, "stage", st.ID, "config_schema", m.ConfigSchema,
		"current_schema", st.Summary.CurrentSchema)
	return st, nil
}

// buildStage loads the extracted tables into the stage databases and migrates them to the current schema.
func (e *Engine) buildStage(ctx context.Context, dir string, m Manifest) (Summary, error) {
	if m.ConfigSchema < 1 {
		return Summary{}, invalid("the manifest has no config schema version")
	}
	sum := Summary{CreatedAt: m.CreatedAt, NPMEVersion: m.NPMEVersion, ConfigSchema: m.ConfigSchema,
		Counts: map[string]int64{}, SitesBytes: m.Sites.Bytes, Apps: m.Apps}
	cfgPath := filepath.Join(dir, stageConfigDB)
	cur, err := e.loadStage(ctx, ConfigSet, cfgPath, dir, m)
	if err != nil {
		return Summary{}, err
	}
	sum.CurrentSchema = cur
	if err := e.checkStageKey(ctx, cfgPath); err != nil {
		return Summary{}, err
	}
	for _, t := range summaryTables {
		sum.Counts[t] = m.Tables["config/"+t]
	}
	if m.AnalyticsSchema > 0 {
		if _, err := e.loadStage(ctx, AnalyticsSet, filepath.Join(dir, stageAnalyticsDB), dir, m); err != nil {
			return Summary{}, err
		}
		sum.HasAnalytics = true
		for k, n := range m.Tables {
			if strings.HasPrefix(k, "analytics/") {
				sum.AnalyticsRows += n
			}
		}
	}
	// the table files are in the stage databases now
	for _, sub := range []string{"config", "analytics"} {
		if err := os.RemoveAll(filepath.Join(dir, sub)); err != nil {
			return Summary{}, err
		}
	}
	return sum, nil
}

// stageDB is a stage database opened at the backup's schema version.
type stageDB struct {
	db      *sql.DB
	migrate func(context.Context) error
	close   func() error
}

func openStage(ctx context.Context, set Set, path string, version int64) (stageDB, error) {
	dsn := "file:" + path
	if set == AnalyticsSet {
		d, err := analytics.OpenAt(ctx, config.DriverSQLite, dsn, version)
		if err != nil {
			return stageDB{}, err
		}
		return stageDB{db: d.W, migrate: d.MigrateUp, close: d.Close}, nil
	}
	s, err := store.OpenAt(ctx, config.DriverSQLite, dsn, version)
	if err != nil {
		return stageDB{}, err
	}
	return stageDB{db: s.DB, migrate: s.MigrateUp, close: s.Close}, nil
}

// loadStage builds one stage database: schema at the backup's version, every table file of the set in parent first
// order in one transaction (row counts checked against the manifest), then the remaining migrations. It returns
// the schema version after migrating. The disk needs the size of the table files plus 256 MiB free first; a full
// disk while loading is ErrStorageFull, never ErrInvalid.
func (e *Engine) loadStage(ctx context.Context, set Set, path, dir string, m Manifest) (int64, error) {
	sub, goose, version := "config", "goose_db_version", m.ConfigSchema
	if set == AnalyticsSet {
		sub, goose, version = "analytics", "an_goose_db_version", m.AnalyticsSchema
	}
	var need int64
	ents, err := os.ReadDir(filepath.Join(dir, sub))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return 0, err
	}
	for _, d := range ents {
		if fi, err := d.Info(); err == nil {
			need += fi.Size()
		}
	}
	free, err := e.free(dir)
	if err != nil {
		return 0, fmt.Errorf("read free disk space: %w", err)
	}
	if free < need+minFreeBytes {
		return 0, ErrStorageFull
	}
	sdb, err := openStage(ctx, set, path, version)
	if err != nil {
		return 0, storageErr(fmt.Errorf("build the restore database: %w", err))
	}
	defer sdb.close()
	got, err := store.SchemaVersion(ctx, sdb.db, goose)
	if err != nil {
		return 0, err
	}
	if got != version {
		return 0, fmt.Errorf("%w: %s schema %d, this npme knows up to %d: update npme first", ErrVersionUnsupported, sub, version, got)
	}
	tables, err := AllTables(ctx, sdb.db, config.DriverSQLite, set)
	if err != nil {
		return 0, err
	}
	known := map[string]bool{}
	for _, t := range tables {
		if _, skip := SkipTables[t.Name]; !skip || set == AnalyticsSet {
			known[t.Name] = true
		}
	}
	// every table file must belong to a known table and be listed in the manifest, and the other way round
	files := map[string]bool{}
	for _, d := range ents {
		t, _ := strings.CutSuffix(d.Name(), ".jsonl")
		if !known[t] {
			return 0, invalid("%s/%s: no such table in schema %d", sub, d.Name(), version)
		}
		if _, listed := m.Tables[sub+"/"+t]; !listed {
			return 0, invalid("%s/%s is not listed in the manifest", sub, d.Name())
		}
		files[t] = true
	}
	for k := range m.Tables {
		if t, ok := strings.CutPrefix(k, sub+"/"); ok && !files[t] {
			return 0, invalid("%s/%s.jsonl is missing", sub, t)
		}
	}

	tx, err := sdb.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	for _, t := range tables {
		if !files[t.Name] {
			continue
		}
		n, err := loadFile(ctx, tx, t, filepath.Join(dir, sub, t.Name+".jsonl"))
		if err != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			if isDiskFull(err) {
				return 0, storageErr(err)
			}
			return 0, invalid("%v", err)
		}
		if want := m.Tables[sub+"/"+t.Name]; n != want {
			return 0, invalid("%s/%s has %d rows, the manifest says %d", sub, t.Name, n, want)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, storageErr(err)
	}
	if err := sdb.migrate(ctx); err != nil {
		return 0, storageErr(fmt.Errorf("migrate the restore database: %w", err))
	}
	return store.SchemaVersion(ctx, sdb.db, goose)
}

// isDiskFull reports a full disk: ENOSPC or SQLite's SQLITE_FULL ("database or disk is full").
func isDiskFull(err error) bool {
	var se *sqlite.Error
	if errors.As(err, &se) && se.Code()&0xff == 13 { // SQLITE_FULL
		return true
	}
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) ||
		strings.Contains(err.Error(), "database or disk is full")
}

// storageErr maps a full disk to ErrStorageFull and returns other errors as they are.
func storageErr(err error) error {
	if err != nil && isDiskFull(err) {
		return fmt.Errorf("%w: %v", ErrStorageFull, err)
	}
	return err
}

func loadFile(ctx context.Context, tx *sql.Tx, t Table, path string) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return LoadTable(ctx, tx, config.DriverSQLite, t, f)
}

// checkStageKey opens the master key check value of the backup with the current master key (Ruling 6).
func (e *Engine) checkStageKey(ctx context.Context, path string) error {
	db, err := openStageSQL(path)
	if err != nil {
		return err
	}
	defer db.Close()
	var val string
	err = db.QueryRowContext(ctx, `SELECT value FROM kv WHERE key = ?`, secretbox.CheckKey).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // never set: the age layer already proved the key
	}
	if err != nil {
		return err
	}
	key, err := secretbox.KeyFromSecret(e.MasterKey)
	if err != nil {
		return err
	}
	box, err := secretbox.New(key)
	if err != nil {
		return err
	}
	if _, err := box.Open(val, secretbox.CheckKey); err != nil {
		return ErrKeyMismatch
	}
	return nil
}

// openStageSQL opens a stage database file (one connection).
func openStageSQL(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// DiscardStage removes a prepared stage.
func (e *Engine) DiscardStage(st *Stage) error {
	if st == nil {
		return nil
	}
	dir, err := e.stageDir(st.ID)
	if err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

// HasPending reports whether a confirmed restore waits in pending.json. A pending.json that cannot be checked counts.
func (e *Engine) HasPending() bool {
	ok, err := exists(e.pendingPath())
	return ok || err != nil
}

// WritePending stores the confirmed restore of a prepared stage in <data>/restore/pending.json (0600, written to a
// temp file and renamed).
func (e *Engine) WritePending(p Pending) error {
	dir, err := e.stageDir(p.StageID)
	if err != nil {
		return err
	}
	if fi, err := os.Stat(filepath.Join(dir, stageInfoFile)); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("backup: stage %s is not prepared", p.StageID)
	}
	return writeJSONFile(e.pendingPath(), p)
}

// writeJSONFile writes v to path through a temp file (0600) and a rename.
func writeJSONFile(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}
