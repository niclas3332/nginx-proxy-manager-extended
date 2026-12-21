package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/version"
)

// ErrNotFound is returned for an unknown or malformed backup name.
var ErrNotFound = errors.New("backup: not found")

var nameRe = regexp.MustCompile(`^npme-(\d{8}T\d{6}Z)-(manual|scheduled|pre_restore|uploaded)(-\d{1,3})?\.npmebak$`)

const nameTimeLayout = "20060102T150405Z"

// Paths are the folders the engine reads and writes.
type Paths struct{ DataDir, BackupDir string }

// DBConfig tells the engine where the databases are.
type DBConfig struct {
	Driver            config.DBDriver
	DSN, AnalyticsDSN string
	AnalyticsEnabled  bool
}

// Engine creates, lists and prunes backup files. It holds no state besides its settings.
type Engine struct {
	Paths     Paths
	DB        DBConfig
	MasterKey string // the master key text (secretbox.LoadMasterSecret)
	Now       func() time.Time
	Log       *slog.Logger
	Free      func(path string) (int64, error) // default diskFree
	// Apps packs app files (P18); nil outside apps mode: a backup with IncludeApps then has none (a note in Missing).
	Apps AppFiles

	applyFail string // test hook: ApplyPending stops like a crash at "after_sites_swap" or "after_commit"
}

// CreateOptions selects what a backup holds.
type CreateOptions struct {
	Kind             string // manual | scheduled | pre_restore
	IncludeAnalytics bool
	IncludeApps      bool // the app files (P18); ignored with a note when Engine.Apps is nil
	DryRun           bool // only check the free space
	// CreatedAt is the time of the file name (zero = now). Service.start sets it, so the name it returns is the name
	// of the file (unless the -N suffix applies).
	CreatedAt time.Time
}

// Info is the listing data of one backup (the sidecar file). It is never trusted for a restore.
type Info struct {
	Name              string    `json:"name"`
	Kind              string    `json:"kind"`
	CreatedAt         time.Time `json:"created_at"`
	SizeBytes         int64     `json:"size_bytes"`
	SHA256            string    `json:"sha256"`
	NPMEVersion       string    `json:"npme_version"`
	ConfigSchema      int64     `json:"config_schema"`
	AnalyticsSchema   int64     `json:"analytics_schema"`
	IncludesAnalytics bool      `json:"includes_analytics"`
	Sites             SitesInfo `json:"sites"`
	// IncludesApps and Apps describe the app files (P18).
	IncludesApps bool     `json:"includes_apps,omitempty"`
	Apps         AppsInfo `json:"apps,omitzero"`
	// Notes are the missing lines of the manifest (skipped files, apps mode off), at most 20.
	Notes []string `json:"notes,omitempty"`
	// Remote is the copy on the remote target: uploaded, failed or "" (none).
	Remote string `json:"remote,omitempty"`
	Valid  bool   `json:"-"` // false: no or unreadable sidecar
}

// Estimate is the space a backup needs and the space that is free.
type Estimate struct{ Bytes, FreeBytes int64 }

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) log() *slog.Logger {
	if e.Log != nil {
		return e.Log
	}
	return slog.Default()
}

func (e *Engine) free(p string) (int64, error) {
	if e.Free != nil {
		return e.Free(p)
	}
	return diskFree(p)
}

func (e *Engine) tmpDir() string { return filepath.Join(e.Paths.BackupDir, ".tmp") }

func (e *Engine) ensureDirs() error {
	if err := os.MkdirAll(e.tmpDir(), 0o700); err != nil {
		return fmt.Errorf("create backup folder: %w", err)
	}
	return nil
}

// tmpMaxAge is the age from which CleanTmp removes a leftover: a younger file may belong to an `npme backup` that
// runs next to serve (the CLI takes no lock).
const tmpMaxAge = 6 * time.Hour

// CleanTmp removes leftover spool files and partial archives older than 6 h in <backup dir>/.tmp (they hold
// plaintext table data). The server calls it at start and Service.Run every 10 minutes; younger files are kept, so
// running jobs (also an `npme backup` next to serve) keep their files.
func (e *Engine) CleanTmp() error {
	ents, err := os.ReadDir(e.tmpDir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, d := range ents {
		n := d.Name()
		if strings.HasPrefix(n, "stream-") || strings.HasSuffix(n, ".part") || strings.HasSuffix(n, ".json.tmp") {
			if fi, err := d.Info(); err == nil && time.Since(fi.ModTime()) < tmpMaxAge {
				continue // wall clock: file times are wall clock
			}
			if err := os.Remove(filepath.Join(e.tmpDir(), n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// Estimate returns the bytes a backup needs: the databases twice (archive and spool of the largest table) plus the
// site files. FreeBytes is what the backup folder has.
func (e *Engine) Estimate(ctx context.Context, includeAnalytics bool) (Estimate, error) {
	return e.estimate(ctx, includeAnalytics, false)
}

// estimate adds the stored disk use of the apps when the backup includes their files.
func (e *Engine) estimate(ctx context.Context, includeAnalytics, includeApps bool) (Estimate, error) {
	db, err := e.dbBytes(ctx, ConfigSet, e.DB.DSN)
	if err != nil {
		return Estimate{}, err
	}
	if includeApps && e.Apps != nil {
		if snap, err := OpenSnapshot(ctx, e.DB.Driver, e.DB.DSN); err == nil {
			db += appsDiskBytes(ctx, snap.Tx)
			snap.Close()
		}
	}
	if includeAnalytics && e.DB.AnalyticsEnabled {
		n, err := e.dbBytes(ctx, AnalyticsSet, e.DB.AnalyticsDSN)
		if err != nil {
			return Estimate{}, err
		}
		db += n
	}
	est := Estimate{Bytes: 2*db + dirBytes(filepath.Join(e.Paths.DataDir, "sites"))}
	if err := e.ensureDirs(); err != nil {
		return Estimate{}, err
	}
	est.FreeBytes, err = e.free(e.Paths.BackupDir)
	if err != nil {
		return Estimate{}, fmt.Errorf("read free disk space: %w", err)
	}
	return est, nil
}

func (e *Engine) dbBytes(ctx context.Context, set Set, dsn string) (int64, error) {
	if e.DB.Driver != config.DriverPostgres {
		p := store.SQLitePath(dsn)
		var n int64
		for _, suffix := range []string{"", "-wal"} {
			if fi, err := os.Stat(p + suffix); err == nil {
				n += fi.Size()
			}
		}
		return n, nil
	}
	snap, err := OpenSnapshot(ctx, e.DB.Driver, dsn)
	if err != nil {
		return 0, err
	}
	defer snap.Close()
	tables, err := Tables(ctx, snap.Tx, e.DB.Driver, set)
	if err != nil {
		return 0, err
	}
	var n int64
	for _, t := range tables {
		var sz int64
		if err := snap.Tx.QueryRowContext(ctx, `SELECT pg_total_relation_size(quote_ident($1)::regclass)`, t.Name).Scan(&sz); err != nil {
			return 0, fmt.Errorf("estimate table %s: %w", t.Name, err)
		}
		n += sz
	}
	return n, nil
}

type hashCounter struct {
	w io.Writer
	h interface{ Write([]byte) (int, error) }
	n int64
}

func (c *hashCounter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	_, _ = c.h.Write(p[:n])
	c.n += int64(n)
	return n, err
}

// Create writes one backup. A dry run only checks the free space and returns Info{}.
func (e *Engine) Create(ctx context.Context, o CreateOptions) (Info, error) {
	switch o.Kind {
	case "manual", "scheduled", "pre_restore":
	default:
		return Info{}, fmt.Errorf("backup: unknown kind %q", o.Kind)
	}
	include := o.IncludeAnalytics && e.DB.AnalyticsEnabled
	est, err := e.estimate(ctx, include, o.IncludeApps)
	if err != nil {
		return Info{}, err
	}
	if est.FreeBytes < est.Bytes+minFreeBytes {
		return Info{}, ErrStorageFull
	}
	if o.DryRun {
		return Info{}, nil
	}

	created := o.CreatedAt
	if created.IsZero() {
		created = e.now()
	}
	created = created.UTC().Truncate(time.Second)
	name, part, err := e.reserve(created, o.Kind)
	if err != nil {
		return Info{}, err
	}
	partPath := filepath.Join(e.tmpDir(), name+".part")
	ok := false
	defer func() {
		_ = part.Close()
		if !ok {
			_ = os.Remove(partPath)
		}
	}()

	sum := sha256.New()
	hc := &hashCounter{w: part, h: sum}
	w, err := NewWriter(hc, e.MasterKey, e.tmpDir())
	if err != nil {
		return Info{}, err
	}
	m := Manifest{Kind: o.Kind, CreatedAt: created, NPMEVersion: version.Version, Dialect: string(e.DB.Driver),
		Tables: map[string]int64{}}
	rows, err := e.dumpSet(ctx, w, &m, ConfigSet, "config", e.DB.DSN)
	if err != nil {
		return Info{}, err
	}
	if include {
		if _, err := e.dumpSet(ctx, w, &m, AnalyticsSet, "analytics", e.DB.AnalyticsDSN); err != nil {
			return Info{}, err
		}
	}
	m.Sites, m.Missing, err = sitesWalk(w, e.Paths.DataDir, rows.sites)
	if err != nil {
		return Info{}, err
	}
	withApps := false
	switch {
	case o.IncludeApps && e.Apps == nil:
		m.Missing = append(m.Missing, "apps: apps mode is off (NPME_APPS), the app files are not included")
	case o.IncludeApps:
		info, missing, err := appsWalk(ctx, w, e.Apps, e.Paths.DataDir, rows.apps)
		if err != nil {
			return Info{}, err
		}
		m.Apps, m.Missing, withApps = info, append(m.Missing, missing...), true
	}
	if err := w.Close(m); err != nil {
		return Info{}, err
	}
	if err := part.Sync(); err != nil {
		return Info{}, err
	}
	name, err = e.install(partPath, created, o.Kind)
	if err != nil {
		return Info{}, err
	}
	ok = true
	info := Info{Name: name, Kind: o.Kind, CreatedAt: created, SizeBytes: hc.n, SHA256: hex.EncodeToString(sum.Sum(nil)),
		NPMEVersion: m.NPMEVersion, ConfigSchema: m.ConfigSchema, AnalyticsSchema: m.AnalyticsSchema,
		IncludesAnalytics: include, Sites: m.Sites, IncludesApps: withApps, Apps: m.Apps, Notes: firstNotes(m.Missing), Valid: true}
	if err := e.writeSidecar(info); err != nil {
		e.log().Warn("backup: write listing file failed", "name", name, "err", err)
		info.Valid = false
	}
	e.log().Info("backup created", "name", name, "size_bytes", info.SizeBytes, "sites", m.Sites.Sites)
	return info, nil
}

// reserve picks a free name and creates its part file (O_EXCL, 0600).
func (e *Engine) reserve(created time.Time, kind string) (string, *os.File, error) {
	base := "npme-" + created.Format(nameTimeLayout) + "-" + kind
	for i := 1; i <= 999; i++ {
		name := base + Ext
		if i > 1 {
			name = base + "-" + strconv.Itoa(i) + Ext
		}
		if _, err := os.Lstat(filepath.Join(e.Paths.BackupDir, name)); err == nil {
			continue
		}
		f, err := os.OpenFile(filepath.Join(e.tmpDir(), name+".part"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		return name, f, nil
	}
	return "", nil, errors.New("backup: no free file name")
}

// snapRows are rows of the config snapshot the file walks need.
type snapRows struct {
	sites []string
	apps  []appRow
}

// firstNotes returns at most 20 missing lines for the listing.
func firstNotes(missing []string) []string {
	if len(missing) > 20 {
		return append(missing[:20:20], fmt.Sprintf("… and %d more", len(missing)-20))
	}
	return missing
}

// dumpSet dumps all tables of one schema inside one snapshot. For the config set it also returns the site ids and
// the apps.
func (e *Engine) dumpSet(ctx context.Context, w *Writer, m *Manifest, set Set, dir, dsn string) (snapRows, error) {
	snap, err := OpenSnapshot(ctx, e.DB.Driver, dsn)
	if err != nil {
		return snapRows{}, err
	}
	defer snap.Close()
	tables, err := Tables(ctx, snap.Tx, e.DB.Driver, set)
	if err != nil {
		return snapRows{}, err
	}
	goose := "goose_db_version"
	if set == AnalyticsSet {
		goose = "an_goose_db_version"
	}
	v, err := store.SchemaVersion(ctx, snap.Tx, goose)
	if err != nil {
		return snapRows{}, err
	}
	if set == AnalyticsSet {
		m.AnalyticsSchema = v
	} else {
		m.ConfigSchema = v
		if m.InstallationIDs, err = store.InstallationIDsTx(ctx, snap.Tx, func(q string) string { return store.Rebind(e.DB.Driver, q) }); err != nil {
			return snapRows{}, fmt.Errorf("read the installation ID: %w", err)
		}
	}
	var out snapRows
	for _, t := range tables {
		key := dir + "/" + t.Name
		err := w.Stream(key+".jsonl", func(o io.Writer) error {
			n, err := DumpTable(ctx, snap.Tx, e.DB.Driver, t, o, DumpFilter(t))
			m.Tables[key] = n
			return err
		})
		if err != nil {
			return snapRows{}, err
		}
		if set == ConfigSet && t.Name == "sites" {
			if out.sites, err = siteIDs(ctx, snap.Tx); err != nil {
				return snapRows{}, err
			}
		}
		if set == ConfigSet && t.Name == "apps" {
			if out.apps, err = appRows(ctx, snap.Tx); err != nil {
				return snapRows{}, err
			}
		}
	}
	return out, nil
}

func siteIDs(ctx context.Context, q Querier) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT id FROM sites ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("read sites: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (e *Engine) writeSidecar(info Info) error {
	b, err := json.Marshal(info)
	if err != nil {
		return err
	}
	tmp := filepath.Join(e.tmpDir(), info.Name+".json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, e.sidecarPath(info.Name)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (e *Engine) sidecarPath(name string) string {
	return filepath.Join(e.Paths.BackupDir, strings.TrimSuffix(name, Ext)+".json")
}

// Adopt installs an already written, validated archive (an upload in <backup dir>/.tmp) as an `uploaded` backup.
func (e *Engine) Adopt(tmpPath string, m Manifest) (Info, error) {
	if err := e.ensureDirs(); err != nil {
		return Info{}, err
	}
	created := m.CreatedAt.UTC().Truncate(time.Second)
	f, err := os.Open(tmpPath)
	if err != nil {
		return Info{}, err
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	_ = f.Close()
	if err != nil {
		return Info{}, err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return Info{}, err
	}
	name, err := e.install(tmpPath, created, "uploaded")
	if err != nil {
		return Info{}, err
	}
	info := Info{Name: name, Kind: "uploaded", CreatedAt: created, SizeBytes: n, SHA256: hex.EncodeToString(h.Sum(nil)),
		NPMEVersion: m.NPMEVersion, ConfigSchema: m.ConfigSchema, AnalyticsSchema: m.AnalyticsSchema,
		IncludesAnalytics: m.AnalyticsSchema > 0, Sites: m.Sites, IncludesApps: m.Apps.Apps > 0, Apps: m.Apps,
		Notes: firstNotes(m.Missing), Valid: true}
	if err := e.writeSidecar(info); err != nil {
		e.log().Warn("backup: write listing file failed", "name", name, "err", err)
		info.Valid = false
	}
	return info, nil
}

// install moves src to a final backup name without replacing an existing file: the name is claimed with an O_EXCL
// placeholder first, the next suffix is tried on EEXIST.
func (e *Engine) install(src string, created time.Time, kind string) (string, error) {
	base := "npme-" + created.Format(nameTimeLayout) + "-" + kind
	for i := 1; i <= 999; i++ {
		name := base + Ext
		if i > 1 {
			name = base + "-" + strconv.Itoa(i) + Ext
		}
		final := filepath.Join(e.Paths.BackupDir, name)
		f, err := os.OpenFile(final, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_ = f.Close()
		if err := os.Rename(src, final); err != nil {
			_ = os.Remove(final)
			return "", err
		}
		if err := syncDir(e.Paths.BackupDir); err != nil {
			e.log().Warn("backup: sync the backup folder", "err", err)
		}
		return name, nil
	}
	return "", errors.New("backup: no free file name")
}

// nameOrder returns the time text and numeric suffix (base = 1) of a backup name.
func nameOrder(name string) (string, int) {
	mm := nameRe.FindStringSubmatch(name)
	n := 1
	if mm[3] != "" {
		n, _ = strconv.Atoi(mm[3][1:])
	}
	return mm[1], n
}

// Path returns the file path of a backup, or ErrNotFound.
func (e *Engine) Path(name string) (string, error) {
	if !nameRe.MatchString(name) {
		return "", ErrNotFound
	}
	p := filepath.Join(e.Paths.BackupDir, name)
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() {
		return "", ErrNotFound
	}
	return p, nil
}

// Get returns the listing data of one backup.
func (e *Engine) Get(name string) (Info, error) {
	p, err := e.Path(name)
	if err != nil {
		return Info{}, err
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return Info{}, ErrNotFound
	}
	return e.info(name, fi.Size()), nil
}

// info builds Info from the sidecar when it is readable; the name and the file size always come from the file itself.
func (e *Engine) info(name string, size int64) Info {
	mm := nameRe.FindStringSubmatch(name)
	info := Info{Name: name, Kind: mm[2], SizeBytes: size}
	info.CreatedAt, _ = time.Parse(nameTimeLayout, mm[1])
	b, err := os.ReadFile(e.sidecarPath(name))
	if err != nil {
		return info
	}
	var s Info
	if json.Unmarshal(b, &s) != nil {
		return info
	}
	s.Name, s.Kind, s.SizeBytes, s.Valid = name, info.Kind, size, true
	if s.CreatedAt.IsZero() {
		s.CreatedAt = info.CreatedAt
	}
	return s
}

// List returns all backups, newest first.
func (e *Engine) List() ([]Info, error) {
	ents, err := os.ReadDir(e.Paths.BackupDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Info
	for _, d := range ents {
		if !nameRe.MatchString(d.Name()) || !d.Type().IsRegular() {
			continue
		}
		fi, err := d.Info()
		if err != nil {
			continue
		}
		out = append(out, e.info(d.Name(), fi.Size()))
	}
	sort.Slice(out, func(i, j int) bool {
		ti, ni := nameOrder(out[i].Name)
		tj, nj := nameOrder(out[j].Name)
		if ti != tj {
			return ti > tj
		}
		return ni > nj
	})
	return out, nil
}

// Delete removes a backup and its sidecar.
func (e *Engine) Delete(name string) error {
	p, err := e.Path(name)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ErrNotFound
		}
		return err
	}
	if err := os.Remove(e.sidecarPath(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Prune deletes the scheduled backups beyond the newest keep and returns their names. Other kinds stay. written
// (may be empty) is the backup just written: it is kept and counts as the newest whatever its name says (after the
// clock jumped back its name sorts older). Sidecars without their archive are removed too.
func (e *Engine) Prune(keep int, written string) ([]string, error) {
	if keep < 1 {
		keep = 1
	}
	all, err := e.List()
	if err != nil {
		return nil, err
	}
	e.removeOrphanSidecars()
	var gone []string
	n := 0
	for _, in := range all {
		if in.Kind == "scheduled" && in.Name == written {
			n++
		}
	}
	for _, in := range all {
		if in.Kind != "scheduled" || in.Name == written {
			continue
		}
		if n++; n <= keep {
			continue
		}
		if err := e.Delete(in.Name); err != nil && !errors.Is(err, ErrNotFound) {
			return gone, err
		}
		gone = append(gone, in.Name)
	}
	return gone, nil
}

// removeOrphanSidecars removes listing files whose archive is gone (a sidecar is written after its archive).
func (e *Engine) removeOrphanSidecars() {
	ents, err := os.ReadDir(e.Paths.BackupDir)
	if err != nil {
		return
	}
	for _, d := range ents {
		base, ok := strings.CutSuffix(d.Name(), ".json")
		if !ok || !d.Type().IsRegular() || !nameRe.MatchString(base+Ext) {
			continue
		}
		if _, err := os.Lstat(filepath.Join(e.Paths.BackupDir, base+Ext)); errors.Is(err, fs.ErrNotExist) {
			if err := os.Remove(filepath.Join(e.Paths.BackupDir, d.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
				e.log().Warn("backup: remove a listing file without its backup", "err", err)
			}
		}
	}
}

// syncDir flushes a folder after a rename in it, so the new name survives a power loss.
func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// TotalBytes is the size of all backup files.
func (e *Engine) TotalBytes() (int64, error) {
	all, err := e.List()
	if err != nil {
		return 0, err
	}
	var n int64
	for _, in := range all {
		n += in.SizeBytes
	}
	return n, nil
}
