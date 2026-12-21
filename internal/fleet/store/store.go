// Package fleetstore stores the fleet state (instances, synchronized copies, role) in tables prefixed fleet_,
// migrated by its own goose set. The tables exist only while the role is not off (EnsureTables when the role leaves
// off, Reset when it returns to off), so a database of an instance that never used the fleet, or left it, has no
// fleet table and older npme versions can back it up and restore it. Reads treat missing tables as empty.
package fleetstore

import (
	"cmp"
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/database"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

const gooseTable = "fleet_goose_db_version"

// ErrNotFound is returned when an instance does not exist.
var ErrNotFound = errors.New("not found")

// Tables are the fleet tables, children first (DropTables drops them in this order).
var Tables = []string{"fleet_blocks", "fleet_status_entries", "fleet_shares", "fleet_cache", "fleet_copies", "fleet_instances", gooseTable}

// Migrate applies the fleet migrations (creates the tables). It is safe to call again.
func Migrate(ctx context.Context, db *sql.DB, d config.DBDriver) error {
	var gd database.Dialect
	switch d {
	case config.DriverSQLite:
		gd = database.DialectSQLite3
	case config.DriverPostgres:
		gd = database.DialectPostgres
	default:
		return fmt.Errorf("unsupported database driver %q", d)
	}
	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		return err
	}
	st, err := database.NewStore(gd, gooseTable)
	if err != nil {
		return err
	}
	p, err := goose.NewProvider(goose.DialectCustom, db, sub, goose.WithStore(st))
	if err != nil {
		return fmt.Errorf("create fleet migration provider: %w", err)
	}
	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("run fleet migrations: %w", err)
	}
	return nil
}

// Instance is a paired instance as the controller knows it.
type Instance struct {
	ID         string
	Name       string
	URL        string
	HostKey    string // SHA256 fingerprint of the instance's SSH host key
	Priority   int
	CreatedAt  time.Time
	LastSeenAt time.Time
	Version    string
}

// Copy maps an object that was synchronized from another instance to its local object.
type Copy struct {
	Kind     string // notify_channel|notify_rule|push_subscription|certificate|dns_credential|access_list
	LocalID  string
	OriginID string
	Hash     string
}

// Repo reads and writes the fleet tables and the fleet.* kv keys.
type Repo struct {
	s   *store.Store
	now func() time.Time
}

// NewRepo returns a Repo. now is used for created_at.
func NewRepo(s *store.Store, now func() time.Time) *Repo {
	if now == nil {
		now = time.Now
	}
	return &Repo{s: s, now: now}
}

const instanceCols = "id, name, url, host_key, priority, created_at, last_seen_at, version"

func scanInstance(sc interface{ Scan(...any) error }) (Instance, error) {
	var i Instance
	var created, seen int64
	if err := sc.Scan(&i.ID, &i.Name, &i.URL, &i.HostKey, &i.Priority, &created, &seen, &i.Version); err != nil {
		return Instance{}, err
	}
	i.CreatedAt = time.UnixMilli(created).UTC()
	if seen > 0 {
		i.LastSeenAt = time.UnixMilli(seen).UTC()
	}
	return i, nil
}

// EnsureTables creates the fleet tables (or applies newer fleet migrations).
func (r *Repo) EnsureTables(ctx context.Context) error {
	return Migrate(ctx, r.s.DB, r.s.Dialect)
}

// DropTables drops every fleet table, the goose table fleet_goose_db_version included. Missing tables are fine.
func (r *Repo) DropTables(ctx context.Context) error {
	for _, t := range Tables {
		if _, err := r.s.DB.ExecContext(ctx, "DROP TABLE IF EXISTS "+t); err != nil {
			return fmt.Errorf("drop %s: %w", t, err)
		}
	}
	return nil
}

// TablesExist reports whether the fleet table fleet_instances exists.
func (r *Repo) TablesExist(ctx context.Context) (bool, error) {
	return tableExists(ctx, r.s, "fleet_instances")
}

// FleetTables returns the names of every table with the prefix fleet_ (for checks and tests).
func FleetTables(ctx context.Context, s *store.Store) ([]string, error) {
	q := `SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'fleet\_%' ESCAPE '\' ORDER BY name`
	if s.Dialect == config.DriverPostgres {
		q = `SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_name LIKE 'fleet\_%' ESCAPE '\' ORDER BY table_name`
	}
	rows, err := s.DB.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func tableExists(ctx context.Context, s *store.Store, name string) (bool, error) {
	q := "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?"
	if s.Dialect == config.DriverPostgres {
		q = "SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = ?"
	}
	var n int
	if err := s.DB.QueryRowContext(ctx, s.Rebind(q), name).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// missing reports whether err comes from a query on fleet tables that do not exist (role off): the caller treats
// that as empty. Only for queries on r.s.DB, never inside a transaction (SQLite has one connection).
func (r *Repo) missing(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	ok, cerr := r.TablesExist(ctx)
	return cerr == nil && !ok
}

// PrepareTables runs at start, before anything reads the fleet tables. A role other than off creates the tables or
// applies newer fleet migrations. Role off without a membership drops fleet tables left by an older fleet build
// (which created them at every start) or by a pairing that failed; dropped reports that.
func (r *Repo) PrepareTables(ctx context.Context) (dropped bool, err error) {
	role, err := r.Role(ctx)
	if err != nil {
		return false, err
	}
	if role != "off" {
		return false, r.EnsureTables(ctx)
	}
	if _, member, err := r.s.KVGet(ctx, membershipKey); err != nil || member {
		return false, err
	}
	left, err := FleetTables(ctx, r.s)
	if err != nil || len(left) == 0 {
		return false, err
	}
	return true, r.DropTables(ctx)
}

const membershipKey = "fleet.membership"

// IdentityKey is the kv key of the instance's SSH identity (see fleet.LoadIdentity).
const IdentityKey = "fleet.identity"

// Reset returns the instance to "no fleet": it drops every fleet table and deletes every fleet.* kv key (the role
// too; a missing role is off). keepIdentity keeps fleet.identity, which a running npme holds in memory. The tables
// are dropped first, so a failed Reset leaves the kv state (role, membership) for a retry.
func (r *Repo) Reset(ctx context.Context, keepIdentity bool) error {
	if err := r.DropTables(ctx); err != nil {
		return err
	}
	q := `DELETE FROM kv WHERE key LIKE 'fleet.%'`
	args := []any{}
	if keepIdentity {
		q += " AND key <> ?"
		args = append(args, IdentityKey)
	}
	if _, err := r.s.DB.ExecContext(ctx, r.s.Rebind(q), args...); err != nil {
		return fmt.Errorf("delete the fleet settings: %w", err)
	}
	return nil
}

// ResetIf runs Reset(keepIdentity = true) only while the role is still from (a compare-and-set like SetRoleIf).
func (r *Repo) ResetIf(ctx context.Context, from string) error {
	roleMu.Lock()
	defer roleMu.Unlock()
	cur, err := r.Role(ctx)
	if err != nil {
		return err
	}
	if cur != from {
		return ErrRoleChanged
	}
	return r.Reset(ctx, true)
}

// ListInstances returns all instances ordered by priority, then name.
func (r *Repo) ListInstances(ctx context.Context) ([]Instance, error) {
	rows, err := r.s.DB.QueryContext(ctx, "SELECT "+instanceCols+" FROM fleet_instances ORDER BY priority, name")
	if r.missing(ctx, err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Instance
	for rows.Next() {
		i, err := scanInstance(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// GetInstance returns the instance or ErrNotFound.
func (r *Repo) GetInstance(ctx context.Context, id string) (Instance, error) {
	i, err := scanInstance(r.s.DB.QueryRowContext(ctx, r.s.Rebind("SELECT "+instanceCols+" FROM fleet_instances WHERE id = ?"), id))
	if errors.Is(err, sql.ErrNoRows) || r.missing(ctx, err) {
		return Instance{}, ErrNotFound
	}
	return i, err
}

// CreateInstance inserts i; a zero CreatedAt becomes now. A duplicate name is a unique violation
// (see store.IsUniqueViolation).
func (r *Repo) CreateInstance(ctx context.Context, i *Instance) error {
	if i.CreatedAt.IsZero() {
		i.CreatedAt = r.now().UTC()
	}
	var seen int64
	if !i.LastSeenAt.IsZero() {
		seen = i.LastSeenAt.UnixMilli()
	}
	_, err := r.s.DB.ExecContext(ctx, r.s.Rebind("INSERT INTO fleet_instances ("+instanceCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?)"),
		i.ID, i.Name, i.URL, i.HostKey, i.Priority, i.CreatedAt.UnixMilli(), seen, i.Version)
	return err
}

// UpdateInstance changes name, url, host key and priority.
func (r *Repo) UpdateInstance(ctx context.Context, i Instance) error {
	res, err := r.s.DB.ExecContext(ctx, r.s.Rebind("UPDATE fleet_instances SET name = ?, url = ?, host_key = ?, priority = ? WHERE id = ?"),
		i.Name, i.URL, i.HostKey, i.Priority, i.ID)
	return affected(res, err)
}

// DeleteInstance removes the instance.
func (r *Repo) DeleteInstance(ctx context.Context, id string) error {
	res, err := r.s.DB.ExecContext(ctx, r.s.Rebind("DELETE FROM fleet_instances WHERE id = ?"), id)
	return affected(res, err)
}

// TouchInstance records that the instance was seen at seenAt, running version.
func (r *Repo) TouchInstance(ctx context.Context, id string, seenAt time.Time, version string) error {
	res, err := r.s.DB.ExecContext(ctx, r.s.Rebind("UPDATE fleet_instances SET last_seen_at = ?, version = ? WHERE id = ?"),
		seenAt.UnixMilli(), version, id)
	if r.missing(ctx, err) {
		return ErrNotFound
	}
	return affected(res, err)
}

func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DB is the database handle for PutCopy and DeleteCopy outside a transaction.
func (r *Repo) DB() hosts.DBTX { return r.s.DB }

// ListCopies returns the copies of kind.
func (r *Repo) ListCopies(ctx context.Context, kind string) ([]Copy, error) {
	rows, err := r.s.DB.QueryContext(ctx, r.s.Rebind("SELECT kind, local_id, origin_id, hash FROM fleet_copies WHERE kind = ? ORDER BY origin_id"), kind)
	if r.missing(ctx, err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Copy
	for rows.Next() {
		var c Copy
		if err := rows.Scan(&c.Kind, &c.LocalID, &c.OriginID, &c.Hash); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// PutCopy inserts or updates the copy of (kind, origin id) inside q.
func (r *Repo) PutCopy(ctx context.Context, q hosts.DBTX, c Copy) error {
	_, err := q.ExecContext(ctx, r.s.Rebind(`INSERT INTO fleet_copies (kind, origin_id, local_id, hash) VALUES (?, ?, ?, ?)
ON CONFLICT (kind, origin_id) DO UPDATE SET local_id = excluded.local_id, hash = excluded.hash`),
		c.Kind, c.OriginID, c.LocalID, c.Hash)
	return err
}

// DeleteCopy removes the copy of (kind, origin id); a missing row is not an error.
func (r *Repo) DeleteCopy(ctx context.Context, q hosts.DBTX, kind, originID string) error {
	_, err := q.ExecContext(ctx, r.s.Rebind("DELETE FROM fleet_copies WHERE kind = ? AND origin_id = ?"), kind, originID)
	return err
}

// CopyByLocal finds the copy whose local object is localID.
func (r *Repo) CopyByLocal(ctx context.Context, kind, localID string) (Copy, bool, error) {
	var c Copy
	err := r.s.DB.QueryRowContext(ctx, r.s.Rebind("SELECT kind, local_id, origin_id, hash FROM fleet_copies WHERE kind = ? AND local_id = ?"),
		kind, localID).Scan(&c.Kind, &c.LocalID, &c.OriginID, &c.Hash)
	if errors.Is(err, sql.ErrNoRows) || r.missing(ctx, err) {
		return Copy{}, false, nil
	}
	if err != nil {
		return Copy{}, false, err
	}
	return c, true, nil
}

// DeleteAllCopies removes every copy row (none when the tables do not exist).
func (r *Repo) DeleteAllCopies(ctx context.Context) error {
	_, err := r.s.DB.ExecContext(ctx, "DELETE FROM fleet_copies")
	if r.missing(ctx, err) {
		return nil
	}
	return err
}

// CacheRow is the stored answer of one cached list of an instance (the controller's cache, see fleet.Cache).
// ParamsKey is the fixed query of the operation.
type CacheRow struct {
	InstanceID, Operation, ParamsKey, Body, ETag string
	FetchedAt                                    time.Time
}

// PutCache inserts or replaces the row of (instance, operation, params key). Without the fleet tables (role off) it
// writes nothing and returns nil: a fetch may end after the tables were dropped.
func (r *Repo) PutCache(ctx context.Context, c CacheRow) error {
	_, err := r.s.DB.ExecContext(ctx, r.s.Rebind(`INSERT INTO fleet_cache (instance_id, operation, params_key, body, etag, fetched_at)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT (instance_id, operation, params_key) DO UPDATE SET body = excluded.body, etag = excluded.etag, fetched_at = excluded.fetched_at`),
		c.InstanceID, c.Operation, c.ParamsKey, c.Body, c.ETag, c.FetchedAt.UnixMilli())
	if r.missing(ctx, err) {
		return nil
	}
	return err
}

// ListCache returns every cache row ordered by instance, operation and params key (none without the tables).
func (r *Repo) ListCache(ctx context.Context) ([]CacheRow, error) {
	rows, err := r.s.DB.QueryContext(ctx, `SELECT instance_id, operation, params_key, body, etag, fetched_at FROM fleet_cache
ORDER BY instance_id, operation, params_key`)
	if r.missing(ctx, err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CacheRow
	for rows.Next() {
		var c CacheRow
		var at int64
		if err := rows.Scan(&c.InstanceID, &c.Operation, &c.ParamsKey, &c.Body, &c.ETag, &at); err != nil {
			return nil, err
		}
		c.FetchedAt = time.UnixMilli(at).UTC()
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteCache removes every cache row of the instance (nothing to do without the tables).
func (r *Repo) DeleteCache(ctx context.Context, instanceID string) error {
	_, err := r.s.DB.ExecContext(ctx, r.s.Rebind("DELETE FROM fleet_cache WHERE instance_id = ?"), instanceID)
	if r.missing(ctx, err) {
		return nil
	}
	return err
}

const roleKey = "fleet.role"

// Role returns off, controller or managed; a missing key is off.
func (r *Repo) Role(ctx context.Context) (string, error) {
	v, ok, err := r.s.KVGet(ctx, roleKey)
	if err != nil {
		return "", err
	}
	if !ok || v == "" {
		return "off", nil
	}
	return v, nil
}

// SetRole stores the role (off, controller or managed).
func (r *Repo) SetRole(ctx context.Context, role string) error {
	switch role {
	case "off", "controller", "managed":
	default:
		return fmt.Errorf("invalid fleet role %q", role)
	}
	return r.s.KVSet(ctx, roleKey, role)
}

// ErrRoleChanged: SetRoleIf found another role than expected.
var ErrRoleChanged = errors.New("fleet: the role changed meanwhile")

var roleMu sync.Mutex // one process owns the database; makes SetRoleIf a compare-and-set

// SetRoleIf sets the role to "to" only while it is still "from" (a missing key is off).
func (r *Repo) SetRoleIf(ctx context.Context, from, to string) error {
	roleMu.Lock()
	defer roleMu.Unlock()
	cur, err := r.Role(ctx)
	if err != nil {
		return err
	}
	if cur != from {
		return ErrRoleChanged
	}
	return r.SetRole(ctx, to)
}

// GetJSON decodes the kv value of key into v; the bool is false when the key is missing.
func (r *Repo) GetJSON(ctx context.Context, key string, v any) (bool, error) {
	s, ok, err := r.s.KVGet(ctx, key)
	if err != nil || !ok {
		return false, err
	}
	if err := json.Unmarshal([]byte(s), v); err != nil {
		return true, fmt.Errorf("decode %s: %w", key, err)
	}
	return true, nil
}

// PutJSON stores v as JSON under key.
func (r *Repo) PutJSON(ctx context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return r.s.KVSet(ctx, key, string(b))
}

// DeleteKey removes the kv key; a missing key is not an error.
func (r *Repo) DeleteKey(ctx context.Context, key string) error {
	_, err := r.s.DB.ExecContext(ctx, r.s.Rebind("DELETE FROM kv WHERE key = ?"), key)
	return err
}

// Share is the share choice of one object of the controller: mode none|all|selected, Instances only with selected.
type Share struct {
	Kind      string
	ObjectID  string
	Mode      string
	Instances []string
	UpdatedAt int64
}

func scanShare(sc interface{ Scan(...any) error }) (Share, error) {
	var s Share
	var inst string
	if err := sc.Scan(&s.Kind, &s.ObjectID, &s.Mode, &inst, &s.UpdatedAt); err != nil {
		return Share{}, err
	}
	if err := json.Unmarshal([]byte(inst), &s.Instances); err != nil {
		return Share{}, fmt.Errorf("decode share instances: %w", err)
	}
	return s, nil
}

const shareCols = "kind, object_id, mode, instances, updated_at"

// GetShare returns the share row of (kind, id); the bool is false without a row (or without the tables).
func (r *Repo) GetShare(ctx context.Context, kind, id string) (Share, bool, error) {
	s, err := scanShare(r.s.DB.QueryRowContext(ctx, r.s.Rebind("SELECT "+shareCols+" FROM fleet_shares WHERE kind = ? AND object_id = ?"), kind, id))
	if errors.Is(err, sql.ErrNoRows) || r.missing(ctx, err) {
		return Share{}, false, nil
	}
	if err != nil {
		return Share{}, false, err
	}
	return s, true, nil
}

// PutShare inserts or replaces the row; a zero UpdatedAt becomes now.
func (r *Repo) PutShare(ctx context.Context, s Share) error {
	if s.UpdatedAt == 0 {
		s.UpdatedAt = r.now().UnixMilli()
	}
	inst := s.Instances
	if inst == nil {
		inst = []string{}
	}
	b, err := json.Marshal(inst)
	if err != nil {
		return err
	}
	_, err = r.s.DB.ExecContext(ctx, r.s.Rebind(`INSERT INTO fleet_shares (kind, object_id, mode, instances, updated_at) VALUES (?, ?, ?, ?, ?)
ON CONFLICT (kind, object_id) DO UPDATE SET mode = excluded.mode, instances = excluded.instances, updated_at = excluded.updated_at`),
		s.Kind, s.ObjectID, s.Mode, string(b), s.UpdatedAt)
	return err
}

// DeleteShare removes the row; a missing row is not an error.
func (r *Repo) DeleteShare(ctx context.Context, kind, id string) error {
	_, err := r.s.DB.ExecContext(ctx, r.s.Rebind("DELETE FROM fleet_shares WHERE kind = ? AND object_id = ?"), kind, id)
	if r.missing(ctx, err) {
		return nil
	}
	return err
}

// ListShares returns every share row ordered by kind and object (none without the tables).
func (r *Repo) ListShares(ctx context.Context) ([]Share, error) {
	rows, err := r.s.DB.QueryContext(ctx, "SELECT "+shareCols+" FROM fleet_shares ORDER BY kind, object_id")
	if r.missing(ctx, err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Share
	for rows.Next() {
		s, err := scanShare(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// DropShareInstance removes instanceID from the instance list of every row. A row whose mode is selected and
// whose list becomes empty stays (it then shares with nobody).
func (r *Repo) DropShareInstance(ctx context.Context, instanceID string) error {
	list, err := r.ListShares(ctx)
	if err != nil {
		return err
	}
	for _, s := range list {
		if s.Mode != "selected" || !slices.Contains(s.Instances, instanceID) {
			continue
		}
		s.Instances = slices.DeleteFunc(slices.Clone(s.Instances), func(v string) bool { return v == instanceID })
		if err := r.PutShare(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

// StatusEntry is one entry of a status page on this instance that lists a monitor of another instance (the
// controller, InstanceID "controller", or another managed instance). Label is what visitors see; Snapshot is the
// JSON of the monitor's public snapshot (uptime.PublicSnapshot) as the status feeder stored it, FetchedAt (unix ms,
// 0 = never) when the feeder fetched it and Error the feeder's last problem code ("" = none).
type StatusEntry struct {
	PageID                                           string
	Position                                         int
	InstanceID, InstanceName, MonitorID, MonitorName string
	Label, Snapshot                                  string
	FetchedAt                                        int64
	Error                                            string
}

const statusEntryCols = "page_id, position, instance_id, instance_name, monitor_id, monitor_name, label, snapshot, fetched_at, error"

func scanStatusEntry(sc interface{ Scan(...any) error }) (StatusEntry, error) {
	var e StatusEntry
	err := sc.Scan(&e.PageID, &e.Position, &e.InstanceID, &e.InstanceName, &e.MonitorID, &e.MonitorName, &e.Label, &e.Snapshot,
		&e.FetchedAt, &e.Error)
	return e, err
}

// StatusEntries returns the entries of the pages ordered by page and position; nil pageIDs = every page, an empty
// list none. Without the tables (role off) there are none.
func (r *Repo) StatusEntries(ctx context.Context, pageIDs []string) ([]StatusEntry, error) {
	if pageIDs != nil && len(pageIDs) == 0 {
		return nil, nil
	}
	q, args := "SELECT "+statusEntryCols+" FROM fleet_status_entries", []any{}
	if pageIDs != nil {
		q += " WHERE page_id IN (" + strings.TrimSuffix(strings.Repeat("?, ", len(pageIDs)), ", ") + ")"
		for _, id := range pageIDs {
			args = append(args, id)
		}
	}
	rows, err := r.s.DB.QueryContext(ctx, r.s.Rebind(q+" ORDER BY page_id, position"), args...)
	if r.missing(ctx, err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StatusEntry
	for rows.Next() {
		e, err := scanStatusEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// sameTarget reports whether the new entry n names the monitor of the stored row o: by instance ID when n has one,
// else by instance name, and by monitor ID when n has one, else by monitor name.
func sameTarget(n, o StatusEntry) bool {
	inst := n.InstanceID == o.InstanceID
	if n.InstanceID == "" {
		inst = n.InstanceName != "" && n.InstanceName == o.InstanceName
	}
	mon := n.MonitorID == o.MonitorID
	if n.MonitorID == "" {
		mon = n.MonitorName != "" && n.MonitorName == o.MonitorName
	}
	return inst && mon
}

// ReplaceStatusEntries replaces every entry of the page with list inside tx (PageID of the entries is set to pageID).
// An entry without snapshot that names the monitor of a stored row (see sameTarget; each row once) keeps that row's
// snapshot, fetched_at and error and fills its empty IDs and names from it, so saving a page again does not drop
// the data the feeder stored.
func (r *Repo) ReplaceStatusEntries(ctx context.Context, tx *sql.Tx, pageID string, list []StatusEntry) error {
	rows, err := tx.QueryContext(ctx, r.s.Rebind("SELECT "+statusEntryCols+" FROM fleet_status_entries WHERE page_id = ? ORDER BY position"), pageID)
	if err != nil {
		return err
	}
	var old []StatusEntry
	for rows.Next() {
		e, err := scanStatusEntry(rows)
		if err != nil {
			rows.Close()
			return err
		}
		old = append(old, e)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if err := r.DeleteStatusEntries(ctx, tx, pageID); err != nil {
		return err
	}
	used := make([]bool, len(old))
	for _, e := range list {
		e.PageID = pageID
		if e.Snapshot == "" && e.FetchedAt == 0 {
			for i, o := range old {
				if used[i] || !sameTarget(e, o) {
					continue
				}
				used[i] = true
				e.Snapshot, e.FetchedAt, e.Error = o.Snapshot, o.FetchedAt, o.Error
				e.InstanceID = cmp.Or(e.InstanceID, o.InstanceID)
				e.InstanceName = cmp.Or(e.InstanceName, o.InstanceName)
				e.MonitorID = cmp.Or(e.MonitorID, o.MonitorID)
				e.MonitorName = cmp.Or(e.MonitorName, o.MonitorName)
				break
			}
		}
		if _, err := tx.ExecContext(ctx, r.s.Rebind("INSERT INTO fleet_status_entries ("+statusEntryCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"),
			e.PageID, e.Position, e.InstanceID, e.InstanceName, e.MonitorID, e.MonitorName, e.Label, e.Snapshot, e.FetchedAt, e.Error); err != nil {
			return err
		}
	}
	return nil
}

// DeleteStatusEntries removes every entry of the page inside tx.
func (r *Repo) DeleteStatusEntries(ctx context.Context, tx *sql.Tx, pageID string) error {
	_, err := tx.ExecContext(ctx, r.s.Rebind("DELETE FROM fleet_status_entries WHERE page_id = ?"), pageID)
	return err
}

// UpdateStatusFeed stores what the status feeder found for one entry: the identity fields and the error of set and,
// with snapshot, also set.Snapshot and set.FetchedAt (else both stay). It changes the row only while page, position
// and the four stored identity fields still equal match, so an entry edited since the feeder read it is never
// overwritten; the bool reports whether a row changed. Without the tables nothing changes.
func (r *Repo) UpdateStatusFeed(ctx context.Context, match, set StatusEntry, snapshot bool) (bool, error) {
	q := "UPDATE fleet_status_entries SET instance_id = ?, instance_name = ?, monitor_id = ?, monitor_name = ?, error = ?"
	args := []any{set.InstanceID, set.InstanceName, set.MonitorID, set.MonitorName, set.Error}
	if snapshot {
		q += ", snapshot = ?, fetched_at = ?"
		args = append(args, set.Snapshot, set.FetchedAt)
	}
	q += " WHERE page_id = ? AND position = ? AND instance_id = ? AND instance_name = ? AND monitor_id = ? AND monitor_name = ?"
	args = append(args, match.PageID, match.Position, match.InstanceID, match.InstanceName, match.MonitorID, match.MonitorName)
	res, err := r.s.DB.ExecContext(ctx, r.s.Rebind(q), args...)
	if r.missing(ctx, err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// FeedEntry is a status entry with the history days of its page (what the status feeder reads).
type FeedEntry struct {
	StatusEntry
	HistoryDays int
}

// FeedEntries returns every entry of an existing page with the page's history days, ordered by page and position;
// Snapshot is left empty (the feeder never reads it). Without the tables there are none.
func (r *Repo) FeedEntries(ctx context.Context) ([]FeedEntry, error) {
	rows, err := r.s.DB.QueryContext(ctx, `SELECT e.page_id, e.position, e.instance_id, e.instance_name, e.monitor_id, e.monitor_name,
       e.label, e.fetched_at, e.error, p.history_days
FROM fleet_status_entries e JOIN status_pages p ON p.id = e.page_id
ORDER BY e.page_id, e.position`)
	if r.missing(ctx, err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FeedEntry
	for rows.Next() {
		var f FeedEntry
		e := &f.StatusEntry
		if err := rows.Scan(&e.PageID, &e.Position, &e.InstanceID, &e.InstanceName, &e.MonitorID, &e.MonitorName, &e.Label,
			&e.FetchedAt, &e.Error, &f.HistoryDays); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// DeleteOrphanStatusEntries removes entries whose status page no longer exists and entries at a position a local
// monitor row of the same page holds (both can be left by a backup restore, which keeps the fleet tables, or by a
// page saved while the fleet role could not be read). It returns the number of removed rows; without the tables 0.
func (r *Repo) DeleteOrphanStatusEntries(ctx context.Context) (int64, error) {
	res, err := r.s.DB.ExecContext(ctx, `DELETE FROM fleet_status_entries
WHERE NOT EXISTS (SELECT 1 FROM status_pages p WHERE p.id = fleet_status_entries.page_id)
   OR EXISTS (SELECT 1 FROM status_page_monitors m WHERE m.page_id = fleet_status_entries.page_id AND m.position = fleet_status_entries.position)`)
	if r.missing(ctx, err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// FleetBlock is one fleet block of the controller (F6): the blocked address or range applies on every instance the
// fleet_blocks share includes. Rule is the part of the copies' reason after fleet: (manual, a rule ID or
// honeypot:<domain>); Source names the instance that reported an automatic block ("" = the controller), SourceID is
// its instance ID ("local" = the controller's own automatic block, "" = an admin made it on the controller, or the
// block was stored before the column); times are unix ms, ExpiresAt 0 = until unblocked.
type FleetBlock struct {
	ID, Target, Rule, Note      string
	Patterns                    []string
	Source, SourceID, CreatedBy string
	CreatedAt, ExpiresAt        int64
}

const fleetBlockCols = "id, target, rule, note, patterns, source, source_id, created_by, created_at, expires_at"

// FleetBlocks returns every fleet block ordered by created_at, id (none without the tables).
func (r *Repo) FleetBlocks(ctx context.Context) ([]FleetBlock, error) {
	rows, err := r.s.DB.QueryContext(ctx, "SELECT "+fleetBlockCols+" FROM fleet_blocks ORDER BY created_at, id")
	if r.missing(ctx, err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FleetBlock
	for rows.Next() {
		var b FleetBlock
		var patterns string
		if err := rows.Scan(&b.ID, &b.Target, &b.Rule, &b.Note, &patterns, &b.Source, &b.SourceID, &b.CreatedBy, &b.CreatedAt, &b.ExpiresAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(patterns), &b.Patterns); err != nil {
			return nil, fmt.Errorf("fleet block %s: %w", b.ID, err)
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// InsertFleetBlock stores b; a zero CreatedAt becomes now. A second block of the same target is a unique violation
// (see store.IsUniqueViolation).
func (r *Repo) InsertFleetBlock(ctx context.Context, b FleetBlock) error {
	if b.CreatedAt == 0 {
		b.CreatedAt = r.now().UnixMilli()
	}
	p := b.Patterns
	if p == nil {
		p = []string{}
	}
	pj, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = r.s.DB.ExecContext(ctx, r.s.Rebind("INSERT INTO fleet_blocks ("+fleetBlockCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"),
		b.ID, b.Target, b.Rule, b.Note, string(pj), b.Source, b.SourceID, b.CreatedBy, b.CreatedAt, b.ExpiresAt)
	return err
}

// DeleteFleetBlock removes the fleet block; false when there is none (or no tables).
func (r *Repo) DeleteFleetBlock(ctx context.Context, id string) (bool, error) {
	res, err := r.s.DB.ExecContext(ctx, r.s.Rebind("DELETE FROM fleet_blocks WHERE id = ?"), id)
	if r.missing(ctx, err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ExpireFleetBlocks deletes the fleet blocks that ended at or before now (expires_at > 0) and returns their IDs (none
// without the tables).
func (r *Repo) ExpireFleetBlocks(ctx context.Context, now int64) ([]string, error) {
	rows, err := r.s.DB.QueryContext(ctx, r.s.Rebind("SELECT id FROM fleet_blocks WHERE expires_at > 0 AND expires_at <= ?"), now)
	if r.missing(ctx, err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, id := range ids {
		ok, err := r.DeleteFleetBlock(ctx, id)
		if err != nil {
			return out, err
		}
		if ok {
			out = append(out, id)
		}
	}
	return out, nil
}
