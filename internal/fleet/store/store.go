// Package fleetstore stores the fleet state (instances, synchronized copies, role) in tables prefixed fleet_,
// migrated by its own goose set.
package fleetstore

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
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

// Migrate applies the fleet migrations. It is safe to call at every start.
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
	HostKey    string // ssh authorized_keys line
	Priority   int
	CreatedAt  time.Time
	LastSeenAt time.Time
	Version    string
}

// Copy maps an object that was synchronized from another instance to its local object.
type Copy struct {
	Kind     string // notify_channel|notify_rule|push_subscription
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

// ListInstances returns all instances ordered by priority, then name.
func (r *Repo) ListInstances(ctx context.Context) ([]Instance, error) {
	rows, err := r.s.DB.QueryContext(ctx, "SELECT "+instanceCols+" FROM fleet_instances ORDER BY priority, name")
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
	if errors.Is(err, sql.ErrNoRows) {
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
	if errors.Is(err, sql.ErrNoRows) {
		return Copy{}, false, nil
	}
	if err != nil {
		return Copy{}, false, err
	}
	return c, true, nil
}

// DeleteAllCopies removes every copy row.
func (r *Repo) DeleteAllCopies(ctx context.Context) error {
	_, err := r.s.DB.ExecContext(ctx, "DELETE FROM fleet_copies")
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
