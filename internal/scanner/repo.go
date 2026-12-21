package scanner

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	pruneChunk   = 5000
	maxListLimit = 500
	blockCols    = "id, ip, reason, note, patterns_json, host_ids_json, hits, created_at, created_by, expires_at, released_at, released_by, origin_json"
)

// Block is one blocked address (table scanner_blocks).
type Block struct {
	ID                string
	IP                netip.Addr
	Reason            string // manual | auto (before F6) | rule:<rule id> | later: honeypot:<domain>, fleet:<…>
	Note              string
	Patterns, HostIDs []string
	Hits              int
	CreatedAt         time.Time
	CreatedBy         string    // "auto" or the principal label
	ExpiresAt         time.Time // zero = until unblocked
	ReleasedAt        time.Time
	ReleasedBy        string // "expired" | "allow_list" | principal label
	// Net is the blocked range of a range block (a manual CIDR or the /64 of an IPv6 auto block); invalid for a
	// single address. IP is then the first address of the range.
	Net netip.Prefix
	// Origin is the instance that made the fleet block of a fleet copy (nil: an own block, or a copy made before the
	// origin was carried).
	Origin *BlockOrigin
}

// BlockOrigin is the instance that made a fleet block, as the fleet controller knows it: InstanceID is the
// controller's ID of the instance ("local" = the controller itself, "" = only the name is known), BlockedAt is when
// the controller stored the fleet block.
type BlockOrigin struct {
	InstanceID, InstanceName string
	BlockedAt                time.Time
}

type originJSON struct {
	InstanceID   string `json:"instance_id"`
	InstanceName string `json:"instance_name"`
	BlockedAt    int64  `json:"blocked_at"`
}

// originText is the stored form of o (empty for nil).
func originText(o *BlockOrigin) string {
	if o == nil {
		return ""
	}
	b, _ := json.Marshal(originJSON{InstanceID: o.InstanceID, InstanceName: o.InstanceName, BlockedAt: toMillis(o.BlockedAt)}) // always marshals
	return string(b)
}

// parseOrigin reads the stored form (empty = nil).
func parseOrigin(s string) (*BlockOrigin, error) {
	if s == "" {
		return nil, nil
	}
	var o originJSON
	if err := json.Unmarshal([]byte(s), &o); err != nil {
		return nil, err
	}
	return &BlockOrigin{InstanceID: o.InstanceID, InstanceName: o.InstanceName, BlockedAt: fromMillis(o.BlockedAt)}, nil
}

// Target is the stored form of the blocked addresses: the address, or the range in CIDR notation.
func (b Block) Target() string {
	if b.Net.IsValid() {
		return b.Net.String()
	}
	return b.IP.String()
}

// Active reports whether the block is not released and not expired at now.
func (b Block) Active(now time.Time) bool {
	return b.ReleasedAt.IsZero() && (b.ExpiresAt.IsZero() || now.Before(b.ExpiresAt))
}

// Cursor returns the list position just after b (created_at DESC, id DESC).
func (b Block) Cursor() audit.Cursor { return audit.Cursor{TS: b.CreatedAt.UnixMilli(), ID: b.ID} }

// BlockFilter filters List. State is active, released or all ("" = all); IP is an exact address ("" = any).
type BlockFilter struct {
	State  string
	IP     string
	Limit  int // default 100, at most 500
	Cursor *audit.Cursor
}

// Repo stores scanner blocks. Write and read methods run on q (the store or a transaction); Prune uses the store.
type Repo struct {
	s   *store.Store
	now func() time.Time
}

func NewRepo(s *store.Store, now func() time.Time) *Repo { return &Repo{s: s, now: now} }

func toMillis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func fromMillis(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func jsonList(l []string) string {
	if len(l) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(l) // a []string always marshals
	return string(b)
}

// Insert sets ID (UUIDv7) when empty and CreatedAt (now) when zero. The partial unique index allows one active
// block per address.
func (r *Repo) Insert(ctx context.Context, q hosts.DBTX, b *Block) error {
	if b.ID == "" {
		u, err := uuid.NewV7()
		if err != nil {
			return err
		}
		b.ID = u.String()
	}
	if b.CreatedAt.IsZero() {
		b.CreatedAt = fromMillis(r.now().UnixMilli())
	}
	_, err := q.ExecContext(ctx, r.s.Rebind("INSERT INTO scanner_blocks ("+blockCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"),
		b.ID, b.Target(), b.Reason, b.Note, jsonList(b.Patterns), jsonList(b.HostIDs), b.Hits,
		b.CreatedAt.UnixMilli(), b.CreatedBy, toMillis(b.ExpiresAt), toMillis(b.ReleasedAt), b.ReleasedBy, originText(b.Origin))
	return err
}

// Update writes reason, note, patterns, host IDs, hits, created_by, expires_at and origin of b.
func (r *Repo) Update(ctx context.Context, q hosts.DBTX, b Block) error {
	res, err := q.ExecContext(ctx, r.s.Rebind("UPDATE scanner_blocks SET reason = ?, note = ?, patterns_json = ?, host_ids_json = ?, hits = ?, "+
		"created_by = ?, expires_at = ?, origin_json = ? WHERE id = ?"),
		b.Reason, b.Note, jsonList(b.Patterns), jsonList(b.HostIDs), b.Hits, b.CreatedBy, toMillis(b.ExpiresAt), originText(b.Origin), b.ID)
	return affected(res, err)
}

// Reactivate writes every field of b into its stored row and makes it active again (released_at 0, released_by
// empty); hosts.ErrNotFound when there is no row with b.ID. A fleet copy whose earlier row was released uses it: the
// copy keeps the ID of the fleet block.
func (r *Repo) Reactivate(ctx context.Context, q hosts.DBTX, b Block) error {
	res, err := q.ExecContext(ctx, r.s.Rebind("UPDATE scanner_blocks SET ip = ?, reason = ?, note = ?, patterns_json = ?, host_ids_json = ?, "+
		"hits = ?, created_at = ?, created_by = ?, expires_at = ?, origin_json = ?, released_at = 0, released_by = '' WHERE id = ?"),
		b.Target(), b.Reason, b.Note, jsonList(b.Patterns), jsonList(b.HostIDs), b.Hits, b.CreatedAt.UnixMilli(), b.CreatedBy,
		toMillis(b.ExpiresAt), originText(b.Origin), b.ID)
	return affected(res, err)
}

// Get returns one block; hosts.ErrNotFound when there is none.
func (r *Repo) Get(ctx context.Context, q hosts.DBTX, id string) (Block, error) {
	l, err := r.query(ctx, q, "SELECT "+blockCols+" FROM scanner_blocks WHERE id = ?", id)
	if err != nil {
		return Block{}, err
	}
	if len(l) == 0 {
		return Block{}, hosts.ErrNotFound
	}
	return l[0], nil
}

// Release marks an active block as released at at by by; hosts.ErrNotFound when it is unknown or released.
func (r *Repo) Release(ctx context.Context, q hosts.DBTX, id string, at time.Time, by string) error {
	res, err := q.ExecContext(ctx, r.s.Rebind("UPDATE scanner_blocks SET released_at = ?, released_by = ? WHERE id = ? AND released_at = 0"),
		at.UnixMilli(), by, id)
	return affected(res, err)
}

// Active returns every block that is not released (expired ones included).
func (r *Repo) Active(ctx context.Context, q hosts.DBTX) ([]Block, error) {
	return r.query(ctx, q, "SELECT "+blockCols+" FROM scanner_blocks WHERE released_at = 0")
}

// List returns blocks in the order created_at DESC, id DESC.
func (r *Repo) List(ctx context.Context, q hosts.DBTX, f BlockFilter) ([]Block, error) {
	var (
		where []string
		args  []any
	)
	switch f.State {
	case "active":
		where = append(where, "released_at = 0")
	case "released":
		where = append(where, "released_at > 0")
	case "", "all":
	default:
		return nil, &hosts.ValidationError{Field: "state", Reason: "must be active, released or all"}
	}
	if f.IP != "" {
		where = append(where, "ip = ?")
		args = append(args, f.IP)
	}
	if f.Cursor != nil {
		where = append(where, "(created_at < ? OR (created_at = ? AND id < ?))")
		args = append(args, f.Cursor.TS, f.Cursor.TS, f.Cursor.ID)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	query := "SELECT " + blockCols + " FROM scanner_blocks"
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY created_at DESC, id DESC LIMIT ?"
	args = append(args, min(limit, maxListLimit))
	return r.query(ctx, q, query, args...)
}

// RecentAuto counts the automatic blocks of target (Block.Target) created at or after since (escalation): reason auto
// (before F6), rule:<id>, honeypot:<domain> and the fleet copies fleet:<…> except fleet:manual.
func (r *Repo) RecentAuto(ctx context.Context, q hosts.DBTX, target string, since time.Time) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT COUNT(*) FROM scanner_blocks WHERE ip = ? AND "+
		"(reason = 'auto' OR reason LIKE 'rule:%' OR reason LIKE 'honeypot:%' OR (reason LIKE 'fleet:%' AND reason <> 'fleet:manual')) AND created_at >= ?"),
		target, since.UnixMilli()).Scan(&n)
	return n, err
}

// CountByReason counts the blocks created at or after since per reason.
func (r *Repo) CountByReason(ctx context.Context, q hosts.DBTX, since time.Time) (map[string]int, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT reason, COUNT(*) FROM scanner_blocks WHERE created_at >= ? GROUP BY reason"), since.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var (
			reason string
			n      int
		)
		if err := rows.Scan(&reason, &n); err != nil {
			return nil, err
		}
		out[reason] = n
	}
	return out, rows.Err()
}

// Count counts the blocks created at or after since.
func (r *Repo) Count(ctx context.Context, q hosts.DBTX, since time.Time) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT COUNT(*) FROM scanner_blocks WHERE created_at >= ?"), since.UnixMilli()).Scan(&n)
	return n, err
}

// Prune deletes blocks released before before, in chunks of at most 5000 rows. It returns the number of deleted
// rows.
func (r *Repo) Prune(ctx context.Context, before time.Time) (int64, error) {
	query := r.s.Rebind(fmt.Sprintf("DELETE FROM scanner_blocks WHERE id IN (SELECT id FROM scanner_blocks WHERE released_at > 0 AND released_at < ? LIMIT %d)", pruneChunk))
	var total int64
	for {
		res, err := r.s.DB.ExecContext(ctx, query, before.UnixMilli())
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
		if n < pruneChunk {
			return total, nil
		}
	}
}

func (r *Repo) query(ctx context.Context, q hosts.DBTX, query string, args ...any) ([]Block, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Block
	for rows.Next() {
		var (
			b                          Block
			ip, patterns, hostIDs, org string
			created, expires, released int64
		)
		if err := rows.Scan(&b.ID, &ip, &b.Reason, &b.Note, &patterns, &hostIDs, &b.Hits, &created, &b.CreatedBy, &expires, &released, &b.ReleasedBy, &org); err != nil {
			return nil, err
		}
		if strings.Contains(ip, "/") {
			if b.Net, err = netip.ParsePrefix(ip); err != nil {
				return nil, fmt.Errorf("scanner block %s: %w", b.ID, err)
			}
			b.IP = b.Net.Addr()
		} else if b.IP, err = netip.ParseAddr(ip); err != nil {
			return nil, fmt.Errorf("scanner block %s: %w", b.ID, err)
		}
		if err := errors.Join(json.Unmarshal([]byte(patterns), &b.Patterns), json.Unmarshal([]byte(hostIDs), &b.HostIDs)); err != nil {
			return nil, fmt.Errorf("scanner block %s: %w", b.ID, err)
		}
		if b.Origin, err = parseOrigin(org); err != nil {
			return nil, fmt.Errorf("scanner block %s: origin: %w", b.ID, err)
		}
		b.CreatedAt, b.ExpiresAt, b.ReleasedAt = fromMillis(created), fromMillis(expires), fromMillis(released)
		out = append(out, b)
	}
	return out, rows.Err()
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
		return hosts.ErrNotFound
	}
	return nil
}

// In returns the blocks created in [from, to), newest first, at most limit (1 or more); more reports that more exist.
func (r *Repo) In(ctx context.Context, q hosts.DBTX, from, to time.Time, limit int) (list []Block, more bool, err error) {
	limit = max(limit, 1)
	list, err = r.query(ctx, q, "SELECT "+blockCols+" FROM scanner_blocks WHERE created_at >= ? AND created_at < ? ORDER BY created_at DESC, id DESC LIMIT ?",
		from.UnixMilli(), to.UnixMilli(), limit+1)
	if err != nil {
		return nil, false, err
	}
	if len(list) > limit {
		return list[:limit], true, nil
	}
	return list, false, nil
}

// For returns every stored block of the address a and every range block that contains it (released and expired ones
// too), newest first.
func (r *Repo) For(ctx context.Context, q hosts.DBTX, a netip.Addr) ([]Block, error) {
	a = a.WithZone("").Unmap()
	list, err := r.query(ctx, q, "SELECT "+blockCols+" FROM scanner_blocks WHERE ip = ? OR ip LIKE '%/%' ORDER BY created_at DESC, id DESC", a.String())
	if err != nil {
		return nil, err
	}
	out := []Block{}
	for _, b := range list {
		if !b.Net.IsValid() || b.Net.Contains(a) {
			out = append(out, b)
		}
	}
	return out, nil
}

// GetMany returns the blocks with these IDs (unknown IDs are left out), in chunks of 500 IDs.
func (r *Repo) GetMany(ctx context.Context, q hosts.DBTX, ids []string) ([]Block, error) {
	var out []Block
	for chunk := range slices.Chunk(ids, 500) {
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		l, err := r.query(ctx, q, "SELECT "+blockCols+" FROM scanner_blocks WHERE id IN ("+strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")+")", args...)
		if err != nil {
			return nil, err
		}
		out = append(out, l...)
	}
	return out, nil
}

// EndedSince returns the blocks of the exact targets (Block.Target texts) that ended in [since, now]: released then,
// or not released but expired then. Range blocks are only found by their own target text.
func (r *Repo) EndedSince(ctx context.Context, q hosts.DBTX, targets []string, since, now time.Time) ([]Block, error) {
	var out []Block
	s, n := since.UnixMilli(), now.UnixMilli()
	for chunk := range slices.Chunk(targets, 500) {
		args := make([]any, 0, len(chunk)+5)
		for _, t := range chunk {
			args = append(args, t)
		}
		args = append(args, s, n, s, n)
		l, err := r.query(ctx, q, "SELECT "+blockCols+" FROM scanner_blocks WHERE ip IN ("+strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")+
			") AND ((released_at >= ? AND released_at <= ?) OR (released_at = 0 AND expires_at >= ? AND expires_at <= ?)) ORDER BY created_at DESC, id DESC", args...)
		if err != nil {
			return nil, err
		}
		out = append(out, l...)
	}
	return out, nil
}

// EndedAt is when the block ended: its release, else its expiry when that passed at now; zero while it is active.
func (b Block) EndedAt(now time.Time) time.Time {
	switch {
	case !b.ReleasedAt.IsZero():
		return b.ReleasedAt
	case !b.ExpiresAt.IsZero() && !now.Before(b.ExpiresAt):
		return b.ExpiresAt
	}
	return time.Time{}
}
