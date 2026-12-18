package errorlog

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	pruneChunk   = 5000
	maxListLimit = 500
	incidentCols = "id, host_id, started_at, ended_at, peak_bp, baseline_bp, errors, requests, top_cause, peak_at"
)

// Repo stores error incidents. Write and read methods run on q (the store or a transaction); Prune uses the store.
type Repo struct {
	s   *store.Store
	now func() time.Time
}

func NewRepo(s *store.Store, now func() time.Time) *Repo { return &Repo{s: s, now: now} }

func (r *Repo) stamp() int64 { return r.now().UnixMilli() }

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

// Insert sets ID (UUIDv7) when empty and StartedAt (now) when zero.
func (r *Repo) Insert(ctx context.Context, q hosts.DBTX, i *Incident) error {
	if i.ID == "" {
		u, err := uuid.NewV7()
		if err != nil {
			return err
		}
		i.ID = u.String()
	}
	if i.StartedAt.IsZero() {
		i.StartedAt = fromMillis(r.stamp())
	}
	now := r.stamp()
	_, err := q.ExecContext(ctx, r.s.Rebind("INSERT INTO error_incidents ("+incidentCols+", created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"),
		i.ID, i.HostID, i.StartedAt.UnixMilli(), toMillis(i.EndedAt), i.PeakBP, i.BaselineBP, i.Errors, i.Requests, i.TopCause, toMillis(i.PeakAt), now, now)
	return err
}

// Update writes ended_at, the rates, the peak time, the totals and the top cause of i.
func (r *Repo) Update(ctx context.Context, q hosts.DBTX, i Incident) error {
	res, err := q.ExecContext(ctx, r.s.Rebind("UPDATE error_incidents SET ended_at = ?, peak_bp = ?, baseline_bp = ?, errors = ?, requests = ?, "+
		"top_cause = ?, peak_at = ?, updated_at = ? WHERE id = ?"),
		toMillis(i.EndedAt), i.PeakBP, i.BaselineBP, i.Errors, i.Requests, i.TopCause, toMillis(i.PeakAt), r.stamp(), i.ID)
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

// Open returns every open incident (started_at DESC, id DESC).
func (r *Repo) Open(ctx context.Context, q hosts.DBTX) ([]Incident, error) {
	return r.query(ctx, q, "SELECT "+incidentCols+" FROM error_incidents WHERE ended_at = 0 ORDER BY started_at DESC, id DESC")
}

// List returns incidents in the order started_at DESC, id DESC.
func (r *Repo) List(ctx context.Context, q hosts.DBTX, f IncidentFilter) ([]Incident, error) {
	var (
		where []string
		args  []any
	)
	if f.HostIDs != nil {
		if len(f.HostIDs) == 0 {
			return nil, nil
		}
		where = append(where, "host_id IN ("+strings.TrimSuffix(strings.Repeat("?,", len(f.HostIDs)), ",")+")")
		for _, id := range f.HostIDs {
			args = append(args, id)
		}
	}
	if f.HostID != "" {
		where = append(where, "host_id = ?")
		args = append(args, f.HostID)
	}
	if f.OpenOnly {
		where = append(where, "ended_at = 0")
	}
	if f.Cursor != nil {
		where = append(where, "(started_at < ? OR (started_at = ? AND id < ?))")
		args = append(args, f.Cursor.TS, f.Cursor.TS, f.Cursor.ID)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	query := "SELECT " + incidentCols + " FROM error_incidents"
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY started_at DESC, id DESC LIMIT ?"
	args = append(args, min(limit, maxListLimit))
	return r.query(ctx, q, query, args...)
}

func (r *Repo) query(ctx context.Context, q hosts.DBTX, query string, args ...any) ([]Incident, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Incident
	for rows.Next() {
		var (
			i                    Incident
			started, ended, peak int64
		)
		if err := rows.Scan(&i.ID, &i.HostID, &started, &ended, &i.PeakBP, &i.BaselineBP, &i.Errors, &i.Requests, &i.TopCause, &peak); err != nil {
			return nil, err
		}
		i.StartedAt, i.EndedAt, i.PeakAt = fromMillis(started), fromMillis(ended), fromMillis(peak)
		out = append(out, i)
	}
	return out, rows.Err()
}

// Prune deletes closed incidents that ended before before, in chunks of at most 5000 rows. It returns the
// number of deleted rows.
func (r *Repo) Prune(ctx context.Context, before time.Time) (int64, error) {
	query := r.s.Rebind(fmt.Sprintf("DELETE FROM error_incidents WHERE id IN (SELECT id FROM error_incidents WHERE ended_at > 0 AND ended_at < ? LIMIT %d)", pruneChunk))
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
		if n == 0 {
			return total, nil
		}
	}
}
