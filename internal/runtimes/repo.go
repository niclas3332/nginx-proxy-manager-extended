package runtimes

import (
	"context"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// row is one line of the runtimes table (migration 00010). At is the time of the last status change.
type row struct {
	Kind      Kind
	Version   string
	Arch      string
	Status    string
	Error     string
	SizeBytes int64
	SHA256    string
	SourceURL string
	At        time.Time
}

// repo owns the runtimes table; it runs every statement on s.DB (never inside another transaction).
type repo struct{ s *store.Store }

const rowCols = "kind, version, arch, status, error, size_bytes, sha256, source_url, installed_at"

func (r repo) List(ctx context.Context) ([]row, error) {
	rows, err := r.s.DB.QueryContext(ctx, r.s.Rebind("SELECT "+rowCols+" FROM runtimes ORDER BY kind, version"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []row
	for rows.Next() {
		var (
			w    row
			kind string
			at   int64
		)
		if err := rows.Scan(&kind, &w.Version, &w.Arch, &w.Status, &w.Error, &w.SizeBytes, &w.SHA256, &w.SourceURL, &at); err != nil {
			return nil, err
		}
		w.Kind = Kind(kind)
		if at != 0 {
			w.At = time.UnixMilli(at).UTC()
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// Put inserts or replaces the row of (kind, version).
func (r repo) Put(ctx context.Context, w row) error {
	var at int64
	if !w.At.IsZero() {
		at = w.At.UnixMilli()
	}
	_, err := r.s.DB.ExecContext(ctx, r.s.Rebind("INSERT INTO runtimes ("+rowCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "+
		"ON CONFLICT (kind, version) DO UPDATE SET arch = excluded.arch, status = excluded.status, error = excluded.error, "+
		"size_bytes = excluded.size_bytes, sha256 = excluded.sha256, source_url = excluded.source_url, installed_at = excluded.installed_at"),
		string(w.Kind), w.Version, w.Arch, w.Status, w.Error, w.SizeBytes, w.SHA256, w.SourceURL, at)
	return err
}

func (r repo) Delete(ctx context.Context, kind Kind, version string) error {
	_, err := r.s.DB.ExecContext(ctx, r.s.Rebind("DELETE FROM runtimes WHERE kind = ? AND version = ?"), string(kind), version)
	return err
}
