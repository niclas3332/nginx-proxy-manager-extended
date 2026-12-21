package sysstats

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
)

const (
	// Retention is how long the minute samples are kept.
	Retention  = 7 * 24 * time.Hour
	pruneChunk = 5000
	maxRows    = 10080 + 60 // 7 days of minutes
)

// Store keeps the minute samples in the analytics database (table an_system_samples, analytics migration 8). Writes
// go through the analytics writer, reads run on the reader pool.
type Store struct {
	db *analytics.DB
	w  *analytics.Writer
}

// NewStore creates a Store.
func NewStore(db *analytics.DB, w *analytics.Writer) *Store { return &Store{db: db, w: w} }

// Write stores one sample under its TS (a sample with the same TS is replaced).
func (s *Store) Write(ctx context.Context, smp Sample) error {
	b, err := json.Marshal(smp)
	if err != nil {
		return err
	}
	q := s.db.Rebind(`INSERT INTO an_system_samples (ts, data) VALUES (?, ?) ON CONFLICT (ts) DO UPDATE SET data = excluded.data`)
	return s.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, q, smp.TS, string(b))
		return err
	})
}

// Prune deletes the samples older than Retention in chunks of at most 5000 rows.
func (s *Store) Prune(ctx context.Context, now time.Time) error {
	cutoff := now.Add(-Retention).UnixMilli()
	q := s.db.Rebind(`DELETE FROM an_system_samples WHERE ts IN (SELECT ts FROM an_system_samples WHERE ts < ? ORDER BY ts LIMIT ?)`)
	for {
		var n int64
		err := s.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, q, cutoff, pruneChunk)
			if err != nil {
				return err
			}
			n, err = res.RowsAffected()
			return err
		})
		if err != nil {
			return err
		}
		if n < pruneChunk {
			return nil
		}
	}
}

// Range returns the samples from <= ts < to averaged per step (Aggregate; the sample TS is the start of its step).
// Steps without samples are left out.
func (s *Store) Range(ctx context.Context, from, to time.Time, step time.Duration) ([]Sample, error) {
	if step < time.Minute {
		step = time.Minute
	}
	rows, err := s.db.R.QueryContext(ctx, s.db.Rebind(`SELECT ts, data FROM an_system_samples WHERE ts >= ? AND ts < ? ORDER BY ts LIMIT ?`),
		from.UnixMilli(), to.UnixMilli(), maxRows)
	if err != nil {
		return nil, fmt.Errorf("read system samples: %w", err)
	}
	defer rows.Close()
	var all []Sample
	for rows.Next() {
		var ts int64
		var data string
		if err := rows.Scan(&ts, &data); err != nil {
			return nil, err
		}
		var smp Sample
		if err := json.Unmarshal([]byte(data), &smp); err != nil {
			continue // a row this version cannot read is skipped
		}
		smp.TS = ts
		all = append(all, smp)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return bucket(all, step), nil
}

// bucket averages the sorted samples per step.
func bucket(all []Sample, step time.Duration) []Sample {
	ms := step.Milliseconds()
	var out []Sample
	start := 0
	for i := 1; i <= len(all); i++ {
		if i == len(all) || all[i].TS/ms != all[start].TS/ms {
			agg := Aggregate(all[start:i])
			agg.TS = all[start].TS / ms * ms
			out = append(out, agg)
			start = i
		}
	}
	return out
}
