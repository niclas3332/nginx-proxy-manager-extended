package analytics

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
)

const (
	jobChunk    = 5000 // rows per statement and Exec of the write jobs
	truncChunk  = 1000 // rows per Exec when IPs are truncated in Go (one UPDATE per row)
	minuteKeep  = 7 * dayMS
	hourKeep    = 365 * dayMS
	kvPrunedDay = "retention:pruned_day"
)

// rowKey is the physical row identifier used for chunked deletes on tables
// without an id column.
func (d *DB) rowKey() string {
	if d.Dialect == config.DriverPostgres {
		return "ctid"
	}
	return "rowid"
}

// execChunks runs stmt (which must change at most jobChunk rows, and rows it
// changed must no longer match) in its own Exec until it changes fewer than
// jobChunk rows. after runs inside every Exec after stmt.
func (j *Jobs) execChunks(ctx context.Context, stmt string, args []any, after func()) (int64, error) {
	var total int64
	for {
		var n int64
		err := j.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, j.db.Rebind(stmt), args...)
			if err != nil {
				return err
			}
			n, err = res.RowsAffected()
			if after != nil {
				after()
			}
			return err
		})
		if err != nil {
			return total, err
		}
		total += n
		if n < jobChunk {
			return total, nil
		}
		if err := ctx.Err(); err != nil {
			return total, err
		}
	}
}

// Retention deletes raw rows older than raw_retention_days that the rollup
// has passed (id <= rollup:last_id) and whose UTC day is closed (day <=
// rollup:closed_day), minute buckets older than 7 days and hour buckets older
// than 365 days. Day rollups, visitors and top lists are kept forever.
func (j *Jobs) Retention(ctx context.Context) error {
	now := j.now().UnixMilli()
	cutoff := now - int64(j.settings().RawRetentionDays)*dayMS

	var lastID int64
	var closedEnd int64 // first ms after the last closed day; 0 = no day closed
	err := j.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		if lastID, err = kvInt(ctx, j.db, tx, kvRollupLastID); err != nil {
			return err
		}
		var v string
		err = tx.QueryRowContext(ctx, j.db.Rebind("SELECT value FROM an_kv WHERE key = ?"), kvClosedDay).Scan(&v)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read %s: %w", kvClosedDay, err)
		}
		d, err := time.Parse(time.DateOnly, v)
		if err != nil {
			return fmt.Errorf("%s: %w", kvClosedDay, err)
		}
		closedEnd = d.UnixMilli() + dayMS
		return nil
	})
	if err != nil {
		return fmt.Errorf("retention: %w", err)
	}

	if closedEnd > 0 && lastID > 0 {
		before := min(cutoff, closedEnd)
		if _, err := j.execChunks(ctx, "DELETE FROM an_requests WHERE id IN (SELECT id FROM an_requests WHERE ts < ? AND id <= ? LIMIT "+
			strconv.Itoa(jobChunk)+")", []any{before, lastID}, nil); err != nil {
			return fmt.Errorf("retention raw rows: %w", err)
		}
	}
	for _, t := range []struct {
		table  string
		before int64
	}{{"an_rollup_minute", now - minuteKeep}, {"an_rollup_hour", now - hourKeep}} {
		k := j.db.rowKey()
		if _, err := j.execChunks(ctx, "DELETE FROM "+t.table+" WHERE "+k+" IN (SELECT "+k+" FROM "+t.table+
			" WHERE bucket < ? LIMIT "+strconv.Itoa(jobChunk)+")", []any{t.before}, nil); err != nil {
			return fmt.Errorf("retention %s: %w", t.table, err)
		}
	}
	return nil
}

// Prune deletes path, user agent and referrer dictionary entries that no raw
// row uses, once per UTC day (an_kv retention:pruned_day). Every Exec that
// deletes entries also clears the writer's dictionary caches, so no batch
// uses a deleted ID. Domains and ASNs are never pruned: rollups use them.
func (j *Jobs) Prune(ctx context.Context) error {
	today := utcDay(j.now())
	var done bool
	err := j.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var v string
		err := tx.QueryRowContext(ctx, j.db.Rebind("SELECT value FROM an_kv WHERE key = ?"), kvPrunedDay).Scan(&v)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		done = err == nil && v == today
		return err
	})
	if err != nil {
		return fmt.Errorf("prune: %w", err)
	}
	if done {
		return nil
	}
	// Request IDs only grow: rows with id <= maxID are all visible now, rows
	// stored later have a larger id and are checked again in the delete.
	var maxID int64
	if err := j.db.R.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM an_requests").Scan(&maxID); err != nil {
		return fmt.Errorf("prune: read max request id: %w", err)
	}
	for _, d := range []struct{ table, col string }{
		{"an_paths", "path_id"}, {"an_agents", "agent_id"}, {"an_referrers", "referrer_id"},
	} {
		if err := j.pruneDict(ctx, d.table, d.col, maxID); err != nil {
			return fmt.Errorf("prune %s: %w", d.table, err)
		}
	}
	err = j.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return setKV(ctx, j.db, tx, kvPrunedDay, today)
	})
	if err != nil {
		return fmt.Errorf("prune: %w", err)
	}
	return nil
}

// pruneDict finds the entries of table that no request up to maxID uses with
// a full scan on the reader, off the writer. It then deletes them through the
// writer in chunks, skipping entries that a request stored after maxID uses,
// and clears the writer's dictionary caches in every deleting Exec, so no
// batch uses a deleted ID.
func (j *Jobs) pruneDict(ctx context.Context, table, col string, maxID int64) error {
	rs, err := j.db.R.QueryContext(ctx, j.db.Rebind("SELECT x.id FROM "+table+" x LEFT JOIN an_requests r ON r."+col+
		" = x.id AND r.id <= ? WHERE r.id IS NULL"), maxID)
	if err != nil {
		return err
	}
	var ids []any
	for rs.Next() {
		var id int64
		if err := rs.Scan(&id); err != nil {
			_ = rs.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rs.Err(), rs.Close()); err != nil {
		return err
	}
	for chunk := range chunks(ids, jobChunk) {
		stmt := j.db.Rebind("DELETE FROM " + table + " WHERE id IN (" + placeholders(len(chunk)) +
			") AND NOT EXISTS (SELECT 1 FROM an_requests r WHERE r.id > ? AND r." + col + " = " + table + ".id)")
		args := append(append([]any{}, chunk...), maxID)
		err := j.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, stmt, args...)
			j.w.ResetDictionaries()
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// Anonymize applies the privacy levels to stored rows. Per level of the hosts
// in s (hosts not in s and the default server follow the global level):
// anonymize_after schedules ip_anon_at (only earlier, never later),
// anonymous truncates full IPs, no_ip and off clear them. Then the full IPs
// of all hosts whose ip_anon_at has passed are truncated. full changes
// nothing: a looser level never restores data.
func (j *Jobs) Anonymize(ctx context.Context, s *Snapshot) error {
	settings := j.settings()
	byLevel := map[string][]string{} // explicit level other than the global one → host IDs
	var explicit []string            // hosts that do not follow the global level
	if s != nil {
		for id := range s.Hosts {
			if l := s.Level(id, settings); l != settings.Privacy {
				byLevel[l] = append(byLevel[l], id)
				explicit = append(explicit, id)
			}
		}
	}
	slices.Sort(explicit)

	type group struct {
		level string
		cond  string
		args  []any
	}
	groups := []group{{level: settings.Privacy}}
	if len(explicit) > 0 {
		groups[0].cond, groups[0].args = "host_id NOT IN ("+placeholders(len(explicit))+")", anySlice(explicit)
	} else {
		groups[0].cond = "1 = 1"
	}
	levels := make([]string, 0, len(byLevel))
	for l := range byLevel {
		levels = append(levels, l)
	}
	slices.Sort(levels)
	for _, l := range levels {
		ids := byLevel[l]
		slices.Sort(ids)
		groups = append(groups, group{level: l, cond: "host_id IN (" + placeholders(len(ids)) + ")", args: anySlice(ids)})
	}

	lim := " LIMIT " + strconv.Itoa(jobChunk) + ")"
	for _, g := range groups {
		var err error
		switch g.level {
		case "anonymize_after":
			d := int64(settings.AnonymizeDays) * dayMS
			_, err = j.execChunks(ctx, "UPDATE an_requests SET ip_anon_at = ts + ? WHERE id IN (SELECT id FROM an_requests WHERE "+
				g.cond+" AND ip_state = 0 AND (ip_anon_at = 0 OR ip_anon_at > ts + ?)"+lim,
				append(append([]any{d}, g.args...), d), nil)
		case "anonymous":
			err = j.truncate(ctx, g.cond+" AND ip_state = 0", g.args)
		case "no_ip", "off":
			_, err = j.execChunks(ctx, "UPDATE an_requests SET ip = '', ip_state = 2 WHERE id IN (SELECT id FROM an_requests WHERE "+
				g.cond+" AND ip_state < 2"+lim, g.args, nil)
		}
		if err != nil {
			return fmt.Errorf("anonymize (%s): %w", g.level, err)
		}
	}
	if err := j.truncate(ctx, "ip_state = 0 AND ip_anon_at > 0 AND ip_anon_at <= ?", []any{j.now().UnixMilli()}); err != nil {
		return fmt.Errorf("anonymize due rows: %w", err)
	}
	return nil
}

// truncate replaces the full IP of the rows matching cond by its /24 or /48
// prefix (ip_state 1), at most truncChunk rows per Exec. An IP that does not
// parse becomes "".
func (j *Jobs) truncate(ctx context.Context, cond string, args []any) error {
	sel := j.db.Rebind("SELECT id, ip FROM an_requests WHERE " + cond + " LIMIT " + strconv.Itoa(truncChunk))
	upd := j.db.Rebind("UPDATE an_requests SET ip = ?, ip_state = 1 WHERE id = ?")
	for {
		var n int
		err := j.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
			rs, err := tx.QueryContext(ctx, sel, args...)
			if err != nil {
				return err
			}
			type row struct {
				id int64
				ip string
			}
			var rows []row
			for rs.Next() {
				var r row
				if err := rs.Scan(&r.id, &r.ip); err != nil {
					_ = rs.Close()
					return err
				}
				rows = append(rows, r)
			}
			if err := errors.Join(rs.Err(), rs.Close()); err != nil {
				return err
			}
			n = len(rows)
			if n == 0 {
				return nil
			}
			st, err := tx.PrepareContext(ctx, upd)
			if err != nil {
				return err
			}
			defer st.Close()
			for _, r := range rows {
				ip := ""
				if a, err := netip.ParseAddr(r.ip); err == nil {
					ip = TruncateIP(a)
				}
				if _, err := st.ExecContext(ctx, ip, r.id); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		if n < truncChunk {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}

func placeholders(n int) string { return strings.TrimSuffix(strings.Repeat("?,", n), ",") }

func anySlice(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}
