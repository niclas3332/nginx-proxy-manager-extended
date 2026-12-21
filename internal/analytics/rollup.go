package analytics

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	kvRollupLastID   = "rollup:last_id"
	kvClosedDay      = "rollup:closed_day"
	rollupChunk      = 20000            // raw rows per rollup transaction
	closeDayDelay    = 10 * time.Minute // a day is closed at D + 24h + 10 min
	topLimit         = 100
	topKeyMax        = 512 // characters; an_top_day.key is in the primary key (Postgres btree rows ~2.7 KB)
	dayRowsPerInsert = 500 // 8 columns: 4000 parameters per statement
)

// Jobs are the periodic analytics jobs. Every write goes through the Writer.
type Jobs struct {
	db       *DB
	w        *Writer
	now      func() time.Time
	settings func() Settings
	log      *slog.Logger

	sem chan struct{} // Lock (capacity 1): Retention, Prune, CloseDays and the day close and wipe of a history import

	// own returns the own prefixes of the pipeline (FixForwarded classifies a corrected address with them); nil = none.
	own func() []netip.Prefix

	holdMu   sync.Mutex
	holds    map[int]holdRange // retention holds (memory only, gone at restart)
	nextHold int
}

// holdRange is a raw-row range [from, to) in unix ms that Retention keeps.
type holdRange struct{ from, to int64 }

// Lock serializes Retention, Prune, CloseDays and the day close and wipe of a history import.
func (j *Jobs) Lock() { j.sem <- struct{}{} }

// LockContext is Lock that gives up when ctx ends (then it returns ctx's error and holds nothing).
func (j *Jobs) LockContext(ctx context.Context) error {
	select {
	case j.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Unlock releases Lock or LockContext.
func (j *Jobs) Unlock() { <-j.sem }

// HoldRetention keeps Retention from deleting raw rows with ts in [from, to)
// until release is called, so a history import can close its days from them.
// Holds live in memory only: a restart drops them. Call release on every exit
// path (defer); calling it again does nothing.
func (j *Jobs) HoldRetention(from, to int64) (release func()) {
	j.holdMu.Lock()
	defer j.holdMu.Unlock()
	if j.holds == nil {
		j.holds = map[int]holdRange{}
	}
	id := j.nextHold
	j.nextHold++
	j.holds[id] = holdRange{from, to}
	var once sync.Once
	return func() {
		once.Do(func() {
			j.holdMu.Lock()
			delete(j.holds, id)
			j.holdMu.Unlock()
		})
	}
}

// heldRanges returns the current retention holds.
func (j *Jobs) heldRanges() []holdRange {
	j.holdMu.Lock()
	defer j.holdMu.Unlock()
	out := make([]holdRange, 0, len(j.holds))
	for _, h := range j.holds {
		out = append(out, h)
	}
	return out
}

func NewJobs(db *DB, w *Writer, now func() time.Time, settings func() Settings, log *slog.Logger) *Jobs {
	if now == nil {
		now = time.Now
	}
	if settings == nil {
		settings = DefaultSettings
	}
	if log == nil {
		log = slog.Default()
	}
	return &Jobs{db: db, w: w, now: now, settings: settings, log: log, sem: make(chan struct{}, 1)}
}

var rollupTables = []struct {
	table string
	size  int64
}{
	{"an_rollup_minute", 60000},
	{"an_rollup_hour", 3600000},
	{"an_rollup_day", dayMS},
}

// Rollup adds the raw rows after the id watermark (an_kv rollup:last_id) to
// the minute, hour and day rollups. Each transaction takes at most 20 000 raw
// rows and stores the new watermark, so late rows land in their old buckets.
func (j *Jobs) Rollup(ctx context.Context) error {
	for {
		var n int64
		err := j.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
			last, err := kvInt(ctx, j.db, tx, kvRollupLastID)
			if err != nil {
				return err
			}
			var hi int64
			if err := tx.QueryRowContext(ctx, j.db.Rebind(
				"SELECT COUNT(*), COALESCE(MAX(id), 0) FROM (SELECT id FROM an_requests WHERE id > ? ORDER BY id LIMIT "+
					strconv.Itoa(rollupChunk)+") t"), last).Scan(&n, &hi); err != nil {
				return fmt.Errorf("read rollup range: %w", err)
			}
			if n == 0 {
				return nil
			}
			for _, r := range rollupTables {
				if _, err := tx.ExecContext(ctx, j.db.Rebind(rollupSQL(r.table, r.size)), last, hi); err != nil {
					return fmt.Errorf("rollup %s: %w", r.table, err)
				}
			}
			return setKV(ctx, j.db, tx, kvRollupLastID, strconv.FormatInt(hi, 10))
		})
		if err != nil {
			return fmt.Errorf("rollup: %w", err)
		}
		if n < rollupChunk {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}

// rollupSQL aggregates the raw rows with id in (?, ?] into table and adds them
// to existing buckets. Long-lived rows (WebSocket, server-sent events) count in
// requests and long_lived, never in time_sum_ms. The traffic class, the block
// class and the rule are part of the bucket key.
func rollupSQL(table string, size int64) string {
	return rollupWhereSQL(table, size, "id > ? AND id <= ?", false)
}

// rollupWhereSQL adds the raw rows matching where to the buckets of table like rollupSQL; with subtract it takes
// them out again (the sums go in negated), so Jobs.FixForwarded can move rolled-up rows to their corrected country.
func rollupWhereSQL(table string, size int64, where string, subtract bool) string {
	b := "ts - ts % " + strconv.FormatInt(size, 10)
	neg := ""
	if subtract {
		neg = "-"
	}
	return "INSERT INTO " + table + ` (bucket, host_id, domain_id, country, status_class, bot, traffic, blocked, rule,
	requests, bytes_out, bytes_in, time_sum_ms, upstream_errors, long_lived)
SELECT ` + b + `, host_id, domain_id, country, CASE WHEN status BETWEEN 100 AND 599 THEN status / 100 ELSE 0 END, bot, traffic, blocked, rule,
	` + neg + `COUNT(*), ` + neg + `SUM(bytes_out), ` + neg + `SUM(bytes_in), ` + neg + `SUM(CASE WHEN long_lived = 0 THEN request_ms ELSE 0 END), ` +
		neg + `SUM(upstream_error), ` + neg + `SUM(long_lived)
FROM an_requests WHERE ` + where + `
GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9
ON CONFLICT (bucket, host_id, domain_id, country, status_class, bot, traffic, blocked, rule) DO UPDATE SET
	requests = ` + table + `.requests + excluded.requests,
	bytes_out = ` + table + `.bytes_out + excluded.bytes_out,
	bytes_in = ` + table + `.bytes_in + excluded.bytes_in,
	time_sum_ms = ` + table + `.time_sum_ms + excluded.time_sum_ms,
	upstream_errors = ` + table + `.upstream_errors + excluded.upstream_errors,
	long_lived = ` + table + `.long_lived + excluded.long_lived`
}

// topKinds are the daily top lists: kind, join and key expression.
var topKinds = []struct{ kind, join, key string }{
	{"path", "JOIN an_paths x ON x.id = r.path_id", "x.path"},
	{"referrer_domain", "JOIN an_referrers x ON x.id = r.referrer_id", "x.domain"},
	{"browser", "JOIN an_agents x ON x.id = r.agent_id", "x.browser"},
	{"os", "JOIN an_agents x ON x.id = r.agent_id", "x.os"},
	{"device", "JOIN an_agents x ON x.id = r.agent_id", "x.device"},
	{"country", "", "r.country"},
	{"asn", "", "CASE WHEN r.asn = 0 THEN '' ELSE CAST(r.asn AS TEXT) END"},
}

type visitorsRow struct {
	hostID   string
	domainID int64
	traffic  int
	visitors int64
}

type topRow struct {
	hostID             string
	domainID           int64
	traffic            int
	kind, key          string
	requests, visitors int64
}

// CloseDays computes visitors and top lists for every UTC day after the last
// closed day (an_kv rollup:closed_day; first run: the day of the oldest raw
// row) once it is D + 24h + 10 min. The aggregation reads on the reader pool;
// the rows of one day are replaced in one writer transaction. It holds Lock, so it never runs at the same time as
// the day close of a history import.
func (j *Jobs) CloseDays(ctx context.Context) error {
	if err := j.LockContext(ctx); err != nil {
		return err
	}
	defer j.Unlock()
	day, err := j.firstOpenDay(ctx)
	if err != nil || day.IsZero() {
		return err
	}
	for !j.now().Before(day.Add(24*time.Hour + closeDayDelay)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := j.closeDay(ctx, day, false); err != nil {
			return fmt.Errorf("close day %s: %w", day.Format(time.DateOnly), err)
		}
		day = day.AddDate(0, 0, 1)
	}
	return nil
}

// firstOpenDay returns the first day that is not closed yet, or the zero time
// when nothing was closed and there are no raw rows.
func (j *Jobs) firstOpenDay(ctx context.Context) (time.Time, error) {
	var v string
	err := j.db.R.QueryRowContext(ctx, j.db.Rebind("SELECT value FROM an_kv WHERE key = ?"), kvClosedDay).Scan(&v)
	if err == nil {
		d, err := time.Parse(time.DateOnly, v)
		if err != nil {
			return time.Time{}, fmt.Errorf("%s: %w", kvClosedDay, err)
		}
		return d.AddDate(0, 0, 1), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, fmt.Errorf("read %s: %w", kvClosedDay, err)
	}
	var oldest sql.NullInt64
	if err := j.db.R.QueryRowContext(ctx, "SELECT MIN(ts) FROM an_requests").Scan(&oldest); err != nil {
		return time.Time{}, fmt.Errorf("read oldest request: %w", err)
	}
	if !oldest.Valid {
		return time.Time{}, nil
	}
	return time.UnixMilli(oldest.Int64 - oldest.Int64%dayMS).UTC(), nil
}

// CloseDay recomputes the visitors and top lists of the UTC day of day from
// its raw rows for a history import. It replaces only that day's rows and
// moves rollup:closed_day only forward: closing an old day never makes the
// periodic CloseDays re-close later days whose raw rows retention deleted.
// The forward-only rule is safe because a history import only closes days
// before import:accesslog:native_start (the first day with live data): on a
// fresh install the watermark moves to the newest imported day, and every
// later day holds live rows that the periodic CloseDays closes as usual.
// The caller holds Lock, has flushed the writer (Exec) and has run Rollup.
func (j *Jobs) CloseDay(ctx context.Context, day time.Time) error {
	return j.closeDay(ctx, time.UnixMilli(alignDown(day.UnixMilli(), dayMS)).UTC(), true)
}

// WipeDay deletes the raw rows, the minute, hour and day rollup buckets and
// the visitors and top lists of the UTC day of day, so a history import can
// import that day again whole after an interrupted run. Only for days that
// hold history rows only (before the first day of live data). It runs Rollup
// first, so raw rows and their buckets go together. The caller holds Lock.
func (j *Jobs) WipeDay(ctx context.Context, day time.Time) error {
	from := alignDown(day.UnixMilli(), dayMS)
	to := from + dayMS
	if err := j.Rollup(ctx); err != nil {
		return err
	}
	limit := " LIMIT " + strconv.Itoa(jobChunk) + ")"
	if _, err := j.execChunks(ctx, "DELETE FROM an_requests WHERE id IN (SELECT id FROM an_requests WHERE ts >= ? AND ts < ?"+limit,
		[]any{from, to}, nil); err != nil {
		return fmt.Errorf("wipe day raw rows: %w", err)
	}
	k := j.db.rowKey()
	for _, t := range []struct{ table, col string }{
		{"an_rollup_minute", "bucket"}, {"an_rollup_hour", "bucket"}, {"an_rollup_day", "bucket"},
		{"an_visitors_day", "day"}, {"an_top_day", "day"},
	} {
		if _, err := j.execChunks(ctx, "DELETE FROM "+t.table+" WHERE "+k+" IN (SELECT "+k+" FROM "+t.table+
			" WHERE "+t.col+" >= ? AND "+t.col+" < ?"+limit, []any{from, to}, nil); err != nil {
			return fmt.Errorf("wipe day %s: %w", t.table, err)
		}
	}
	return nil
}

// closeDay replaces the visitors and top lists of day, one row set per traffic class (top lists: the 100 largest
// keys per host, domain and traffic class). The periodic close
// never revises a closed day: rows that arrive after the close are in the
// rollups but not in the visitors and top lists of their day (only a history
// import closes an old day again, through CloseDay). Visitors count only rows
// with bot = 0; top lists count all requests, their visitors again only
// bot = 0. Top-list keys are cut to 512 characters, so long keys with the
// same prefix merge. With forwardOnly, rollup:closed_day is written only when
// day is after the stored value (or none is stored).
func (j *Jobs) closeDay(ctx context.Context, day time.Time, forwardOnly bool) error {
	from := day.UnixMilli()
	to := from + dayMS

	var visitors []visitorsRow
	rs, err := j.db.R.QueryContext(ctx, j.db.Rebind(`SELECT host_id, domain_id, traffic, COUNT(DISTINCT visitor)
FROM an_requests WHERE ts >= ? AND ts < ? AND bot = 0 GROUP BY host_id, domain_id, traffic`), from, to)
	if err != nil {
		return fmt.Errorf("visitors: %w", err)
	}
	for rs.Next() {
		var v visitorsRow
		if err := rs.Scan(&v.hostID, &v.domainID, &v.traffic, &v.visitors); err != nil {
			_ = rs.Close()
			return err
		}
		visitors = append(visitors, v)
	}
	if err := errors.Join(rs.Err(), rs.Close()); err != nil {
		return fmt.Errorf("visitors: %w", err)
	}

	var tops []topRow
	for _, k := range topKinds {
		key := "SUBSTR(" + k.key + ", 1, " + strconv.Itoa(topKeyMax) + ")"
		q := `SELECT host_id, domain_id, traffic, k, n, v FROM (
	SELECT r.host_id, r.domain_id, r.traffic, ` + key + ` AS k, COUNT(*) AS n,
		COUNT(DISTINCT CASE WHEN r.bot = 0 THEN r.visitor END) AS v,
		ROW_NUMBER() OVER (PARTITION BY r.host_id, r.domain_id, r.traffic ORDER BY COUNT(*) DESC, ` + key + `) AS rn
	FROM an_requests r ` + k.join + `
	WHERE r.ts >= ? AND r.ts < ? AND ` + key + ` <> ''
	GROUP BY r.host_id, r.domain_id, r.traffic, ` + key + `
) t WHERE rn <= ` + strconv.Itoa(topLimit)
		rs, err := j.db.R.QueryContext(ctx, j.db.Rebind(q), from, to)
		if err != nil {
			return fmt.Errorf("top %s: %w", k.kind, err)
		}
		for rs.Next() {
			t := topRow{kind: k.kind}
			if err := rs.Scan(&t.hostID, &t.domainID, &t.traffic, &t.key, &t.requests, &t.visitors); err != nil {
				_ = rs.Close()
				return err
			}
			tops = append(tops, t)
		}
		if err := errors.Join(rs.Err(), rs.Close()); err != nil {
			return fmt.Errorf("top %s: %w", k.kind, err)
		}
	}

	return j.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
		for _, table := range []string{"an_visitors_day", "an_top_day"} {
			if _, err := tx.ExecContext(ctx, j.db.Rebind("DELETE FROM "+table+" WHERE day = ?"), from); err != nil {
				return fmt.Errorf("delete %s: %w", table, err)
			}
		}
		for chunk := range chunks(visitors, dayRowsPerInsert) {
			args := make([]any, 0, 5*len(chunk))
			for _, v := range chunk {
				args = append(args, from, v.hostID, v.domainID, v.traffic, v.visitors)
			}
			if _, err := tx.ExecContext(ctx, j.db.Rebind(insertValues(
				"INSERT INTO an_visitors_day (day, host_id, domain_id, traffic, visitors) VALUES ", 5, len(chunk))), args...); err != nil {
				return fmt.Errorf("insert visitors: %w", err)
			}
		}
		for chunk := range chunks(tops, dayRowsPerInsert) {
			args := make([]any, 0, 8*len(chunk))
			for _, t := range chunk {
				args = append(args, from, t.hostID, t.domainID, t.traffic, t.kind, t.key, t.requests, t.visitors)
			}
			if _, err := tx.ExecContext(ctx, j.db.Rebind(insertValues(
				"INSERT INTO an_top_day (day, host_id, domain_id, traffic, kind, key, requests, visitors) VALUES ", 8, len(chunk))), args...); err != nil {
				return fmt.Errorf("insert top: %w", err)
			}
		}
		if forwardOnly {
			var v string
			err := tx.QueryRowContext(ctx, j.db.Rebind("SELECT value FROM an_kv WHERE key = ?"), kvClosedDay).Scan(&v)
			switch {
			case errors.Is(err, sql.ErrNoRows):
			case err != nil:
				return fmt.Errorf("read %s: %w", kvClosedDay, err)
			default:
				stored, err := time.Parse(time.DateOnly, v)
				if err != nil {
					return fmt.Errorf("%s: %w", kvClosedDay, err)
				}
				if !day.After(stored) {
					return nil
				}
			}
		}
		return setKV(ctx, j.db, tx, kvClosedDay, day.Format(time.DateOnly))
	})
}

// chunks yields s in parts of at most size elements.
func chunks[T any](s []T, size int) func(yield func([]T) bool) {
	return func(yield func([]T) bool) {
		for len(s) > 0 {
			n := min(size, len(s))
			if !yield(s[:n]) {
				return
			}
			s = s[n:]
		}
	}
}

// insertValues appends n placeholder tuples of cols columns to prefix.
func insertValues(prefix string, cols, n int) string {
	row := "(" + strings.TrimSuffix(strings.Repeat("?,", cols), ",") + ")"
	return prefix + strings.TrimSuffix(strings.Repeat(row+",", n), ",")
}

// kvInt reads an integer an_kv value inside tx; a missing key is 0.
func kvInt(ctx context.Context, db *DB, tx *sql.Tx, key string) (int64, error) {
	var v string
	err := tx.QueryRowContext(ctx, db.Rebind("SELECT value FROM an_kv WHERE key = ?"), key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", key, err)
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return n, nil
}

func setKV(ctx context.Context, db *DB, tx *sql.Tx, key, value string) error {
	_, err := tx.ExecContext(ctx, db.Rebind(
		"INSERT INTO an_kv (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value"), key, value)
	if err != nil {
		return fmt.Errorf("write %s: %w", key, err)
	}
	return nil
}
