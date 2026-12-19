package analytics

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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
// has passed (id <= rollup:last_id), whose UTC day is closed (day <=
// rollup:closed_day) and that no retention hold covers, error rows older than
// raw_retention_days, minute buckets older than 7 days and hour buckets older
// than 365 days. Day rollups, visitors and top lists are kept forever. It
// holds Lock for its whole run.
func (j *Jobs) Retention(ctx context.Context) error {
	j.Lock()
	defer j.Unlock()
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

	// Error rows have no rollup: they go at the raw cutoff.
	if _, err := j.execChunks(ctx, "DELETE FROM an_errors WHERE id IN (SELECT id FROM an_errors WHERE ts < ? LIMIT "+
		strconv.Itoa(jobChunk)+")", []any{cutoff}, nil); err != nil {
		return fmt.Errorf("retention errors: %w", err)
	}
	if closedEnd > 0 && lastID > 0 {
		before := min(cutoff, closedEnd)
		cond, args := "ts < ? AND id <= ?", []any{before, lastID}
		for _, h := range j.heldRanges() {
			cond += " AND NOT (ts >= ? AND ts < ?)"
			args = append(args, h.from, h.to)
		}
		if _, err := j.execChunks(ctx, "DELETE FROM an_requests WHERE id IN (SELECT id FROM an_requests WHERE "+cond+" LIMIT "+
			strconv.Itoa(jobChunk)+")", args, nil); err != nil {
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
// uses a deleted ID. Domains and ASNs are never pruned: rollups use them. It
// holds Lock for its whole run.
func (j *Jobs) Prune(ctx context.Context) error {
	j.Lock()
	defer j.Unlock()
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

// pruneDict finds the entries of table that no request up to maxID uses on
// the reader, off the writer: it collects the IDs the requests use into a Go
// set and checks every entry against it. It then deletes the unused entries
// through the writer in chunks, skipping entries that a request stored after
// maxID uses, and clears the writer's dictionary caches in every deleting
// Exec, so no batch uses a deleted ID.
func (j *Jobs) pruneDict(ctx context.Context, table, col string, maxID int64) error {
	used := map[int64]struct{}{}
	err := j.readIDs(ctx, "SELECT DISTINCT "+col+" FROM an_requests WHERE id <= ?", []any{maxID}, func(id int64) {
		used[id] = struct{}{}
	})
	if err != nil {
		return err
	}
	var ids []any
	err = j.readIDs(ctx, "SELECT id FROM "+table, nil, func(id int64) {
		if _, ok := used[id]; !ok {
			ids = append(ids, id)
		}
	})
	if err != nil {
		return err
	}
	used = nil // let the GC free the set before the deletes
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

// kvAnonPolicy is the an_kv key of the privacy policy the anonymize job last
// applied to the stored rows (JSON anonPolicy).
const kvAnonPolicy = "anonymize:policy"

// anonPolicy is a privacy policy: the global level and anonymize_days, and
// the level of every host whose effective level differs from the global one.
type anonPolicy struct {
	Global string            `json:"global"`
	Days   int               `json:"days"`
	Hosts  map[string]string `json:"hosts"`
}

// level returns the level of hostID under p.
func (p *anonPolicy) level(hostID string) string {
	if l, ok := p.Hosts[hostID]; ok {
		return l
	}
	return p.Global
}

// levelRank orders the levels by how much of a stored IP they keep: a higher
// rank keeps less. no_ip and off do the same to stored rows.
var levelRank = map[string]int{"full": 0, "anonymize_after": 1, "anonymous": 2, "no_ip": 3, "off": 3}

// needsPass reports whether rows stored under oldLevel of the policy old need
// a pass to meet level with days: the level keeps less, or both are
// anonymize_after and days is shorter. With old nil (nothing applied yet)
// every level except full needs its pass.
func needsPass(level string, days int, old *anonPolicy, oldLevel string) bool {
	if old == nil {
		return level != "full"
	}
	if r, o := levelRank[level], levelRank[oldLevel]; r != o {
		return r > o
	}
	return level == "anonymize_after" && days < old.Days
}

// loadPolicy returns the last applied policy, or nil when there is none or it
// does not parse (then every pass runs again).
func (j *Jobs) loadPolicy(ctx context.Context) (*anonPolicy, error) {
	var v string
	err := j.db.R.QueryRowContext(ctx, j.db.Rebind("SELECT value FROM an_kv WHERE key = ?"), kvAnonPolicy).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", kvAnonPolicy, err)
	}
	var p anonPolicy
	if err := json.Unmarshal([]byte(v), &p); err != nil {
		j.log.Warn("analytics: stored anonymize policy does not parse; applying the privacy levels to all rows again", "error", err)
		return nil, nil
	}
	return &p, nil
}

// readIDs runs query on the reader and calls fn with the integer of every row.
func (j *Jobs) readIDs(ctx context.Context, query string, args []any, fn func(int64)) error {
	rs, err := j.db.R.QueryContext(ctx, j.db.Rebind(query), args...)
	if err != nil {
		return err
	}
	for rs.Next() {
		var id int64
		if err := rs.Scan(&id); err != nil {
			_ = rs.Close()
			return err
		}
		fn(id)
	}
	return errors.Join(rs.Err(), rs.Close())
}

// Anonymize applies the privacy levels to stored rows. It compares the
// current policy (global settings and the levels of the hosts in s; hosts not
// in s and the default server follow the global level) with the policy it
// applied last (an_kv anonymize:policy) and runs a pass only for the hosts
// whose level became stricter: anonymize_after schedules ip_anon_at (only
// earlier, never later), anonymous truncates full IPs, no_ip and off clear
// them. A new host is compared with the global level that applied to its
// rows before. full and every looser level change nothing: a looser level
// never restores data. Then the full IPs whose ip_anon_at has passed are
// truncated (TruncateDue). The policy is stored only after all passes
// succeeded; with no stored policy every pass runs. With an unchanged policy
// a run only does the indexed due truncation.
func (j *Jobs) Anonymize(ctx context.Context, s *Snapshot) error {
	settings := j.settings()
	cur := anonPolicy{Global: settings.Privacy, Days: settings.AnonymizeDays, Hosts: map[string]string{}}
	if s != nil {
		for id := range s.Hosts {
			if l := s.Level(id, settings); l != settings.Privacy {
				cur.Hosts[id] = l
			}
		}
	}
	old, err := j.loadPolicy(ctx)
	if err != nil {
		return fmt.Errorf("anonymize: %w", err)
	}
	oldLevel := func(id string) string {
		if old == nil {
			return ""
		}
		return old.level(id)
	}

	type group struct {
		level string
		cond  string
		args  []any
	}
	var groups []group
	inHosts := func(level string, ids []string) group {
		slices.Sort(ids)
		return group{level: level, cond: "host_id IN (" + placeholders(len(ids)) + ")", args: anySlice(ids)}
	}
	// Rows that follow the global level: the default server, unknown and
	// deleted hosts and hosts without an own level.
	oldGlobal := ""
	if old != nil {
		oldGlobal = old.Global
	}
	if needsPass(cur.Global, cur.Days, old, oldGlobal) {
		explicit := slices.Sorted(maps.Keys(cur.Hosts))
		g := group{level: cur.Global, cond: "1 = 1"}
		if len(explicit) > 0 {
			g.cond, g.args = "host_id NOT IN ("+placeholders(len(explicit))+")", anySlice(explicit)
		}
		groups = append(groups, g)
	} else if old != nil {
		// Hosts that had an own, looser level and follow the global level now.
		var ids []string
		for id, l := range old.Hosts {
			if _, ok := cur.Hosts[id]; !ok && needsPass(cur.Global, cur.Days, old, l) {
				ids = append(ids, id)
			}
		}
		if len(ids) > 0 {
			groups = append(groups, inHosts(cur.Global, ids))
		}
	}
	byLevel := map[string][]string{} // own level → hosts whose level became stricter
	for id, l := range cur.Hosts {
		if needsPass(l, cur.Days, old, oldLevel(id)) {
			byLevel[l] = append(byLevel[l], id)
		}
	}
	for _, l := range slices.Sorted(maps.Keys(byLevel)) {
		groups = append(groups, inHosts(l, byLevel[l]))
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
			_, err = j.execChunks(ctx, "UPDATE an_requests SET ip = '', ip_state = 2, fwd_ip = '', fwd_kind = '' WHERE id IN (SELECT id FROM an_requests WHERE "+
				g.cond+" AND ip_state < 2"+lim, g.args, nil)
		}
		if err != nil {
			return fmt.Errorf("anonymize (%s): %w", g.level, err)
		}
	}
	if err := j.TruncateDue(ctx); err != nil {
		return err
	}
	b, err := json.Marshal(cur)
	if err != nil {
		return err
	}
	if err := j.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return setKV(ctx, j.db, tx, kvAnonPolicy, string(b))
	}); err != nil {
		return fmt.Errorf("anonymize: %w", err)
	}
	return nil
}

// TruncateDue truncates the full IPs whose ip_anon_at has passed. It reads
// only the due rows (index an_requests_ip_anon).
func (j *Jobs) TruncateDue(ctx context.Context) error {
	if err := j.truncate(ctx, "ip_state = 0 AND ip_anon_at BETWEEN 1 AND ?", []any{j.now().UnixMilli()}); err != nil {
		return fmt.Errorf("anonymize due rows: %w", err)
	}
	return nil
}

// truncate replaces the full IP of the rows matching cond by its /24 or /48
// prefix (ip_state 1), at most truncChunk rows per Exec. An IP that does not
// parse becomes "". The forwarded client address (fwd_ip) is truncated with it.
func (j *Jobs) truncate(ctx context.Context, cond string, args []any) error {
	sel := j.db.Rebind("SELECT id, ip, fwd_ip, fwd_kind FROM an_requests WHERE " + cond + " LIMIT " + strconv.Itoa(truncChunk))
	upd := j.db.Rebind("UPDATE an_requests SET ip = ?, ip_state = 1, fwd_ip = ?, fwd_kind = ? WHERE id = ?")
	for {
		var n int
		err := j.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
			rs, err := tx.QueryContext(ctx, sel, args...)
			if err != nil {
				return err
			}
			type row struct {
				id            int64
				ip, fwd, kind string
			}
			var rows []row
			for rs.Next() {
				var r row
				if err := rs.Scan(&r.id, &r.ip, &r.fwd, &r.kind); err != nil {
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
				fwd, kind := "", ""
				if a, err := netip.ParseAddr(r.fwd); err == nil {
					fwd, kind = TruncateIP(a), r.kind
				}
				if _, err := st.ExecContext(ctx, ip, fwd, kind, r.id); err != nil {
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
