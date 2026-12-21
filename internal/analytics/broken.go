package analytics

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"
)

// Broken endpoint queries (F6 Task 25, Ruling R47). Rows that count: no bot, traffic class remote (so never own
// traffic, checks or honeypot hosts), not refused by a check, without a scanner rule hit, with a host (the default
// server never counts), and not from an address that hit a scanner rule in the last hour (those addresses are
// dropped entirely). The stored path never holds the query string.
const (
	// MaxKnownGood is the most known-good paths KnownGood returns (the ones with the most successes).
	MaxKnownGood = 100000
	// knownGoodTimeout bounds the hourly known-good query (days of raw rows; a background job, not an API query).
	knownGoodTimeout = 60 * time.Second
	// activityBatch is the number of paths per PathActivity query.
	activityBatch = 200
	// ruleWindow is how far back an address with a scanner rule hit is dropped from the counted rows.
	ruleWindow = time.Hour
)

// HostPath is a path of a host that answered successfully (KnownGood).
type HostPath struct {
	HostID      string
	PathID      int64
	Successes   int64 // 2xx/3xx answers in the range
	LastSuccess int64 // unix ms of the last of them
}

// FailingPath is a path of a host with failed answers since a time (FailingPaths).
type FailingPath struct {
	HostID       string
	PathID       int64
	Path, Domain string // Domain: the request domain of a failure ("" when unknown)
	Failures     int64  // 404, 410 and (with include5xx) 5xx answers
	Visitors     int64  // distinct visitors of the failures: the visitor hash, or the stored address without one
	Successes    int64  // 2xx/3xx answers
	LastSuccess  int64  // unix ms, 0 = none
	FirstFailure int64  // unix ms
	LastFailure  int64  // unix ms
	Statuses     map[int]int64
}

// PathRef names a path of a host by its text.
type PathRef struct{ HostID, Path string }

// PathActivity is the counted traffic of a path since a time (PathActivity).
type PathActivity struct {
	HostID, Path string
	Requests     int64
	Successes    int64 // 2xx/3xx answers
	LastSuccess  int64 // unix ms, 0 = none
	LastSeen     int64 // unix ms of the last counted request
}

// countedRows is the condition of the counted rows of alias r; its one placeholder takes the start of the rule window
// (addresses with a scanner rule hit since then are left out).
const countedRows = "r.bot = 0 AND r.traffic = 0 AND r.blocked = 0 AND r.rule = 0 AND r.host_id <> '' AND " +
	"r.ip NOT IN (SELECT x.ip FROM an_requests x WHERE x.ts >= ? AND x.rule > 0 AND x.ip <> '')"

// successRow is a 2xx or 3xx answer of alias r.
const successRow = "r.status BETWEEN 200 AND 399"

// failRow is a failed answer of alias r; its placeholder is 1 when 5xx answers count.
const failRow = "(r.status IN (404, 410) OR (r.status BETWEEN 500 AND 599 AND ? = 1))"

// ruleSince is the start of the rule window.
func (q *Query) ruleSince() int64 { return q.now().Add(-ruleWindow).UnixMilli() }

// KnownGood returns the paths of hosts with at least minSuccess counted 2xx/3xx answers in [since, until), the most
// successes first, at most MaxKnownGood. It is a background query with a 60 s timeout (ErrQueryTimeout).
func (q *Query) KnownGood(ctx context.Context, since, until time.Time, minSuccess int) ([]HostPath, error) {
	query := "SELECT r.host_id, r.path_id, COUNT(*), MAX(r.ts) FROM an_requests r WHERE r.ts >= ? AND r.ts < ? AND " +
		successRow + " AND " + countedRows +
		" GROUP BY r.host_id, r.path_id HAVING COUNT(*) >= ? ORDER BY COUNT(*) DESC, r.host_id, r.path_id LIMIT ?"
	args := []any{since.UnixMilli(), until.UnixMilli(), q.ruleSince(), minSuccess, MaxKnownGood}
	var out []HostPath
	hostIDs := map[string]string{} // one string per host ID
	err := q.runFor(ctx, knownGoodTimeout, func(ctx context.Context) error {
		return q.each(ctx, query, args, func(rs *sql.Rows) error {
			var h HostPath
			if err := rs.Scan(&h.HostID, &h.PathID, &h.Successes, &h.LastSuccess); err != nil {
				return err
			}
			if id, ok := hostIDs[h.HostID]; ok {
				h.HostID = id
			} else {
				hostIDs[h.HostID] = h.HostID
			}
			out = append(out, h)
			return nil
		})
	})
	return out, err
}

// FailingPaths returns every path of a host with at least one counted failure (404, 410, and 5xx when include5xx)
// since since, with its successes, visitors and the counts per failing status.
func (q *Query) FailingPaths(ctx context.Context, since time.Time, include5xx bool) ([]FailingPath, error) {
	inc := 0
	if include5xx {
		inc = 1
	}
	fail := "CASE WHEN " + failRow + " THEN 1 ELSE 0 END"
	visitor := "CASE WHEN " + failRow + " THEN (CASE WHEN r.visitor <> 0 THEN 'v' || CAST(r.visitor AS TEXT) ELSE 'i' || r.ip END) END"
	groups := "SELECT g.host_id, g.path_id, p.path, COALESCE(dm.name, ''), g.failures, g.visitors, g.successes, g.last_success, " +
		"g.first_failure, g.last_failure FROM (SELECT r.host_id, r.path_id, " +
		"MAX(CASE WHEN " + failRow + " THEN r.domain_id ELSE 0 END) AS domain_id, " +
		"SUM(" + fail + ") AS failures, COUNT(DISTINCT " + visitor + ") AS visitors, " +
		"SUM(CASE WHEN " + successRow + " THEN 1 ELSE 0 END) AS successes, " +
		"MAX(CASE WHEN " + successRow + " THEN r.ts ELSE 0 END) AS last_success, " +
		"MIN(CASE WHEN " + failRow + " THEN r.ts END) AS first_failure, " +
		"MAX(CASE WHEN " + failRow + " THEN r.ts ELSE 0 END) AS last_failure " +
		"FROM an_requests r WHERE r.ts >= ? AND " + countedRows + " GROUP BY r.host_id, r.path_id) g " +
		"JOIN an_paths p ON p.id = g.path_id LEFT JOIN an_domains dm ON dm.id = g.domain_id WHERE g.failures > 0"
	// placeholders in order: domain_id, failures, visitors, first_failure, last_failure (one each), ts, rule window
	groupArgs := []any{inc, inc, inc, inc, inc, since.UnixMilli(), q.ruleSince()}
	statuses := "SELECT r.host_id, r.path_id, r.status, COUNT(*) FROM an_requests r WHERE r.ts >= ? AND " + countedRows +
		" AND " + failRow + " GROUP BY r.host_id, r.path_id, r.status"
	statusArgs := []any{since.UnixMilli(), q.ruleSince(), inc}

	type key struct {
		host string
		path int64
	}
	var out []FailingPath
	err := q.run(ctx, func(ctx context.Context) error {
		at := map[key]int{}
		if err := q.each(ctx, groups, groupArgs, func(rs *sql.Rows) error {
			var f FailingPath
			var first sql.NullInt64
			if err := rs.Scan(&f.HostID, &f.PathID, &f.Path, &f.Domain, &f.Failures, &f.Visitors, &f.Successes, &f.LastSuccess,
				&first, &f.LastFailure); err != nil {
				return err
			}
			f.FirstFailure = first.Int64
			f.Statuses = map[int]int64{}
			at[key{f.HostID, f.PathID}] = len(out)
			out = append(out, f)
			return nil
		}); err != nil {
			return err
		}
		return q.each(ctx, statuses, statusArgs, func(rs *sql.Rows) error {
			var k key
			var status int
			var n int64
			if err := rs.Scan(&k.host, &k.path, &status, &n); err != nil {
				return err
			}
			if i, ok := at[k]; ok {
				out[i].Statuses[status] = n
			}
			return nil
		})
	})
	return out, err
}

// PathActivity returns the counted requests, 2xx/3xx answers and the times of the last of them since since for the
// paths of refs (only paths with a counted request since then are in the answer).
func (q *Query) PathActivity(ctx context.Context, since time.Time, refs []PathRef) ([]PathActivity, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	want := map[PathRef]bool{}
	for _, r := range refs {
		want[r] = true
	}
	var out []PathActivity
	err := q.run(ctx, func(ctx context.Context) error {
		for chunk := range slices.Chunk(refs, activityBatch) {
			var hostIDs, paths []string
			for _, r := range chunk {
				if !slices.Contains(hostIDs, r.HostID) {
					hostIDs = append(hostIDs, r.HostID)
				}
				if !slices.Contains(paths, r.Path) {
					paths = append(paths, r.Path)
				}
			}
			query := "SELECT r.host_id, p.path, COUNT(*), SUM(CASE WHEN " + successRow + " THEN 1 ELSE 0 END), " +
				"MAX(CASE WHEN " + successRow + " THEN r.ts ELSE 0 END), MAX(r.ts) FROM an_requests r JOIN an_paths p ON p.id = r.path_id " +
				"WHERE r.ts >= ? AND " + countedRows + " AND r.host_id IN (" + placeholders(len(hostIDs)) + ") AND p.path IN (" +
				placeholders(len(paths)) + ") GROUP BY r.host_id, p.path"
			args := []any{since.UnixMilli(), q.ruleSince()}
			for _, h := range hostIDs {
				args = append(args, h)
			}
			for _, p := range paths {
				args = append(args, p)
			}
			if err := q.each(ctx, query, args, func(rs *sql.Rows) error {
				var a PathActivity
				if err := rs.Scan(&a.HostID, &a.Path, &a.Requests, &a.Successes, &a.LastSuccess, &a.LastSeen); err != nil {
					return err
				}
				if want[PathRef{a.HostID, a.Path}] {
					out = append(out, a)
				}
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// runFor is run with timeout instead of the query timeout.
func (q *Query) runFor(ctx context.Context, timeout time.Duration, fn func(ctx context.Context) error) error {
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	err := fn(qctx)
	if err != nil && ctx.Err() == nil && errors.Is(qctx.Err(), context.DeadlineExceeded) {
		return ErrQueryTimeout
	}
	return err
}
