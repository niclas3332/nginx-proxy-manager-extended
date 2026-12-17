package analytics

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const (
	maxErrorPath       = 2048
	maxErrorMessage    = 300
	errorsPerExec      = 500
	errorRowsPerInsert = 100 // 14 columns: 1400 parameters per statement
	errorGroupsDefault = 50
	errorGroupsMax     = 500
	errorsDefault      = 100
	errorsMax          = 500
)

// ErrorRow is one stored error: a request with status 5xx, a stream error or
// a system failure. It never holds a client IP or a query string.
type ErrorRow struct {
	TS                     int64  // unix ms
	HostID, Source         string // source: request | stream | system
	Domain, Method, Path   string // Path cut to 2048 bytes by StoreErrors (clean)
	Status, UpstreamStatus int
	UpstreamAddr, Cause    string
	Message                string // ≤ 300 bytes
	RequestID              string
	RequestMS              int64
}

// ErrStorageOff: analytics storage does not run, so no error row is stored.
var ErrStorageOff = errors.New("analytics storage is off")

var errorCols = []string{"id", "ts", "host_id", "source", "domain", "method", "path", "status", "upstream_status",
	"upstream_addr", "cause", "message", "request_id", "request_ms"}

// StoreErrors stores rows in one Exec per 500 rows (100 rows per INSERT).
// Text fields are cleaned (valid UTF-8, no NUL) and cut: path to 2048,
// message to 300 bytes. IDs continue after MAX(id), read in the first Exec.
func (w *Writer) StoreErrors(ctx context.Context, rows []ErrorRow) error {
	for chunk := range slices.Chunk(rows, errorsPerExec) {
		if err := w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error { return w.insertErrors(ctx, tx, chunk) }); err != nil {
			return fmt.Errorf("store errors: %w", err)
		}
	}
	return nil
}

// insertErrors runs on the writer goroutine (inside Exec). nextError only
// moves when every INSERT succeeded; a failed commit leaves a gap, never a
// reused ID.
func (w *Writer) insertErrors(ctx context.Context, tx *sql.Tx, rows []ErrorRow) error {
	next := w.nextError
	if next == 0 {
		var maxID int64
		if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM an_errors").Scan(&maxID); err != nil {
			return fmt.Errorf("read max id of an_errors: %w", err)
		}
		next = maxID + 1
	}
	row := "(" + placeholders(len(errorCols)) + ")"
	for part := range slices.Chunk(rows, errorRowsPerInsert) {
		args := make([]any, 0, len(part)*len(errorCols))
		values := make([]string, len(part))
		for i, r := range part {
			values[i] = row
			args = append(args, next, r.TS, clean(r.HostID, maxField), clean(r.Source, maxField), clean(r.Domain, maxField),
				clean(r.Method, maxField), clean(r.Path, maxErrorPath), r.Status, r.UpstreamStatus,
				clean(r.UpstreamAddr, maxUpstreamAddr), clean(r.Cause, maxField), clean(r.Message, maxErrorMessage),
				clean(r.RequestID, maxField), r.RequestMS)
			next++
		}
		stmt := "INSERT INTO an_errors (" + strings.Join(errorCols, ", ") + ") VALUES " + strings.Join(values, ",")
		if _, err := tx.ExecContext(ctx, w.db.Rebind(stmt), args...); err != nil {
			return fmt.Errorf("insert errors: %w", err)
		}
	}
	w.nextError = next
	return nil
}

// StoreErrors stores rows through the writer; ErrStorageOff without storage.
func (s *Service) StoreErrors(ctx context.Context, rows []ErrorRow) error {
	if s.w == nil {
		return ErrStorageOff
	}
	return s.w.StoreErrors(ctx, rows)
}

// StoresRequests reports whether rows of hostID are stored now: storage on, settings valid, effective level not off.
func (s *Service) StoresRequests(hostID string) bool {
	return s.w != nil && !s.invalid.Load() && s.hosts.Load().Level(hostID, s.Settings()) != "off"
}

// ErrorFilter selects error rows. From is inclusive, To exclusive.
type ErrorFilter struct {
	From, To                          time.Time
	HostIDs                           []string // nil = all hosts; non-nil = only these (per-host grants)
	Host, Domain, Path, Cause, Source string   // "" = any; Host "_" = default server and system rows without host
	Status                            int      // 0 = any
}

// ErrorGroup is one group of error rows. Keys not in group_by are empty or 0;
// a grouped host without ID is "_".
type ErrorGroup struct {
	HostID, Domain, Path string
	Status               int
	Cause                string
	Count                int64
	FirstSeen, LastSeen  int64
	Message              string // one sample message (the largest)
}

// ErrorEntry is one stored error row with its ID. HostID "" is returned as "_".
type ErrorEntry struct {
	ID int64
	ErrorRow
}

// ErrorPoint is one bucket of an error series; T is the bucket start (unix ms).
type ErrorPoint struct{ T, Count int64 }

// ErrorSeries are the error counts of one cause.
type ErrorSeries struct {
	Cause  string
	Points []ErrorPoint
}

// ErrorGroupKeys are the group_by keys of ErrorGroups (also the default).
var ErrorGroupKeys = []string{"host", "domain", "path", "status", "cause"}

// errorGroupCols maps a group key to its column and the value selected when
// the key is not grouped.
var errorGroupCols = map[string]struct{ col, none string }{
	"host": {"host_id", "''"}, "domain": {"domain", "''"}, "path": {"path", "''"}, "status": {"status", "0"}, "cause": {"cause", "''"},
}

// errorScope validates f, checks that it starts inside the raw retention and
// returns its conditions.
func (q *Query) errorScope(f ErrorFilter) (where, error) {
	var w where
	if !f.From.Before(f.To) {
		return w, &hosts.ValidationError{Field: "to", Reason: "must be after from"}
	}
	if !q.inRaw(f.From) {
		return w, fmt.Errorf("%w: errors are kept for raw_retention_days", ErrOutsideRawRetention)
	}
	w.add("ts >= ? AND ts < ?", f.From.UnixMilli(), f.To.UnixMilli())
	if f.HostIDs != nil {
		if len(f.HostIDs) == 0 {
			w.add("1 = 0")
		} else {
			w.add("host_id IN ("+placeholders(len(f.HostIDs))+")", anySlice(f.HostIDs)...)
		}
	}
	if f.Host != "" {
		w.add("host_id = ?", storedHostID(f.Host))
	}
	for _, c := range []struct{ col, v string }{{"domain", f.Domain}, {"path", f.Path}, {"cause", f.Cause}, {"source", f.Source}} {
		if c.v != "" {
			w.add(c.col+" = ?", c.v)
		}
	}
	if f.Status != 0 {
		w.add("status = ?", f.Status)
	}
	return w, nil
}

// ErrorGroups groups the rows of f by groupBy (a subset of ErrorGroupKeys;
// empty = all keys), sorted by count desc, then last_seen desc. total is the
// number of rows of f. limit 1–500, 0 = 50.
func (q *Query) ErrorGroups(ctx context.Context, f ErrorFilter, groupBy []string, limit int) (groups []ErrorGroup, total int64, err error) {
	if len(groupBy) == 0 {
		groupBy = ErrorGroupKeys
	}
	for _, k := range groupBy {
		if _, ok := errorGroupCols[k]; !ok {
			return nil, 0, &hosts.ValidationError{Field: "group_by", Reason: "must be a list of " + strings.Join(ErrorGroupKeys, ", ")}
		}
	}
	if limit == 0 {
		limit = errorGroupsDefault
	}
	if limit < 1 || limit > errorGroupsMax {
		return nil, 0, &hosts.ValidationError{Field: "limit", Reason: fmt.Sprintf("must be between 1 and %d", errorGroupsMax)}
	}
	w, err := q.errorScope(f)
	if err != nil {
		return nil, 0, err
	}
	var sel, group []string
	for _, k := range ErrorGroupKeys {
		c := errorGroupCols[k]
		if slices.Contains(groupBy, k) {
			sel, group = append(sel, c.col), append(group, c.col)
		} else {
			sel = append(sel, c.none)
		}
	}
	groups = []ErrorGroup{}
	err = q.run(ctx, func(ctx context.Context) error {
		if err := q.db.R.QueryRowContext(ctx, q.db.Rebind("SELECT COUNT(*) FROM an_errors WHERE "+w.String()), w.args...).Scan(&total); err != nil {
			return err
		}
		return q.each(ctx, `SELECT `+strings.Join(sel, ", ")+`, COUNT(*), MIN(ts), MAX(ts), MAX(message)
FROM an_errors WHERE `+w.String()+` GROUP BY `+strings.Join(group, ", ")+`
ORDER BY COUNT(*) DESC, MAX(ts) DESC, `+strings.Join(group, ", ")+` LIMIT `+strconv.Itoa(limit), w.args, func(rs *sql.Rows) error {
			var g ErrorGroup
			if err := rs.Scan(&g.HostID, &g.Domain, &g.Path, &g.Status, &g.Cause, &g.Count, &g.FirstSeen, &g.LastSeen, &g.Message); err != nil {
				return err
			}
			if slices.Contains(groupBy, "host") {
				g.HostID = apiHostID(g.HostID)
			}
			groups = append(groups, g)
			return nil
		})
	})
	if err != nil {
		return nil, 0, fmt.Errorf("error groups: %w", err)
	}
	return groups, total, nil
}

// Errors returns the rows of f newest first, ordered by (ts, id) descending.
// cursor is the next of the previous page ("<ts>.<id>"); next is "" on the
// last page. limit 1–500, 0 = 100.
func (q *Query) Errors(ctx context.Context, f ErrorFilter, cursor string, limit int) (rows []ErrorEntry, next string, err error) {
	if limit == 0 {
		limit = errorsDefault
	}
	if limit < 1 || limit > errorsMax {
		return nil, "", &hosts.ValidationError{Field: "limit", Reason: fmt.Sprintf("must be between 1 and %d", errorsMax)}
	}
	w, err := q.errorScope(f)
	if err != nil {
		return nil, "", err
	}
	if cursor != "" {
		tsText, idText, ok := strings.Cut(cursor, ".")
		ts, err1 := strconv.ParseInt(tsText, 10, 64)
		id, err2 := strconv.ParseInt(idText, 10, 64)
		if !ok || err1 != nil || err2 != nil {
			return nil, "", &hosts.ValidationError{Field: "cursor", Reason: "must be the next_cursor of the previous page"}
		}
		// ts <= ? lets Postgres use the ts index for the OR.
		w.add("ts <= ? AND (ts < ? OR (ts = ? AND id < ?))", ts, ts, ts, id)
	}
	rows = []ErrorEntry{}
	err = q.run(ctx, func(ctx context.Context) error {
		return q.each(ctx, `SELECT `+strings.Join(errorCols, ", ")+` FROM an_errors WHERE `+w.String()+`
ORDER BY ts DESC, id DESC LIMIT `+strconv.Itoa(limit+1), w.args, func(rs *sql.Rows) error {
			var e ErrorEntry
			if err := rs.Scan(&e.ID, &e.TS, &e.HostID, &e.Source, &e.Domain, &e.Method, &e.Path, &e.Status, &e.UpstreamStatus,
				&e.UpstreamAddr, &e.Cause, &e.Message, &e.RequestID, &e.RequestMS); err != nil {
				return err
			}
			e.HostID = apiHostID(e.HostID)
			rows = append(rows, e)
			return nil
		})
	})
	if err != nil {
		return nil, "", fmt.Errorf("errors: %w", err)
	}
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[limit-1]
		next = strconv.FormatInt(last.TS, 10) + "." + strconv.FormatInt(last.ID, 10)
	}
	return rows, next, nil
}

// ErrorTimeseries counts the rows of f per cause and bucket: step minute for
// a range up to 6 h, hour up to 14 days, else day. Points exist only for
// buckets with rows; series are sorted by their total, largest first.
func (q *Query) ErrorTimeseries(ctx context.Context, f ErrorFilter) (step string, series []ErrorSeries, err error) {
	w, err := q.errorScope(f)
	if err != nil {
		return "", nil, err
	}
	size := int64(dayMS)
	switch r := f.To.Sub(f.From); {
	case r <= 6*time.Hour:
		step, size = "minute", minuteMS
	case r <= 14*24*time.Hour:
		step, size = "hour", hourMS
	default:
		step = "day"
	}
	sz := strconv.FormatInt(size, 10)
	byCause := map[string]*ErrorSeries{}
	totals := map[string]int64{}
	err = q.run(ctx, func(ctx context.Context) error {
		return q.each(ctx, `SELECT ts - ts % `+sz+`, cause, COUNT(*) FROM an_errors WHERE `+w.String()+`
GROUP BY 1, 2 ORDER BY 1`, w.args, func(rs *sql.Rows) error {
			var p ErrorPoint
			var cause string
			if err := rs.Scan(&p.T, &cause, &p.Count); err != nil {
				return err
			}
			s := byCause[cause]
			if s == nil {
				s = &ErrorSeries{Cause: cause}
				byCause[cause] = s
			}
			s.Points = append(s.Points, p)
			totals[cause] += p.Count
			return nil
		})
	})
	if err != nil {
		return "", nil, fmt.Errorf("error timeseries: %w", err)
	}
	series = make([]ErrorSeries, 0, len(byCause))
	for _, s := range byCause {
		series = append(series, *s)
	}
	slices.SortFunc(series, func(a, b ErrorSeries) int {
		return cmp.Or(cmp.Compare(totals[b.Cause], totals[a.Cause]), cmp.Compare(a.Cause, b.Cause))
	})
	return step, series, nil
}
