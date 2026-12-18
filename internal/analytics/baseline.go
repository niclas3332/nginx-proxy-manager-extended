package analytics

import (
	"context"
	"database/sql"
	"time"
)

// HostHour is the traffic of one host in one hour of an_rollup_hour.
type HostHour struct {
	HostID           string
	Hour             int64 // unix ms of the hour start
	Requests, Errors int64 // Errors: responses with a 5xx status
}

// HostHours returns the requests and 5xx responses per host and hour for the hour buckets that start in [from, to).
// hostID "" returns every host (also the default server, host ""). The baselines of the spike detector and the
// traffic check read it.
func (q *Query) HostHours(ctx context.Context, hostID string, from, to time.Time) ([]HostHour, error) {
	query := "SELECT host_id, bucket, SUM(requests), SUM(CASE WHEN status_class = 5 THEN requests ELSE 0 END) FROM an_rollup_hour " +
		"WHERE bucket >= ? AND bucket < ?"
	args := []any{from.UnixMilli(), to.UnixMilli()}
	if hostID != "" {
		query += " AND host_id = ?"
		args = append(args, hostID)
	}
	query += " GROUP BY host_id, bucket ORDER BY host_id, bucket"
	var out []HostHour
	err := q.run(ctx, func(ctx context.Context) error {
		return q.each(ctx, query, args, func(rs *sql.Rows) error {
			var h HostHour
			if err := rs.Scan(&h.HostID, &h.Hour, &h.Requests, &h.Errors); err != nil {
				return err
			}
			out = append(out, h)
			return nil
		})
	})
	return out, err
}

// HostRequests returns the requests of a host in the minute buckets that start in [from, to) (an_rollup_minute,
// kept 7 days).
func (q *Query) HostRequests(ctx context.Context, hostID string, from, to time.Time) (int64, error) {
	var n int64
	err := q.run(ctx, func(ctx context.Context) error {
		return q.db.R.QueryRowContext(ctx, q.db.Rebind(
			"SELECT COALESCE(SUM(requests), 0) FROM an_rollup_minute WHERE bucket >= ? AND bucket < ? AND host_id = ?"),
			from.UnixMilli(), to.UnixMilli(), hostID).Scan(&n)
	})
	return n, err
}
