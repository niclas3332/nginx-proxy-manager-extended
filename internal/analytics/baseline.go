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

// trafficLag is how far the traffic window ends before now: the minute rollup runs once a minute, so the last
// two minutes may not be in it yet.
const trafficLag = 2 * time.Minute

// TrafficBaseline returns the requests of a host in the 60 minutes before at (ending two minutes before the
// current minute, from the minute rollups) and its baseline: the average of the same 60 minutes on each of the 7
// days before, from the hourly rollups (an hour bucket counts with the share of it that the window covers).
func (q *Query) TrafficBaseline(ctx context.Context, hostID string, at time.Time) (current int64, baseline float64, err error) {
	end := at.UTC().Truncate(time.Minute).Add(-trafficLag)
	start := end.Add(-time.Hour)
	if current, err = q.HostRequests(ctx, hostID, start, end); err != nil {
		return 0, 0, err
	}
	const days = 7
	day := 24 * time.Hour
	hours, err := q.HostHours(ctx, hostID, start.Add(-days*day).Truncate(time.Hour), end.Add(-day))
	if err != nil {
		return 0, 0, err
	}
	var sum float64
	for _, h := range hours {
		hs := time.UnixMilli(h.Hour)
		he := hs.Add(time.Hour)
		for d := 1; d <= days; d++ {
			ws, we := start.Add(-time.Duration(d)*day), end.Add(-time.Duration(d)*day)
			if overlap := minTime(he, we).Sub(maxTime(hs, ws)); overlap > 0 {
				sum += float64(h.Requests) * float64(overlap) / float64(time.Hour)
			}
		}
	}
	return current, sum / days, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
