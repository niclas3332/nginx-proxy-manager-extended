package analytics

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestQueries(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time { return now }

		row := func(at time.Time, path string, status int, ip string, ipState int, visitor int64) Row {
			return Row{Request: Request{TS: at.UnixMilli(), HostID: "h1", Domain: "example.com", Method: "GET", Path: path, Status: status},
				IP: ip, IPState: ipState, Visitor: visitor}
		}
		r := row(now.Add(-30*time.Minute), "/a", 200, "203.0.113.5", 0, 1)
		r.BytesOut, r.BytesIn, r.RequestMS = 100, 10, 20
		w.Enqueue(r)
		r = row(now.Add(-20*time.Minute), "/a", 200, "198.51.100.0/24", 1, 2)
		r.BytesOut, r.RequestMS = 200, 40
		w.Enqueue(r)
		r = row(now.Add(-10*time.Minute), "/b", 500, "192.0.2.9", 2, 1)
		r.BytesOut, r.RequestMS = 50, 60
		w.Enqueue(r)
		w.Enqueue(row(now.Add(-90*time.Minute), "/a", 200, "", 2, 3)) // previous hour
		old := time.Date(2026, 10, 17, 10, 0, 0, 0, time.UTC)         // 60 days ago
		w.Enqueue(row(old, "/old", 200, "203.0.113.7", 0, 5))
		w.Enqueue(row(old, "/old", 200, "203.0.113.8", 0, 6))
		w.Enqueue(row(old, "/old2", 200, "203.0.113.9", 0, 7))
		yesterday := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
		w.Enqueue(row(yesterday, "/a", 200, "", 2, 8))
		w.Enqueue(row(yesterday, "/a", 200, "", 2, 9))
		syncWriter(t, w)
		j := NewJobs(d, w, clock, nil, nil)
		if err := j.Rollup(ctx); err != nil {
			t.Fatal(err)
		}
		if err := j.CloseDays(ctx); err != nil {
			t.Fatal(err)
		}

		q := NewQuery(d, clock, nil)
		hour := Filter{From: now.Add(-time.Hour), To: now}
		s, err := q.Summary(ctx, hour, true)
		if err != nil {
			t.Fatal(err)
		}
		if s.Requests != 3 || s.BytesOut != 350 || s.BytesIn != 10 || math.Abs(s.ErrorRate-1.0/3) > 1e-9 || s.AvgResponseMS != 40 ||
			s.Visitors == nil || *s.Visitors != 2 {
			t.Fatalf("summary = %+v visitors %v", s.Totals, s.Visitors)
		}
		if s.Previous == nil || s.Previous.Requests != 1 {
			t.Fatalf("previous = %+v", s.Previous)
		}

		for _, c := range []struct {
			d    time.Duration
			step string
		}{{time.Hour, "minute"}, {10 * 24 * time.Hour, "hour"}, {200 * 24 * time.Hour, "day"}} {
			ts, err := q.Timeseries(ctx, Filter{From: now.Add(-c.d), To: now}, "none")
			if err != nil || ts.Step != c.step {
				t.Fatalf("range %v: step %q, err %v", c.d, ts.Step, err)
			}
			if c.d == time.Hour && (len(ts.Series) != 1 || len(ts.Series[0].Points) != 60) {
				t.Fatalf("1 h range: %d series, want 1 with 60 points", len(ts.Series))
			}
		}
		ts, err := q.Timeseries(ctx, hour, "status_class")
		if err != nil {
			t.Fatal(err)
		}
		if len(ts.Series) != 2 || ts.Series[0].Key != "2xx" || ts.Series[1].Key != "5xx" {
			t.Fatalf("status series = %+v", ts.Series)
		}

		top, err := q.Top(ctx, hour, "paths", 0)
		if err != nil || top.Source != "raw" || len(top.Items) != 2 || top.Items[0].Key != "/a" || top.Items[0].Requests != 2 {
			t.Fatalf("top paths = %+v, err %v", top, err)
		}
		oldDay := Filter{From: old.Truncate(24 * time.Hour), To: old.Truncate(24 * time.Hour).Add(24 * time.Hour)}
		top, err = q.Top(ctx, oldDay, "paths", 0)
		if err != nil || top.Source != "daily" || len(top.Items) != 2 || top.Items[0].Key != "/old" || top.Items[0].Requests != 2 {
			t.Fatalf("daily top paths = %+v, err %v", top, err)
		}

		// Closed day 12-15 from the daily data, today from raw rows.
		mixed := Filter{From: yesterday.Truncate(24 * time.Hour), To: now}
		top, err = q.Top(ctx, mixed, "paths", 0)
		if err != nil || top.Source != "mixed" || len(top.Items) != 2 || top.Items[0].Key != "/a" || top.Items[0].Requests != 5 ||
			top.Items[0].Visitors == nil || *top.Items[0].Visitors != 5 {
			t.Fatalf("mixed top paths = %+v, err %v", top, err)
		}
		if s, err := q.Summary(ctx, mixed, false); err != nil || s.Requests != 6 || s.Visitors == nil || *s.Visitors != 5 {
			t.Fatalf("mixed summary = %+v visitors %v, err %v", s.Totals, s.Visitors, err)
		}

		top, err = q.Top(ctx, hour, "ips", 0)
		if err != nil || len(top.Items) != 2 {
			t.Fatalf("top ips = %+v, err %v", top, err)
		}
		for _, it := range top.Items {
			if it.Key == "192.0.2.9" {
				t.Fatal("top ips contains a row with ip_state 2")
			}
		}
		if _, err := q.Top(ctx, oldDay, "ips", 0); !errors.Is(err, ErrOutsideRawRetention) {
			t.Fatalf("old ips: err %v", err)
		}

		p1, err := q.Requests(ctx, hour, "", 2)
		if err != nil || len(p1.Items) != 2 || p1.NextCursor == "" {
			t.Fatalf("page 1 = %+v, err %v", p1, err)
		}
		p2, err := q.Requests(ctx, hour, p1.NextCursor, 2)
		if err != nil || len(p2.Items) != 1 || p2.NextCursor != "" {
			t.Fatalf("page 2 = %+v, err %v", p2, err)
		}
		seen := map[int64]bool{}
		for _, it := range append(p1.Items, p2.Items...) {
			if seen[it.ID] {
				t.Fatalf("row %d on both pages", it.ID)
			}
			seen[it.ID] = true
		}
	})
}
