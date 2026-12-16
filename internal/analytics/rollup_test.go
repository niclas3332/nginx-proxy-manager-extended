package analytics

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestRollupMath(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		day := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
		at := func(h, m, s int) int64 {
			return day.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute + time.Duration(s)*time.Second).UnixMilli()
		}
		row := func(ts int64, status int) Row {
			return Row{Request: Request{TS: ts, HostID: "h1", Domain: "example.com", Method: "GET", Path: "/", Status: status}}
		}
		r := row(at(10, 0, 5), 200)
		r.BytesOut, r.BytesIn, r.RequestMS = 100, 10, 20
		w.Enqueue(r)
		r = row(at(10, 0, 30), 200)
		r.BytesOut = 200
		w.Enqueue(r)
		r = row(at(10, 0, 40), 500)
		r.UpstreamError = true
		w.Enqueue(r)
		w.Enqueue(row(at(10, 1, 0), 200))
		r = row(at(11, 30, 0), 200)
		r.Bot = true
		w.Enqueue(r)
		syncWriter(t, w)

		j := NewJobs(d, w, nil, nil, nil)
		sum := func(q string, args ...any) int64 {
			t.Helper()
			var n int64
			if err := d.R.QueryRowContext(ctx, d.Rebind(q), args...).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		minute := at(10, 0, 0)
		check := func(want2xx int64) {
			t.Helper()
			if n := sum("SELECT COALESCE(SUM(requests), 0) FROM an_rollup_minute WHERE bucket = ? AND status_class = 2", minute); n != want2xx {
				t.Fatalf("minute 2xx requests = %d, want %d", n, want2xx)
			}
			if n := sum("SELECT COALESCE(SUM(bytes_out), 0) FROM an_rollup_minute WHERE bucket = ? AND status_class = 2", minute); n != 300 {
				t.Fatalf("minute 2xx bytes_out = %d", n)
			}
			if n := sum("SELECT COALESCE(SUM(time_sum_ms), 0) FROM an_rollup_minute WHERE bucket = ? AND status_class = 2", minute); n < 20 {
				t.Fatalf("minute 2xx time_sum_ms = %d", n)
			}
			if n := sum("SELECT COALESCE(SUM(upstream_errors), 0) FROM an_rollup_minute WHERE bucket = ? AND status_class = 5", minute); n != 1 {
				t.Fatalf("minute 5xx upstream_errors = %d", n)
			}
			if n := sum("SELECT COALESCE(SUM(requests), 0) FROM an_rollup_hour WHERE bucket = ?", minute); n != want2xx+2 {
				t.Fatalf("hour requests = %d, want %d", n, want2xx+2)
			}
			if n := sum("SELECT COALESCE(SUM(requests), 0) FROM an_rollup_day WHERE bucket = ?", day.UnixMilli()); n != want2xx+3 {
				t.Fatalf("day requests = %d, want %d", n, want2xx+3)
			}
		}
		if err := j.Rollup(ctx); err != nil {
			t.Fatal(err)
		}
		check(2)
		if err := j.Rollup(ctx); err != nil {
			t.Fatal(err)
		}
		check(2)

		r = row(at(10, 0, 50), 200)
		w.Enqueue(r)
		syncWriter(t, w)
		if err := j.Rollup(ctx); err != nil {
			t.Fatal(err)
		}
		check(3)
	})
}

func TestCloseDays(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		day := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
		row := func(d int, path string, visitor int64) Row {
			return Row{Request: Request{TS: day.AddDate(0, 0, d).Add(9 * time.Hour).UnixMilli(), HostID: "h1", Domain: "example.com",
				Method: "GET", Path: path, Status: 200}, Visitor: visitor}
		}
		w.Enqueue(row(0, "/a", 1))
		w.Enqueue(row(0, "/a", 2))
		w.Enqueue(row(0, "/b", 1))
		bot := row(0, "/a", 3)
		bot.Bot = true
		w.Enqueue(bot)
		long := "/" + strings.Repeat("x", 4<<10)
		w.Enqueue(row(0, long, 1))
		syncWriter(t, w)

		var now time.Time
		j := NewJobs(d, w, func() time.Time { return now }, nil, nil)
		count := func(table string) int {
			t.Helper()
			var n int
			if err := d.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		closeAt := func(ts time.Time) {
			t.Helper()
			now = ts
			if err := j.CloseDays(ctx); err != nil {
				t.Fatal(err)
			}
		}

		closeAt(day.Add(24*time.Hour + 5*time.Minute))
		if n := count("an_visitors_day") + count("an_top_day"); n != 0 {
			t.Fatalf("rows before close = %d", n)
		}

		closeAt(day.Add(24*time.Hour + 11*time.Minute))
		var visitors int64
		if err := d.R.QueryRowContext(ctx, d.Rebind("SELECT visitors FROM an_visitors_day WHERE day = ? AND host_id = 'h1'"),
			day.UnixMilli()).Scan(&visitors); err != nil || visitors != 2 {
			t.Fatalf("visitors = %d, err %v", visitors, err)
		}
		for path, want := range map[string][2]int64{"/a": {3, 2}, "/b": {1, 1}, long[:512]: {1, 1}} {
			var req, vis int64
			if err := d.R.QueryRowContext(ctx, d.Rebind("SELECT requests, visitors FROM an_top_day WHERE day = ? AND kind = 'path' AND key = ?"),
				day.UnixMilli(), path).Scan(&req, &vis); err != nil || req != want[0] || vis != want[1] {
				t.Fatalf("top path %s = %d/%d, err %v", path, req, vis, err)
			}
		}
		visRows, topRows := count("an_visitors_day"), count("an_top_day")
		closeAt(day.Add(24*time.Hour + 20*time.Minute))
		if count("an_visitors_day") != visRows || count("an_top_day") != topRows {
			t.Fatal("second run added rows")
		}

		for i := 1; i <= 3; i++ {
			w.Enqueue(row(i, "/c", 3))
		}
		syncWriter(t, w)
		closeAt(day.AddDate(0, 0, 4).Add(11 * time.Minute))
		if n := count("an_visitors_day"); n != 4 {
			t.Fatalf("visitor days after downtime = %d, want 4", n)
		}
	})
}
