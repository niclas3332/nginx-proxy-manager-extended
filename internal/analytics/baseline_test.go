package analytics

import (
	"context"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestHostHoursAndRequests(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		hour := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
		for i, st := range []int{200, 200, 502, 404} {
			w.Enqueue(Row{Request: Request{TS: hour.Add(time.Duration(i) * time.Minute).UnixMilli(), HostID: "h1", Domain: "example.com", Method: "GET", Path: "/", Status: st}})
		}
		w.Enqueue(Row{Request: Request{TS: hour.Add(time.Hour).UnixMilli(), HostID: "h2", Domain: "example.com", Method: "GET", Path: "/", Status: 500}})
		syncWriter(t, w)
		if err := NewJobs(d, w, nil, nil, nil).Rollup(ctx); err != nil {
			t.Fatal(err)
		}
		q := NewQuery(d, func() time.Time { return hour.Add(2 * time.Hour) }, nil)
		all, err := q.HostHours(ctx, "", hour, hour.Add(2*time.Hour))
		if err != nil || len(all) != 2 || all[0] != (HostHour{"h1", hour.UnixMilli(), 4, 1}) || all[1].HostID != "h2" || all[1].Errors != 1 {
			t.Fatalf("all hosts = %+v %v", all, err)
		}
		one, err := q.HostHours(ctx, "h2", hour, hour.Add(2*time.Hour))
		if err != nil || len(one) != 1 || one[0].Hour != hour.Add(time.Hour).UnixMilli() {
			t.Fatalf("h2 = %+v %v", one, err)
		}
		n, err := q.HostRequests(ctx, "h1", hour.Add(time.Minute), hour.Add(3*time.Minute))
		if err != nil || n != 2 {
			t.Fatalf("h1 minutes 1-2 = %d %v", n, err)
		}
	})
}

// TrafficBaseline: the last 60 minutes (ending 2 minutes before now) against the average of the same window on the 7
// days before; an hour bucket counts with the share of it inside the window.
func TestTrafficBaseline(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		at := time.Date(2026, 12, 15, 12, 30, 20, 0, time.UTC) // window 11:28–12:28
		add := func(ts time.Time, n int) {
			for range n {
				w.Enqueue(Row{Request: Request{TS: ts.UnixMilli(), HostID: "h1", Domain: "example.com", Method: "GET", Path: "/", Status: 200}})
			}
		}
		add(at.Add(-50*time.Minute), 3) // 11:40: in the window
		add(at.Add(-time.Minute), 4)    // 12:29: after the window end
		add(at.Add(-2*time.Hour), 5)    // 10:30: before the window
		day := 24 * time.Hour
		add(time.Date(2026, 12, 14, 11, 5, 0, 0, time.UTC), 15) // hour 11:00 a day before: 32 of 60 minutes → 8
		add(time.Date(2026, 12, 8, 12, 5, 0, 0, time.UTC), 30)  // hour 12:00 7 days before: 28 of 60 minutes → 14
		add(time.Date(2026, 12, 7, 11, 5, 0, 0, time.UTC), 99)  // 8 days before: not counted
		add(at.Add(-day).Add(2*time.Hour), 50)                  // a day before, outside the window
		syncWriter(t, w)
		if err := NewJobs(d, w, nil, nil, nil).Rollup(ctx); err != nil {
			t.Fatal(err)
		}
		q := NewQuery(d, func() time.Time { return at }, nil)
		cur, base, err := q.TrafficBaseline(ctx, "h1", at)
		if err != nil || cur != 3 || base < 22.0/7-1e-9 || base > 22.0/7+1e-9 {
			t.Fatalf("current %d baseline %v %v", cur, base, err)
		}
	})
}
