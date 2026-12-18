package analytics

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestLongLivedDetection(t *testing.T) {
	for _, c := range []struct {
		status int
		ctype  string
		want   bool
	}{
		{101, "", true},
		{200, "text/event-stream", true},
		{200, " Text/Event-Stream; charset=utf-8", true},
		{200, "text/html", false},
		{200, "", false},
	} {
		if got := longLived(c.status, c.ctype); got != c.want {
			t.Errorf("%d %q: %v", c.status, c.ctype, got)
		}
	}

	// the passive uptime check gets no response time of a long-lived request, but still counts it
	b, err := json.Marshal(Line{
		Msec: "1765886400.123", HostID: "h1", Host: "a.example", Method: "GET", URI: "/events", Status: "200",
		BytesSent: "1", RequestLength: "1", RequestTime: "300.000", UpstreamTime: "300.000",
		UpstreamAddr: "192.0.2.1:80", UpstreamStatus: "200", RemoteAddr: "203.0.113.7", CType: "text/event-stream",
	})
	if err != nil {
		t.Fatal(err)
	}
	p := NewPipeline(nil, nil, metrics.New(), nil, nil, nil)
	o := &recordObserver{}
	p.SetUpstreamObserver(o)
	p.Handle(append([]byte("<190>Dec 16 12:00:00 npme: "), b...))
	if len(o.calls) != 1 || o.calls[0].ms != -1 {
		t.Fatalf("observer calls %+v", o.calls)
	}
}

// Long-lived requests count as requests and bytes, never in response times (raw rows, minute and day rollups).
func TestLongLivedResponseTimes(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time { return now }
		add := func(at time.Time, path string, status int, ms int64, long bool) {
			w.Enqueue(Row{Request: Request{TS: at.UnixMilli(), HostID: "h1", Domain: "example.com", Method: "GET", Path: path,
				Status: status, BytesOut: 10, RequestMS: ms, LongLived: long}, IPState: 2})
		}
		minute := now.Add(-10 * time.Minute)
		add(minute, "/a", 200, 20, false)
		add(minute, "/a", 200, 40, false)
		add(minute, "/ws", 101, 300000, true)
		add(minute, "/events", 200, 200000, true)
		yesterday := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
		add(yesterday, "/a", 200, 100, false)
		add(yesterday, "/ws", 101, 999999, true)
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

		s, err := q.Summary(ctx, hour, false)
		if err != nil || s.Requests != 4 || s.BytesOut != 40 || s.AvgResponseMS != 30 {
			t.Fatalf("summary %+v %v", s.Totals, err)
		}
		raw := hour
		raw.Raw.Status = 200 // raw rows: /a, /a, /events
		if s, err := q.Summary(ctx, raw, false); err != nil || s.Requests != 3 || s.AvgResponseMS != 30 {
			t.Fatalf("raw summary %+v %v", s.Totals, err)
		}
		ts, err := q.Timeseries(ctx, hour, "none")
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range ts.Series[0].Points {
			if p.T == minute.UnixMilli() && (p.Requests != 4 || p.TimedRequests != 2 || p.AvgResponseMS != 30) {
				t.Fatalf("point %+v", p)
			}
		}
		slow, err := q.Top(ctx, hour, "slowest_paths", 10)
		if err != nil || len(slow.Items) != 1 || slow.Items[0].Key != "/a" || *slow.Items[0].AvgResponseMS != 30 {
			t.Fatalf("slowest paths %+v %v", slow.Items, err)
		}
		paths, err := q.Top(ctx, hour, "paths", 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range paths.Items {
			if (it.Key == "/a") != (it.AvgResponseMS != nil) {
				t.Fatalf("path %s: avg %v", it.Key, it.AvgResponseMS)
			}
		}
		day := Filter{From: yesterday.Truncate(24 * time.Hour), To: now}
		doms, err := q.Top(ctx, day, "domains", 10)
		if err != nil || doms.Source != "mixed" || len(doms.Items) != 1 || doms.Items[0].Requests != 6 || *doms.Items[0].AvgResponseMS != 160.0/3 {
			t.Fatalf("domains %+v %v", doms, err)
		}
		page, err := q.Requests(ctx, hour, "", 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range page.Items {
			if r.LongLived != (r.Path != "/a") {
				t.Fatalf("request %s long_lived %v", r.Path, r.LongLived)
			}
		}
	})
}

// Rows stored before analytics migration 4 count as timed requests.
func TestLongLivedMigration(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		ctx := context.Background()
		d, err := OpenAt(ctx, driver, dsn, 3)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.Close() })
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		if _, err := d.W.ExecContext(ctx, d.Rebind(`INSERT INTO an_rollup_minute (bucket, host_id, domain_id, country, status_class, bot,
	requests, bytes_out, bytes_in, time_sum_ms, upstream_errors) VALUES (?, 'h1', 1, '', 2, 0, 4, 0, 0, 100, 0)`), now.Add(-time.Minute).UnixMilli()); err != nil {
			t.Fatal(err)
		}
		if err := d.MigrateUp(ctx); err != nil {
			t.Fatal(err)
		}
		s, err := NewQuery(d, func() time.Time { return now }, nil).Summary(ctx, Filter{From: now.Add(-time.Hour), To: now}, false)
		if err != nil || s.Requests != 4 || s.AvgResponseMS != 25 {
			t.Fatalf("summary %+v %v", s.Totals, err)
		}
	})
}
