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

func TestRawOnlyFilters(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time { return now }

		chrome := Client{Browser: "Chrome", OS: "Windows", Device: "desktop"}
		firefox := Client{Browser: "Firefox", OS: "Linux", Device: "desktop"}
		row := func(ago time.Duration, path string, status int, c Client, country string, asn uint32, ip string, ipState int, visitor int64) Row {
			return Row{Request: Request{TS: now.Add(-ago).UnixMilli(), HostID: "h1", Domain: "example.com", Method: "GET", Path: path,
				Status: status, UA: "ua-" + c.Browser, BytesOut: 10, RequestMS: 5},
				IP: ip, IPState: ipState, Geo: Geo{Country: country, ASN: asn}, Client: c, Visitor: visitor}
		}
		a := row(50*time.Minute, "/a", 200, chrome, "DE", 64500, "203.0.113.5", 0, 1)
		a.Referrer, a.ReferrerDomain = "https://www.example.test/", "www.example.test"
		for _, r := range []Row{a,
			row(40*time.Minute, "/a", 404, chrome, "DE", 64501, "192.0.2.0/24", 1, 2),
			row(30*time.Minute, "/b", 404, firefox, "US", 64500, "203.0.113.77", 2, 3), // no_ip row
			row(20*time.Minute, "/a", 200, firefox, "FR", 0, "203.0.113.9", 0, 1),
			row(10*time.Minute, "/b", 500, chrome, "US", 64500, "203.0.113.5", 0, 4),
			row(60*24*time.Hour, "/a", 200, chrome, "DE", 64500, "203.0.113.5", 0, 5), // outside the raw retention
		} {
			w.Enqueue(r)
		}
		syncWriter(t, w)
		q := NewQuery(d, clock, nil)
		hour := Filter{From: now.Add(-time.Hour), To: now}
		all, err := q.Requests(ctx, hour, "", 0)
		if err != nil || len(all.Items) != 5 {
			t.Fatalf("all rows: %d, err %v", len(all.Items), err)
		}

		for _, c := range []struct {
			raw  RawFilter
			want int64
		}{
			{RawFilter{Path: "/a"}, 3},
			{RawFilter{Browser: "Chrome", Status: 404}, 1},
			{RawFilter{ASN: 64500}, 3},
			{RawFilter{IP: "203.0.113.77"}, 0},
			{RawFilter{IP: "203.0.113.5"}, 2},
			{RawFilter{IP: "192.0.2.0/24"}, 1},
			{RawFilter{ReferrerDomain: "www.example.test"}, 1},
			{RawFilter{OS: "Linux", Device: "desktop"}, 2},
		} {
			f := hour
			f.Raw = c.raw
			s, err := q.Summary(ctx, f, false)
			if err != nil || s.Requests != c.want {
				t.Fatalf("%+v: summary requests %d, want %d, err %v", c.raw, s.Requests, c.want, err)
			}
			ts, err := q.Timeseries(ctx, f, "none")
			if err != nil || len(ts.Series) != 1 {
				t.Fatalf("%+v: timeseries %+v, err %v", c.raw, ts, err)
			}
			var sum int64
			for _, p := range ts.Series[0].Points {
				sum += p.Requests
			}
			if sum != c.want {
				t.Fatalf("%+v: timeseries sum %d, want %d", c.raw, sum, c.want)
			}
			page, err := q.Requests(ctx, f, "", 0)
			if err != nil {
				t.Fatal(err)
			}
			got := map[int64]bool{}
			for _, r := range page.Items {
				got[r.ID] = true
			}
			for _, r := range all.Items {
				if f.Match(r) != got[r.ID] {
					t.Fatalf("%+v: Match(row %d) = %v, SQL %v", c.raw, r.ID, f.Match(r), got[r.ID])
				}
			}
		}

		f := hour
		f.Raw.Path = "/a"
		if s, err := q.Summary(ctx, f, false); err != nil || s.Visitors == nil || *s.Visitors != 2 {
			t.Fatalf("path /a visitors = %v, err %v", s.Visitors, err)
		}
		top, err := q.Top(ctx, f, "countries", 0)
		if err != nil || top.Source != "raw" || len(top.Items) != 2 || top.Items[0].Key != "DE" || top.Items[0].Requests != 2 || top.Items[1].Key != "FR" {
			t.Fatalf("top countries with path /a = %+v, err %v", top, err)
		}

		old := Filter{From: now.Add(-60 * 24 * time.Hour), To: now.Add(-59 * 24 * time.Hour), Raw: RawFilter{Path: "/a"}}
		if _, err := q.Summary(ctx, old, false); !errors.Is(err, ErrOutsideRawRetention) {
			t.Fatalf("old summary: err %v", err)
		}
		if _, err := q.Timeseries(ctx, old, "none"); !errors.Is(err, ErrOutsideRawRetention) {
			t.Fatalf("old timeseries: err %v", err)
		}
		if _, err := q.Top(ctx, old, "countries", 0); !errors.Is(err, ErrOutsideRawRetention) {
			t.Fatalf("old top: err %v", err)
		}
		// 20 days back: the previous 20 days start before the 30 day raw retention.
		s, err := q.Summary(ctx, Filter{From: now.Add(-20 * 24 * time.Hour), To: now, Raw: RawFilter{Path: "/a"}}, true)
		if err != nil || s.Requests != 3 || s.Previous != nil {
			t.Fatalf("compare = %+v previous %v, err %v", s.Totals, s.Previous, err)
		}
	})
}

func TestTimeseriesGroupByDomain(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time { return now }
		for i, domain := range []string{"a.example.com", "a.example.com", "b.example.com"} {
			w.Enqueue(Row{Request: Request{TS: now.Add(-time.Duration(10+i*10) * time.Minute).UnixMilli(), HostID: "h1", Domain: domain,
				Method: "GET", Path: "/", Status: 200}})
		}
		syncWriter(t, w)
		if err := NewJobs(d, w, clock, nil, nil).Rollup(ctx); err != nil {
			t.Fatal(err)
		}
		q := NewQuery(d, clock, nil)
		// Rollups, and raw rows through a raw-only filter.
		for _, f := range []Filter{{From: now.Add(-time.Hour), To: now}, {From: now.Add(-time.Hour), To: now, Raw: RawFilter{Status: 200}}} {
			byDomain, err := q.Timeseries(ctx, f, "domain")
			if err != nil {
				t.Fatal(err)
			}
			if len(byDomain.Series) != 2 || byDomain.Series[0].Key != "a.example.com" || byDomain.Series[1].Key != "b.example.com" {
				t.Fatalf("raw %v: series = %+v", f.NeedsRaw(), byDomain.Series)
			}
			none, err := q.Timeseries(ctx, f, "none")
			if err != nil {
				t.Fatal(err)
			}
			var total int64
			for i, p := range none.Series[0].Points {
				if sum := byDomain.Series[0].Points[i].Requests + byDomain.Series[1].Points[i].Requests; sum != p.Requests {
					t.Fatalf("raw %v: bucket %d: domains sum %d, none %d", f.NeedsRaw(), p.T, sum, p.Requests)
				}
				total += p.Requests
			}
			if total != 3 {
				t.Fatalf("raw %v: total %d, want 3", f.NeedsRaw(), total)
			}
		}
	})
}
