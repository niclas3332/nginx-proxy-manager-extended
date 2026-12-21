package analytics

import (
	"context"
	"errors"
	"math"
	"strings"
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

func TestConditionFilters(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time { return now }

		type spec struct {
			path, method, domain string
			status               int
			c                    Client
			ua, country          string
			asn                  uint32
			ip                   string
			ipState              int
			referrer             string
		}
		chrome := Client{Browser: "Chrome", OS: "Windows", Device: "desktop"}
		firefox := Client{Browser: "Firefox", OS: "Linux", Device: "desktop"}
		safari := Client{Browser: "Safari", OS: "iOS", Device: "mobile"}
		curl := Client{Browser: "curl", Device: "bot", Bot: true}
		specs := []spec{
			{"/api/users", "GET", "a.example.com", 200, chrome, "Mozilla/5.0 (X11, Linux) Chrome/1", "DE", 64500, "203.0.113.9", 0, ""},
			{"/api/items", "POST", "a.example.com", 404, firefox, "ua-firefox", "US", 64501, "203.0.113.0/24", 1, ""},
			{"/api/x", "GET", "a.example.com", 451, chrome, "ua-chrome", "DE", 0, "198.51.100.1", 0, ""},
			{"/index.html", "GET", "other.test", 200, firefox, "ua-firefox", "FR", 64500, "", 2, ""},
			{"/API/upper", "GET", "a.example.com", 500, curl, "curl/8", "DE", 64500, "2001:db8::5", 0, ""},
			{"/static/app.js", "HEAD", "other.test", 304, safari, "ua-safari", "US", 64502, "203.0.113.200", 0, ""},
			{"/api_v2", "GET", "a.example.com", 418, chrome, "ua-chrome", "DE", 64500, "192.0.2.1", 0, ""},
			{"/apiXv2", "GET", "a.example.com", 400, chrome, "ua-chrome", "GB", 64500, "192.0.2.2", 0, ""},
			{"/login", "PUT", "other.test", 401, chrome, "ua-chrome", "GB", 64501, "192.0.2.3", 0, ""},
			{"/api/z", "DELETE", "a.example.com", 499, chrome, "ua-chrome", "DE", 64500, "192.0.2.4", 0, "www.example.test"},
			{"/api/users", "GET", "a.example.com", 200, chrome, "ua-chrome", "DE", 64500, "192.0.2.5", 0, ""},
		}
		for i, s := range specs {
			r := Row{Request: Request{TS: now.Add(-time.Duration(50-i) * time.Minute).UnixMilli(), HostID: "h1", Domain: s.domain,
				Method: s.method, Path: s.path, Status: s.status, UA: s.ua, BytesOut: 10, RequestMS: 5},
				IP: s.ip, IPState: s.ipState, Geo: Geo{Country: s.country, ASN: s.asn}, Client: s.c, Visitor: int64(i + 1)}
			if s.referrer != "" {
				r.Referrer, r.ReferrerDomain = "https://"+s.referrer+"/", s.referrer
			}
			w.Enqueue(r)
		}
		yesterday := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
		for _, domain := range []string{"shop.example.com", "shop.example.com", "other.test"} {
			w.Enqueue(Row{Request: Request{TS: yesterday.UnixMilli(), HostID: "h1", Domain: domain, Method: "GET", Path: "/", Status: 200}, IPState: 2})
		}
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
		conds := func(t *testing.T, ss ...string) []Cond {
			t.Helper()
			cs, err := ParseConds(ss)
			if err != nil {
				t.Fatal(err)
			}
			return cs
		}
		requests := func(t *testing.T, f Filter) int64 {
			t.Helper()
			s, err := q.Summary(ctx, f, false)
			if err != nil {
				t.Fatal(err)
			}
			ts, err := q.Timeseries(ctx, f, "none")
			if err != nil {
				t.Fatal(err)
			}
			var sum int64
			for _, p := range ts.Series[0].Points {
				sum += p.Requests
			}
			if sum != s.Requests {
				t.Fatalf("%+v: timeseries %d, summary %d", f.Conds, sum, s.Requests)
			}
			return s.Requests
		}

		for _, c := range []struct {
			conds []string
			raw   RawFilter
			want  int64
		}{
			{[]string{"path:prefix:/api", "status:between:400,499"}, RawFilter{}, 5},
			{[]string{"path:prefix:/api_"}, RawFilter{}, 1}, // _ is no wildcard
			{[]string{"ip:is:203.0.113.0/24"}, RawFilter{}, 3},
			{[]string{"ip:not:203.0.113.0/24"}, RawFilter{}, 8}, // keeps the row without IP
			{[]string{"ip:is:2001:db8::/32,198.51.100.1"}, RawFilter{}, 2},
			{[]string{"country:is:DE"}, RawFilter{Path: "/api/x"}, 1}, // old single filter and condition: AND
			{[]string{"country:is:US"}, RawFilter{Path: "/api/x"}, 0},
			{[]string{"path:is:/api/users", "path:is:/login"}, RawFilter{}, 0}, // conditions: AND
			{[]string{"path:is:/api/users,/login"}, RawFilter{}, 3},            // values: OR
		} {
			f := hour
			f.Conds, f.Raw = conds(t, c.conds...), c.raw
			if got := requests(t, f); got != c.want {
				t.Fatalf("%v %+v: %d requests, want %d", c.conds, c.raw, got, c.want)
			}
		}

		// Match agrees with the SQL on every row
		all, err := q.Requests(ctx, hour, "", 0)
		if err != nil || len(all.Items) != len(specs) {
			t.Fatalf("all rows: %d, err %v", len(all.Items), err)
		}
		for _, s := range []string{"path:prefix:/api", "ip:is:203.0.113.0/24", "ip:not:203.0.113.0/24", `user_agent:contains:x11\, linux`,
			"status:between:400,499", "bot:is:true", "method:not:GET", "country:not:DE,US", "domain:contains:OTHER", "referrer_domain:is:www.example.test",
			"device:is:mobile", "asn:is:64500", "status_class:is:4", "browser:not:Chrome", "os:contains:in", "path:contains:API"} {
			f := hour
			f.Conds = conds(t, s)
			page, err := q.Requests(ctx, f, "", 0)
			if err != nil {
				t.Fatalf("%s: %v", s, err)
			}
			got := map[int64]bool{}
			for _, r := range page.Items {
				got[r.ID] = true
			}
			n := 0
			for _, r := range all.Items {
				if f.Match(r) != got[r.ID] {
					t.Fatalf("%s: Match(%s %s) = %v, SQL %v", s, r.Path, r.IP, f.Match(r), got[r.ID])
				}
				if got[r.ID] {
					n++
				}
			}
			if n == 0 || n == len(all.Items) {
				t.Fatalf("%s: %d of %d rows match: the condition tests nothing", s, n, len(all.Items))
			}
		}

		// domain conditions read the day rollups: a 30-day range of closed days is source daily
		today := now.Truncate(24 * time.Hour)
		month := Filter{From: today.Add(-30 * 24 * time.Hour), To: today, Conds: conds(t, "domain:contains:exam")}
		top, err := q.Top(ctx, month, "domains", 0)
		if err != nil || top.Source != "daily" || len(top.Items) != 1 || top.Items[0].Key != "shop.example.com" || top.Items[0].Requests != 2 {
			t.Fatalf("daily domains with domain:contains:exam = %+v, err %v", top, err)
		}
		if s, err := q.Summary(ctx, month, false); err != nil || s.Requests != 2 || s.Visitors == nil {
			t.Fatalf("daily summary with domain:contains:exam = %+v, err %v", s.Totals, err)
		}
		month.Conds = conds(t, "country:not:DE")
		if top, err := q.Top(ctx, month, "countries", 0); err != nil || top.Source != "daily" {
			t.Fatalf("daily countries with country:not:DE = %+v, err %v", top, err)
		}

		// a raw-only condition before the raw retention is an error, never a daily answer
		old := Filter{From: now.Add(-60 * 24 * time.Hour), To: now, Conds: conds(t, "browser:not:Chrome")}
		if _, err := q.Summary(ctx, old, false); !errors.Is(err, ErrOutsideRawRetention) {
			t.Fatalf("old summary: err %v", err)
		}
		if _, err := q.Timeseries(ctx, old, "none"); !errors.Is(err, ErrOutsideRawRetention) {
			t.Fatalf("old timeseries: err %v", err)
		}
		if _, err := q.Top(ctx, old, "domains", 0); !errors.Is(err, ErrOutsideRawRetention) {
			t.Fatalf("old top: err %v", err)
		}

		// value suggestions: matching keys only, by requests
		vals, err := q.Values(ctx, hour, "paths", "AP", 0)
		if err != nil || vals.Source != "raw" || len(vals.Items) != 8 || vals.Items[0].Key != "/api/users" || vals.Items[0].Requests != 2 {
			t.Fatalf("values paths ap = %+v, err %v", vals, err)
		}
		for _, it := range vals.Items {
			if !strings.Contains(strings.ToLower(it.Key), "ap") {
				t.Fatalf("values paths ap: %q", it.Key)
			}
		}
		if vals, err := q.Values(ctx, hour, "paths", "_", 0); err != nil || len(vals.Items) != 1 || vals.Items[0].Key != "/api_v2" {
			t.Fatalf("values paths _ = %+v, err %v", vals, err)
		}
		if vals, err := q.Values(ctx, hour, "methods", "e", 2); err != nil || len(vals.Items) != 2 || vals.Items[0].Key != "GET" {
			t.Fatalf("values methods e = %+v, err %v", vals, err)
		}
		// month still has country:not:DE (the rows of yesterday have no country)
		if vals, err := q.Values(ctx, month, "domains", "SHOP", 0); err != nil || vals.Source != "daily" || len(vals.Items) != 1 ||
			vals.Items[0].Key != "shop.example.com" {
			t.Fatalf("values domains shop = %+v, err %v", vals, err)
		}
		if vals, err := q.Values(ctx, Filter{From: now.Add(-60 * 24 * time.Hour), To: now}, "user_agents", "", 0); err != nil ||
			vals.Source != "none" || len(vals.Items) != 0 {
			t.Fatalf("values user_agents before the raw retention = %+v, err %v", vals, err)
		}
		if _, err := q.Values(ctx, hour, "slowest_paths", "", 0); err == nil {
			t.Fatal("values slowest_paths: no error")
		}
		if _, err := q.Top(ctx, hour, "methods", 0); err == nil {
			t.Fatal("top methods: no error")
		}
	})
}

// Hiding own traffic works on raw rows and on daily data: the default classes leave class 2 out of the last hour and
// of a 30-day range read from the day rollups and daily top lists; rows of class 0 (also rows from before migration
// 6) stay visible.
func TestTrafficClassQueries(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time { return now }
		row := func(at time.Time, path string, traffic int, visitor int64) Row {
			return Row{Request: Request{TS: at.UnixMilli(), HostID: "h1", Domain: "example.com", Method: "GET", Path: path, Status: 200,
				Traffic: traffic}, IPState: 2, Visitor: visitor}
		}
		for _, at := range []time.Time{now.Add(-30 * time.Minute), now.Add(-20 * 24 * time.Hour)} {
			w.Enqueue(row(at, "/public", TrafficRemote, 1))
			w.Enqueue(row(at, "/mine", TrafficOwn, 2))
			w.Enqueue(row(at, "/mine", TrafficOwn, 2))
		}
		syncWriter(t, w)
		j := NewJobs(d, w, clock, nil, nil)
		if err := j.Rollup(ctx); err != nil {
			t.Fatal(err)
		}
		if err := j.CloseDays(ctx); err != nil {
			t.Fatal(err)
		}
		q := NewQuery(d, clock, nil)
		def, hidden, err := TrafficFilter("", DefaultSettings())
		if err != nil || !hidden {
			t.Fatal(err)
		}

		hour := Filter{From: now.Add(-time.Hour), To: now}
		hour.Traffic = def
		if s, err := q.Summary(ctx, hour, false); err != nil || s.Requests != 1 || *s.Visitors != 1 {
			t.Fatalf("default last hour %+v %v", s.Totals, err)
		}
		hour.Traffic = nil // traffic=all
		if s, err := q.Summary(ctx, hour, false); err != nil || s.Requests != 3 || *s.Visitors != 2 {
			t.Fatalf("all last hour %+v %v", s.Totals, err)
		}

		month := Filter{From: now.Add(-30 * 24 * time.Hour), To: now, Traffic: def}
		if s, err := q.Summary(ctx, month, false); err != nil || s.Requests != 2 || *s.Visitors != 2 {
			t.Fatalf("default 30 days %+v %v", s.Totals, err)
		}
		top, err := q.Top(ctx, month, "paths", 10)
		if err != nil || top.Source != "mixed" || len(top.Items) != 1 || top.Items[0].Key != "/public" || top.Items[0].Requests != 2 {
			t.Fatalf("default 30-day paths %+v %v", top, err)
		}
		if top, err := q.Top(ctx, month, "domains", 10); err != nil || top.Source != "mixed" || len(top.Items) != 1 || top.Items[0].Requests != 2 {
			t.Fatalf("default 30-day domains (day rollups) %+v %v", top, err)
		}
		month.Traffic = nil
		if top, err := q.Top(ctx, month, "paths", 10); err != nil || top.Source != "mixed" || len(top.Items) != 2 || top.Items[0].Key != "/mine" ||
			top.Items[0].Requests != 4 {
			t.Fatalf("all 30-day paths %+v %v", top, err)
		}
		ts, err := q.Timeseries(ctx, Filter{From: now.Add(-30 * 24 * time.Hour), To: now, Traffic: def}, "none")
		if err != nil {
			t.Fatal(err)
		}
		var n int64
		for _, p := range ts.Series[0].Points {
			n += p.Requests
		}
		if n != 2 {
			t.Fatalf("default 30-day timeseries: %d requests (step %s)", n, ts.Step)
		}

		page, err := q.Requests(ctx, Filter{From: now.Add(-time.Hour), To: now, Traffic: []int{TrafficOwn}}, "", 10)
		if err != nil || len(page.Items) != 2 || page.Items[0].Traffic != "own" || page.Items[0].Blocked != "" || page.Items[0].Rule != "" {
			t.Fatalf("own rows %+v %v", page.Items, err)
		}

		// the live stream applies traffic=local
		local, _, _ := TrafficFilter("local", DefaultSettings())
		lf := Filter{Traffic: local}
		if !lf.Match(RequestRow{Traffic: "own"}) || !lf.Match(RequestRow{Traffic: "check"}) || lf.Match(RequestRow{Traffic: "remote"}) ||
			lf.Match(RequestRow{}) {
			t.Fatal("live match with traffic=local")
		}
	})
}

func TestSplit(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time { return now }
		row := func(at time.Time, path string, status int, visitor int64) Row {
			return Row{Request: Request{TS: at.UnixMilli(), HostID: "h1", Domain: "example.com", Method: "GET", Path: path, Status: status},
				IPState: 2, Visitor: visitor}
		}
		w.Enqueue(row(now.Add(-30*time.Minute), "/a", 200, 1))
		w.Enqueue(row(now.Add(-20*time.Minute), "/a", 403, 2))
		w.Enqueue(row(now.Add(-10*time.Minute), "/b", 404, 2))
		w.Enqueue(row(now.Add(-5*time.Minute), "/b", 502, 3))
		old := time.Date(2026, 10, 17, 10, 0, 0, 0, time.UTC) // 60 days ago: beyond the raw retention of 30 days
		w.Enqueue(row(old, "/a", 403, 4))
		w.Enqueue(row(old, "/a", 301, 5))
		syncWriter(t, w)
		j := NewJobs(d, w, clock, nil, nil)
		if err := j.Rollup(ctx); err != nil {
			t.Fatal(err)
		}
		if err := j.CloseDays(ctx); err != nil {
			t.Fatal(err)
		}
		q := NewQuery(d, clock, nil)
		want := func(name string, s Split, source string, req, s2, s3, s4, s5 int64, codes bool) {
			t.Helper()
			st := s.Status
			if s.Source != source || s.Requests != req || st.S2xx != s2 || st.S3xx != s3 || st.S4xx != s4 || st.S5xx != s5 {
				t.Fatalf("%s: %+v status %+v", name, s, st)
			}
			if codes != (st.S403 != nil && st.S404 != nil) || (st.S403 == nil) != (st.S404 == nil) {
				t.Fatalf("%s: 403/404 = %v/%v, want known %v", name, st.S403, st.S404, codes)
			}
			var sum int64
			for _, p := range s.Points {
				sum += p.Requests
			}
			if sum != req {
				t.Fatalf("%s: points sum %d, want %d", name, sum, req)
			}
		}

		hour := Filter{From: now.Add(-time.Hour), To: now}
		s, err := q.Split(ctx, hour, "")
		if err != nil {
			t.Fatal(err)
		}
		want("rollup", s, "rollup", 4, 1, 0, 2, 1, true)
		if *s.Status.S403 != 1 || *s.Status.S404 != 1 || s.Step != "minute" || len(s.Points) != 60 || s.Visitors == nil || *s.Visitors != 3 {
			t.Fatalf("rollup: %+v", s)
		}

		rawF := hour
		rawF.Conds = []Cond{{Field: "path", Op: OpPrefix, Values: []string{"/"}}}
		s, err = q.Split(ctx, rawF, "")
		if err != nil {
			t.Fatal(err)
		}
		want("raw", s, "raw", 4, 1, 0, 2, 1, true)
		if *s.Status.S403 != 1 || *s.Status.S404 != 1 {
			t.Fatalf("raw: %+v", s.Status)
		}
		rawF.Conds = []Cond{{Field: "path", Op: OpIs, Values: []string{"/b"}}}
		if s, err = q.Split(ctx, rawF, ""); err != nil || s.Requests != 2 || *s.Status.S404 != 1 || *s.Status.S403 != 0 {
			t.Fatalf("raw /b: %+v, err %v", s, err)
		}

		// beyond the raw retention: classes from the rollups, 403 and 404 unknown
		oldDay := Filter{From: old.Truncate(24 * time.Hour), To: old.Truncate(24 * time.Hour).Add(24 * time.Hour)}
		s, err = q.Split(ctx, oldDay, "")
		if err != nil {
			t.Fatal(err)
		}
		want("old day", s, "rollup", 2, 0, 1, 1, 0, false)

		// day buckets over the whole range (the daily rollups), 403/404 unknown because it starts before the raw retention
		long := Filter{From: now.Add(-200 * 24 * time.Hour), To: now}
		s, err = q.Split(ctx, long, "")
		if err != nil || s.Step != "day" {
			t.Fatalf("long: %+v, err %v", s, err)
		}
		want("long", s, "rollup", 6, 1, 1, 3, 1, false)

		oldRaw := oldDay
		oldRaw.Conds = rawF.Conds
		if _, err := q.Split(ctx, oldRaw, ""); !errors.Is(err, ErrOutsideRawRetention) {
			t.Fatalf("old raw: err %v", err)
		}
		// a forced step (the previous range of a comparison)
		if s, err = q.Split(ctx, hour, "hour"); err != nil || s.Step != "hour" || s.Requests != 4 {
			t.Fatalf("forced hour: %+v, err %v", s, err)
		}
		if _, err := q.Split(ctx, hour, "week"); err == nil {
			t.Fatal("unknown step accepted")
		}
	})
}
