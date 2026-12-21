package analytics

import (
	"context"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestBrokenEndpointQueries(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
		type opt func(*Row)
		row := func(at time.Time, host, path string, status int, ip string, visitor int64, opts ...opt) {
			r := Row{Request: Request{TS: at.UnixMilli(), HostID: host, Domain: "example.com", Method: "GET", Path: path, Status: status},
				IP: ip, Visitor: visitor}
			for _, o := range opts {
				o(&r)
			}
			w.Enqueue(r)
		}
		bot := func(r *Row) { r.Bot = true }
		own := func(r *Row) { r.Traffic = TrafficOwn }
		blocked := func(r *Row) { r.BlockClass = BlockScanner }
		rule := func(r *Row) { r.Rule = RuleAttackPaths }

		// known good: 30 successes of /a and 3 of /rare last week; /a also has refused and bot successes
		for i := range 30 {
			row(now.Add(-3*24*time.Hour+time.Duration(i)*time.Minute), "h1", "/a", 200, "198.51.100.1", int64(100+i))
		}
		for i := range 3 {
			row(now.Add(-2*24*time.Hour+time.Duration(i)*time.Minute), "h1", "/rare", 304, "198.51.100.2", 7)
		}
		for range 20 {
			row(now.Add(-2*24*time.Hour), "h1", "/b", 200, "198.51.100.3", 8, bot)
			row(now.Add(-2*24*time.Hour), "h1", "/b", 200, "198.51.100.3", 8, own)
			row(now.Add(-2*24*time.Hour), "", "/b", 200, "198.51.100.3", 8)
		}
		// the last hour: /a fails for three visitors (one by address only), with a 5xx
		row(now.Add(-50*time.Minute), "h1", "/a", 404, "203.0.113.1", 1)
		row(now.Add(-40*time.Minute), "h1", "/a", 404, "203.0.113.1", 1)
		row(now.Add(-30*time.Minute), "h1", "/a", 410, "203.0.113.2", 2)
		row(now.Add(-20*time.Minute), "h1", "/a", 404, "203.0.113.3", 0)
		row(now.Add(-10*time.Minute), "h1", "/a", 502, "203.0.113.4", 4)
		// never counted: bot, own, refused, a rule hit and every row of the address that hit a rule
		row(now.Add(-10*time.Minute), "h1", "/a", 404, "203.0.113.5", 5, bot)
		row(now.Add(-10*time.Minute), "h1", "/a", 404, "203.0.113.6", 6, own)
		row(now.Add(-10*time.Minute), "h1", "/a", 404, "203.0.113.7", 7, blocked)
		row(now.Add(-10*time.Minute), "h1", "/.env", 404, "203.0.113.8", 8, rule)
		row(now.Add(-9*time.Minute), "h1", "/a", 404, "203.0.113.8", 8)
		// /c fails and works in the same hour
		row(now.Add(-15*time.Minute), "h2", "/c", 404, "203.0.113.9", 9)
		row(now.Add(-5*time.Minute), "h2", "/c", 200, "203.0.113.9", 9)
		syncWriter(t, w)

		q := NewQuery(d, func() time.Time { return now }, nil)
		good, err := q.KnownGood(ctx, now.Add(-7*24*time.Hour-time.Hour), now.Add(-time.Hour), 3)
		if err != nil {
			t.Fatal(err)
		}
		if len(good) != 2 || good[0].HostID != "h1" || good[0].Successes != 30 || good[1].Successes != 3 ||
			good[0].LastSuccess != now.Add(-3*24*time.Hour+29*time.Minute).UnixMilli() {
			t.Fatalf("known good %+v", good)
		}
		if good, err := q.KnownGood(ctx, now.Add(-7*24*time.Hour), now.Add(-time.Hour), 20); err != nil || len(good) != 1 {
			t.Fatalf("known good with 20 %+v %v", good, err)
		}

		fails, err := q.FailingPaths(ctx, now.Add(-time.Hour), true)
		if err != nil {
			t.Fatal(err)
		}
		byPath := map[string]FailingPath{}
		for _, f := range fails {
			byPath[f.Path] = f
		}
		a := byPath["/a"]
		if len(fails) != 2 || a.HostID != "h1" || a.PathID != good[0].PathID || a.Domain != "example.com" || a.Failures != 5 ||
			a.Visitors != 4 || a.Successes != 0 || a.FirstFailure != now.Add(-50*time.Minute).UnixMilli() ||
			a.LastFailure != now.Add(-10*time.Minute).UnixMilli() || a.Statuses[404] != 3 || a.Statuses[410] != 1 || a.Statuses[502] != 1 {
			t.Fatalf("failing /a %+v (all %+v)", a, fails)
		}
		if c := byPath["/c"]; c.Failures != 1 || c.Successes != 1 || c.LastSuccess != now.Add(-5*time.Minute).UnixMilli() {
			t.Fatalf("failing /c %+v", c)
		}
		fails, err = q.FailingPaths(ctx, now.Add(-time.Hour), false)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fails {
			if f.Path == "/a" && (f.Failures != 4 || f.Visitors != 3 || f.Statuses[502] != 0) {
				t.Fatalf("without 5xx %+v", f)
			}
		}

		act, err := q.PathActivity(ctx, now.Add(-time.Hour), []PathRef{{"h1", "/a"}, {"h2", "/c"}, {"h1", "/c"}, {"h1", "/none"}})
		if err != nil {
			t.Fatal(err)
		}
		if len(act) != 2 {
			t.Fatalf("activity %+v", act)
		}
		for _, x := range act {
			switch x.Path {
			case "/a":
				if x.Requests != 5 || x.Successes != 0 || x.LastSeen != now.Add(-10*time.Minute).UnixMilli() {
					t.Fatalf("activity /a %+v", x)
				}
			case "/c":
				if x.HostID != "h2" || x.Requests != 2 || x.Successes != 1 || x.LastSuccess != now.Add(-5*time.Minute).UnixMilli() {
					t.Fatalf("activity /c %+v", x)
				}
			}
		}
	})
}
