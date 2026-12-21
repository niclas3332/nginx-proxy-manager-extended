package errorlog

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
)

func TestBrokenEndpoints(t *testing.T) {
	ctx := context.Background()
	db, err := analytics.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "analytics.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	w := analytics.NewWriter(db, metrics.New(), nil)
	wctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { w.Run(wctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	sync := func() {
		t.Helper()
		if err := w.Exec(ctx, func(context.Context, *sql.Tx) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	t0 := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	type opt func(*analytics.Row)
	add := func(at time.Time, host, path string, status int, ip string, visitor int64, opts ...opt) {
		r := analytics.Row{Request: analytics.Request{TS: at.UnixMilli(), HostID: host, Domain: "shop.example.test", Method: "GET",
			Path: path, Status: status}, IP: ip, Visitor: visitor}
		for _, o := range opts {
			o(&r)
		}
		w.Enqueue(r)
	}
	// fails adds n failures of path in the minutes before end, spread over the visitors
	fails := func(end time.Time, host, path string, status, n int, visitors []int64, opts ...opt) {
		for i := range n {
			v := visitors[i%len(visitors)]
			add(end.Add(-time.Duration(n-i)*time.Minute), host, path, status, "203.0.113.1"+string(rune('0'+v)), v, opts...)
		}
	}
	for _, p := range []string{"/a", "/b", "/c", "/d", "/e", "/five"} {
		for i := range 30 {
			add(t0.Add(-3*24*time.Hour+time.Duration(i)*time.Minute), "h1", p, 200, "198.51.100.1", int64(100+i))
		}
	}
	for i := range 30 {
		add(t0.Add(-3*24*time.Hour), "hp", "/hp", 200, "198.51.100.1", int64(100+i))
	}
	three, two := []int64{1, 2, 3}, []int64{1, 2}
	fails(t0.Add(-10*time.Minute), "h1", "/a", 404, 6, three)        // broken
	fails(t0.Add(-10*time.Minute), "h1", "/e", 410, 6, three)        // broken, idle later
	fails(t0.Add(-10*time.Minute), "h1", "/b", 404, 6, two)          // 2 visitors
	fails(t0.Add(-20*time.Minute), "h1", "/c", 404, 6, three)        // a success follows
	add(t0.Add(-5*time.Minute), "h1", "/c", 200, "203.0.113.50", 50) //
	fails(t0.Add(-10*time.Minute), "h1", "/never", 404, 6, three)    // never worked
	fails(t0, "h1", "/five", 502, 6, three)                          // 5xx only
	fails(t0.Add(-10*time.Minute), "hp", "/hp", 404, 6, three)       // honeypot host
	fails(t0.Add(-10*time.Minute), "h1", "/d", 404, 2, []int64{4}, func(r *analytics.Row) { r.Bot = true })
	fails(t0.Add(-10*time.Minute), "h1", "/d", 404, 2, []int64{5}, func(r *analytics.Row) { r.Traffic = analytics.TrafficOwn })
	fails(t0.Add(-10*time.Minute), "h1", "/d", 404, 1, []int64{6}, func(r *analytics.Row) { r.BlockClass = analytics.BlockScanner })
	fails(t0.Add(-10*time.Minute), "h1", "/d", 404, 1, []int64{7}, func(r *analytics.Row) { r.Rule = analytics.RuleAttackPaths })
	// an address that hit an attack path: its other requests do not count either
	add(t0.Add(-30*time.Minute), "h1", "/.env", 404, "203.0.113.99", 9, func(r *analytics.Row) { r.Rule = analytics.RuleAttackPaths })
	add(t0.Add(-20*time.Minute), "h1", "/d", 404, "203.0.113.99", 9)
	add(t0.Add(-19*time.Minute), "h1", "/d", 404, "203.0.113.99", 9)
	sync()

	st := openStore(t)
	clk := &fakeClock{t: t0}
	state := hosts.State{Hosts: []hosts.Host{
		{ID: "h1", Name: "shop", Kind: hosts.KindProxy, Enabled: true, Domains: []string{"shop.example.test"}},
		{ID: "hp", Name: "trap", Kind: kindHoneypot, Enabled: true, Domains: []string{"trap.example.test"}},
	}}
	newSvc := func(pub *recPub) *Service {
		s := New(Options{Store: st, Events: pub, Broken: analytics.NewQuery(db, clk.now, nil), Now: clk.now})
		if err := s.Load(ctx); err != nil {
			t.Fatal(err)
		}
		s.SetHosts(state)
		return s
	}
	pub := &recPub{}
	s := newSvc(pub)
	set, _ := s.Settings()
	set.Broken.Include5xx = false
	if _, err := s.UpdateSettings(ctx, authz.Principal{}, "", set, false); err != nil {
		t.Fatal(err)
	}
	paths := func(s *Service) []string {
		var out []string
		for _, e := range s.BrokenEndpoints(nil, "") {
			out = append(out, e.Path)
		}
		return out
	}
	keyOf := func(path string) string { return BrokenEntry{HostID: "h1", Path: path}.key() }

	var run brokenRun
	s.checkBroken(ctx, &run)
	calls, evs := pub.take()
	if len(evs) != 2 || evs[0].Fields["path"] != "/a" || evs[1].Fields["path"] != "/e" || len(calls) != 2 {
		t.Fatalf("first check %v %+v", calls, evs)
	}
	a := evs[0]
	lastGood := t0.Add(-3*24*time.Hour + 29*time.Minute)
	if a.Type != events.EndpointBroken || a.Key != keyOf("/a") || len(a.Key) != len("h1:")+16 || !slices.Equal(a.HostIDs, []string{"h1"}) ||
		a.Fields["status"] != "404" || a.Fields["visitors"] != "3" || a.Fields["last_good_at"] != lastGood.Format(time.RFC3339) ||
		a.Fields["since"] != t0.Add(-16*time.Minute).Format(time.RFC3339) ||
		a.Message != "Was working until 2026-12-18 12:29 UTC, now 404 for 3 visitors: shop.example.test/a" {
		t.Fatalf("event %+v", a)
	}
	if got := s.BrokenEndpoints([]string{"other"}, ""); len(got) != 0 {
		t.Fatalf("other host %v", got)
	}
	if e := s.BrokenEndpoints(nil, "h1")[0]; e.Failures != 6 || e.Statuses["404"] != 6 || e.Domain != "shop.example.test" {
		t.Fatalf("entry %+v", e)
	}

	// the next check: still failing, no second event
	clk.set(t0.Add(10 * time.Minute))
	s.checkBroken(ctx, &run)
	if calls, _ := pub.take(); len(calls) != 0 {
		t.Fatalf("second check %v", calls)
	}

	// a restart keeps the open entries and sends nothing again
	pub2 := &recPub{}
	s2 := newSvc(pub2)
	if got := paths(s2); !slices.Equal(got, []string{"/a", "/e"}) {
		t.Fatalf("after restart %v", got)
	}
	clk.set(t0.Add(20 * time.Minute))
	var run2 brokenRun
	s2.checkBroken(ctx, &run2)
	if calls, _ := pub2.take(); len(calls) != 0 {
		t.Fatalf("check after restart %v", calls)
	}

	// /a answers 200 again → resolved
	add(t0.Add(25*time.Minute), "h1", "/a", 200, "203.0.113.60", 60)
	sync()
	clk.set(t0.Add(30 * time.Minute))
	s2.checkBroken(ctx, &run2)
	if calls, _ := pub2.take(); !slices.Equal(calls, []string{"resolve host.endpoint_broken " + keyOf("/a")}) {
		t.Fatalf("resolve after 200 %v", calls)
	}

	// 5xx count once include_5xx is on
	set.Broken.Include5xx = true
	if _, err := s2.UpdateSettings(ctx, authz.Principal{}, "", set, false); err != nil {
		t.Fatal(err)
	}
	clk.set(t0.Add(40 * time.Minute))
	s2.checkBroken(ctx, &run2)
	if _, evs := pub2.take(); len(evs) != 1 || evs[0].Fields["path"] != "/five" || evs[0].Fields["status"] != "502" {
		t.Fatalf("5xx on %+v", evs)
	}

	// 24 h without requests → resolved
	clk.set(t0.Add(25 * time.Hour))
	s2.checkBroken(ctx, &run2)
	calls, _ = pub2.take()
	slices.Sort(calls)
	want := []string{"resolve host.endpoint_broken " + keyOf("/e"), "resolve host.endpoint_broken " + keyOf("/five")}
	slices.Sort(want)
	if !slices.Equal(calls, want) || len(paths(s2)) != 0 {
		t.Fatalf("idle resolve %v %v", calls, paths(s2))
	}
}
