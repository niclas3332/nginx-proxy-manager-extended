package threats

import (
	"context"
	"database/sql"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

var now = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// fixture is an analytics database with a running writer, a config store with scanner blocks and the service.
type fixture struct {
	t    *testing.T
	ctx  context.Context
	db   *analytics.DB
	w    *analytics.Writer
	st   *store.Store
	repo *scanner.Repo
	svc  *Service
}

type blockRepo struct {
	st   *store.Store
	repo *scanner.Repo
}

func (b blockRepo) BlocksIn(ctx context.Context, from, to time.Time, limit int) ([]scanner.Block, bool, error) {
	return b.repo.In(ctx, b.st.DB, from, to, limit)
}

func (b blockRepo) BlocksFor(ctx context.Context, a netip.Addr) ([]scanner.Block, error) {
	return b.repo.For(ctx, b.st.DB, a)
}

type watchList []netip.Addr

func (w *watchList) Watched() []netip.Addr { return *w }

func newFixture(t *testing.T, driver config.DBDriver, dsn string, rawDays int) *fixture {
	t.Helper()
	ctx := context.Background()
	db, err := analytics.Open(ctx, driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	stDSN := dsn // Postgres: the same schema (other table names); SQLite: an own file (one writer per file)
	if driver == config.DriverSQLite {
		stDSN = "file:" + filepath.Join(t.TempDir(), "config.db")
	}
	st, err := store.Open(ctx, driver, stDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	w := analytics.NewWriter(db, metrics.New(), nil)
	wctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { w.Run(wctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	clock := func() time.Time { return now }
	set := analytics.DefaultSettings()
	set.RawRetentionDays = rawDays
	settings := func() analytics.Settings { return set }
	f := &fixture{t: t, ctx: ctx, db: db, w: w, st: st, repo: scanner.NewRepo(st, clock)}
	f.svc = New(Options{Analytics: analytics.NewQuery(db, clock, settings), CS: analytics.NewCSHistory(db, w, nil, clock, nil),
		Blocks: blockRepo{st, f.repo}, Scanner: &watchList{}, Now: clock})
	return f
}

// row queues one request of ip (full address, or a CIDR text for a truncated one).
func (f *fixture) row(at time.Time, ip string, status, block, rule int, path, ua string) {
	r := analytics.Row{Request: analytics.Request{TS: at.UnixMilli(), HostID: "h1", Domain: "a.example", Method: "GET", Path: path,
		Status: status, UA: ua, BlockClass: block, Rule: rule}, IP: ip}
	if p, err := netip.ParsePrefix(ip); err == nil {
		r.IPState = 1
		r.IP = p.String()
	} else {
		r.Request.IP = netip.MustParseAddr(ip)
	}
	f.w.Enqueue(r)
}

// rollup stores the queued rows and builds the rollups.
func (f *fixture) rollup() {
	f.t.Helper()
	if err := f.w.Exec(f.ctx, func(context.Context, *sql.Tx) error { return nil }); err != nil {
		f.t.Fatal(err)
	}
	j := analytics.NewJobs(f.db, f.w, func() time.Time { return now }, nil, nil)
	if err := j.Rollup(f.ctx); err != nil {
		f.t.Fatal(err)
	}
	if err := j.CloseDays(f.ctx); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) block(ip, reason string, created, expires, released time.Time) {
	f.t.Helper()
	a, p, err := scanner.ParseTarget(ip)
	if err != nil {
		f.t.Fatal(err)
	}
	b := scanner.Block{IP: a, Net: p, Reason: reason, CreatedAt: created, CreatedBy: "auto", ExpiresAt: expires, ReleasedAt: released}
	if p.IsValid() {
		b.IP = p.Addr()
	}
	if !released.IsZero() {
		b.ReleasedBy = "expired"
	}
	if err := f.repo.Insert(f.ctx, f.st.DB, &b); err != nil {
		f.t.Fatal(err)
	}
}

// cs stores a CrowdSec history row.
func (f *fixture) cs(id int64, origin, scenario, value string, first, until time.Time) {
	f.t.Helper()
	err := f.w.Exec(f.ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, f.db.Rebind(`INSERT INTO an_cs_decisions (id, lapi_key, lapi, decision_id, origin, origin_class,
	scenario, scope, value, type, country, asn, first_seen, last_seen, until_ms, ended_at, end_reason, applied, skip_reason)
	VALUES (?, 'k', 'http://lapi.test', ?, ?, ?, ?, 'Ip', ?, 'ban', '', 0, ?, ?, ?, 0, '', 1, '')`),
			id, id, origin, analytics.CSOriginClass(origin, scenario), scenario, value, first.UnixMilli(), first.UnixMilli(), until.UnixMilli())
		return err
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

// Rejections per class come from the rollups: a 30-day range beyond a raw retention of 7 days reads the day rollups,
// the address numbers are null, and a blocked condition works on the daily data.
func TestRejectionsFromRollups(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		f := newFixture(t, driver, dsn, 7)
		old := now.Add(-20 * 24 * time.Hour)
		for range 3 {
			f.row(old, "203.0.113.1", 429, analytics.BlockRate, 0, "/", "")
		}
		f.row(old, "203.0.113.2", 444, analytics.BlockScanner, analytics.RuleAttackPaths, "/.env", "")
		f.row(old, "203.0.113.3", 200, 0, 0, "/", "")
		f.row(old, "203.0.113.3", 200, 0, 0, "/", "")
		f.row(now.Add(-2*time.Hour), "203.0.113.4", 302, analytics.BlockCaptcha, 0, "/", "")
		f.rollup()

		s, err := f.svc.Summary(f.ctx, analytics.Filter{}, "30d")
		if err != nil {
			t.Fatal(err)
		}
		c := s.Counts
		if c.Step != "day" || c.Source != "rollup" || c.Requests != 7 || c.Rejected != 5 || c.Blocked["rate"] != 3 ||
			c.Blocked["scanner"] != 1 || c.Blocked["captcha"] != 1 || c.Rules["attack_paths"] != 1 {
			t.Fatalf("counts %+v", c)
		}
		day := old.Truncate(24 * time.Hour).UnixMilli()
		i := slices.IndexFunc(c.Points, func(p analytics.ThreatPoint) bool { return p.T == day })
		if len(c.Points) != 31 || i < 0 || c.Points[i].Blocked["rate"] != 3 || c.Points[i].Requests != 6 {
			t.Fatalf("points %d, day %d: %+v", len(c.Points), i, c.Points)
		}
		if s.Raw || s.KPIs.RejectedAddresses != nil || s.KPIs.DetectionRate != nil || s.Funnel != nil || s.FunnelNote == "" ||
			s.Detection != nil || s.KPIs.Rejected != 5 || s.KPIs.RejectedShare != 5.0/7 {
			t.Fatalf("beyond raw retention %+v", s)
		}
		if len(c.Hosts) != 1 || c.Hosts[0].Key != "h1" || c.Hosts[0].Rejected != 5 || c.Hosts[0].RuleHits != 1 {
			t.Fatalf("hosts %+v", c.Hosts)
		}

		conds, err := analytics.ParseConds([]string{"blocked:is:rate"})
		if err != nil {
			t.Fatal(err)
		}
		s, err = f.svc.Summary(f.ctx, analytics.Filter{Conds: conds}, "30d")
		if err != nil || s.Counts.Source != "rollup" || s.Counts.Requests != 3 || s.Counts.Rejected != 3 || len(s.Counts.Blocked) != 1 {
			t.Fatalf("blocked:is:rate %+v %v", s.Counts, err)
		}
		conds, _ = analytics.ParseConds([]string{"rule:not:none"})
		if s, err = f.svc.Summary(f.ctx, analytics.Filter{Conds: conds}, "30d"); err != nil || s.Counts.Requests != 1 {
			t.Fatalf("rule:not:none %+v %v", s.Counts, err)
		}
	})
}

// Detection, funnel, address list and profiles inside the raw retention.
func TestDetectionFunnelProfile(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		f := newFixture(t, driver, dsn, 30)
		day := 24 * time.Hour
		a, b, c, d := "203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"
		// A: attack path hit, blocked 5 minutes later until 2 days ago, pushed to CrowdSec, came back, blocked again
		hitA := now.Add(-3 * day)
		f.row(hitA, a, 404, 0, analytics.RuleAttackPaths, "/.env", "zgrab/0.x")
		f.block(a, "rule:attack_paths", hitA.Add(5*time.Minute), now.Add(-2*day), now.Add(-2*day))
		f.cs(1, "crowdsec", "npme/scanner", a, hitA.Add(6*time.Minute), now.Add(-2*day))
		f.row(now.Add(-day), a, 444, analytics.BlockScanner, 0, "/", "zgrab/0.x")
		f.block(a, "rule:attack_paths", now.Add(-day+time.Hour), time.Time{}, time.Time{})
		// B: blocked user agent, blocked a minute later; CrowdSec knew it from the community list before
		hitB := now.Add(-2 * day)
		f.row(hitB, b, 404, 0, analytics.RuleUserAgents, "/", "masscan")
		f.block(b, "rule:user_agents", hitB.Add(time.Minute), time.Time{}, time.Time{})
		f.cs(2, "CAPI", "crowdsecurity/http-probing", b, now.Add(-10*day), now.Add(day))
		// C: detected and watched, never blocked; D: a host sweep block without rule rows; E and a range: manual
		f.row(now.Add(-day), c, 404, 0, analytics.RuleNoUserAgent, "/", "")
		f.block(d, "rule:host_sweep", now.Add(-day), time.Time{}, time.Time{})
		f.block("203.0.113.5", "manual", now.Add(-day), time.Time{}, time.Time{})
		f.block("198.51.100.0/24", "rule:attack_paths", now.Add(-day), time.Time{}, time.Time{})
		// F: only a copy of a fleet block another instance made: counted there, not here (a fleet view adds the instances up)
		f.block("203.0.113.6", "fleet:attack_paths", now.Add(-day), time.Time{}, time.Time{})
		// a normal visitor and a truncated address
		f.row(now.Add(-time.Hour), "203.0.113.9", 200, 0, 0, "/", "Mozilla/5.0")
		f.row(now.Add(-time.Hour), "192.0.2.0/24", 404, 0, analytics.RuleAttackPaths, "/.git", "")
		f.rollup()
		*f.svc.o.Scanner.(*watchList) = []netip.Addr{netip.MustParseAddr(c), netip.MustParseAddr("203.0.113.77")}

		s, err := f.svc.Summary(f.ctx, analytics.Filter{}, "7d")
		if err != nil {
			t.Fatal(err)
		}
		k := s.KPIs
		// full addresses A, B, C, the visitor + D (only blocked) = 5; detected A, B, C, D
		if !s.Raw || k.RejectedAddresses == nil || *k.RejectedAddresses != 1 || *k.DetectedAddresses != 4 || *k.DetectionRate != 0.8 ||
			k.WatchedNow != 2 {
			t.Fatalf("kpis %+v %v %v %v", k, deref(k.RejectedAddresses), deref(k.DetectedAddresses), k.DetectionRate)
		}
		want := map[string]int64{"attack_paths": 1, "user_agents": 1, "no_user_agent": 1, "host_sweep": 1}
		if len(s.Detection) != len(want) {
			t.Fatalf("detection %v", s.Detection)
		}
		for r, n := range want {
			if s.Detection[r] != n {
				t.Fatalf("detection %v", s.Detection)
			}
		}
		fn := s.Funnel
		if fn == nil || fn.Detected != 4 || fn.Watched != 1 || fn.Blocked != 3 || fn.Pushed != 1 || fn.Banned != 2 || fn.CameBack != 1 ||
			fn.KnownBefore != 1 || fn.RepeatOffenders != 1 || fn.Sampled || fn.MedianFirstHitToBlockSeconds == nil ||
			*fn.MedianFirstHitToBlockSeconds != 180 {
			t.Fatalf("funnel %+v median %v", fn, deref(fn.MedianFirstHitToBlockSeconds))
		}
		if len(s.UserAgents) == 0 || s.UserAgents[0].Key != "zgrab/0.x" || s.UserAgents[0].Requests != 2 {
			t.Fatalf("user agents %+v", s.UserAgents)
		}

		list, err := f.svc.Addresses(f.ctx, analytics.Filter{}, "7d", 10)
		if err != nil {
			t.Fatal(err)
		}
		var ips []string
		for _, x := range list.Items {
			ips = append(ips, x.IP)
		}
		if !slices.Equal(ips, []string{a, b, c}) || list.Items[0].Rejected != 1 || list.Items[0].RuleHits != 1 || list.Items[0].Requests != 2 {
			t.Fatalf("addresses %+v", list.Items)
		}

		p, err := f.svc.Profile(f.ctx, netip.MustParseAddr(a), "7d")
		if err != nil {
			t.Fatal(err)
		}
		if p.Note != "" || p.Timeline.Requests != 2 || len(p.Blocks) != 2 || p.Blocks[0].Returns != nil || p.Blocks[1].Returns == nil ||
			*p.Blocks[1].Returns != 1 || p.Returns != 1 || len(p.CrowdSec) != 1 || p.CrowdSec[0].OriginClass != "npme" ||
			p.Timeline.FirstSeen != hitA.UnixMilli() {
			t.Fatalf("profile %+v", p)
		}
		var blocked, rules int64
		for _, x := range p.Timeline.Points {
			blocked += x.Blocked["scanner"]
			rules += x.Rules["attack_paths"]
		}
		if blocked != 1 || rules != 1 {
			t.Fatalf("timeline %+v", p.Timeline.Points)
		}
		// an address inside a range block gets the range block
		if p, err := f.svc.Profile(f.ctx, netip.MustParseAddr("198.51.100.7"), "24h"); err != nil || len(p.Blocks) != 1 || p.Blocks[0].Target() != "198.51.100.0/24" {
			t.Fatalf("range profile %+v %v", p, err)
		}
		p, err = f.svc.Profile(f.ctx, netip.MustParseAddr("192.0.2.7"), "24h")
		if err != nil || p.Note != NoteUnavailable || len(p.Blocks) != 0 || len(p.Timeline.Points) != 0 || len(p.CrowdSec) != 0 {
			t.Fatalf("truncated profile %+v %v", p, err)
		}
		if _, err := f.svc.Summary(f.ctx, analytics.Filter{}, "90d"); err == nil {
			t.Fatal("range 90d accepted")
		}
	})
}

func deref[T any](p *T) any {
	if p == nil {
		return nil
	}
	return *p
}
