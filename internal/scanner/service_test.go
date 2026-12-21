package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	npmeconfig "github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

type recPub struct {
	mu     sync.Mutex
	events []events.Event
}

func (p *recPub) Publish(e events.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, e)
}

func (p *recPub) Resolve(string, string) {}

func (p *recPub) take() []events.Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.events
	p.events = nil
	return e
}

func metricValue(t *testing.T, m *metrics.Metrics, series string) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	for line := range strings.SplitSeq(rec.Body.String(), "\n") {
		if v, ok := strings.CutPrefix(line, series+" "); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				t.Fatal(err)
			}
			return f
		}
	}
	return 0
}

// files returns the names in dir.
func files(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	slices.Sort(out)
	return out
}

func hasFiles(t *testing.T, dir string, ip string) bool {
	t.Helper()
	names := files(t, dir)
	for _, n := range nginx.AddrNames(netip.MustParseAddr(ip)) {
		if !slices.Contains(names, n) {
			return false
		}
	}
	return true
}

func noFiles(t *testing.T, dir string, ip string) bool {
	t.Helper()
	names := files(t, dir)
	for _, n := range nginx.AddrNames(netip.MustParseAddr(ip)) {
		if slices.Contains(names, n) {
			return false
		}
	}
	return true
}

func TestScannerService(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	admin := authz.SessionPrincipal("u1", "admin")

	t.Run("blockable", func(t *testing.T) {
		s := New(Options{BlockDir: "/run/npme/blocks", Now: func() time.Time { return t0 }})
		s.SetHosts(hosts.State{Profiles: []hosts.ProxyProfile{
			{ID: "p1", CIDRs: []string{"198.51.100.0/24"}, Enabled: true},
			{ID: "p2", CIDRs: []string{"203.0.113.0/24"}, Enabled: false},
		}})
		if set, _ := s.Settings(); !set.NeverBlockPrivate {
			t.Fatal("never_block_private is off")
		}
		for ip, want := range map[string]bool{
			"127.0.0.1": false, "198.51.100.7": false, "203.0.113.9": true, "192.168.1.5": false, "::ffff:198.51.100.7": false,
		} {
			if got := s.Blockable(netip.MustParseAddr(ip)); got != want {
				t.Errorf("Blockable(%s) = %v, want %v", ip, got, want)
			}
		}
	})

	t.Run("flow", func(t *testing.T) {
		storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
			ctx := context.Background()
			clk := &fakeClock{t: t0}
			pub := &recPub{}
			m := metrics.New()
			al := audit.NewLogger(st, clk.now)
			dir := filepath.Join(t.TempDir(), "blocks")
			s := New(Options{Store: st, Audit: al, Events: pub, Metrics: m, BlockDir: dir, Now: clk.now})
			if err := s.Load(ctx); err != nil {
				t.Fatal(err)
			}
			if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
				t.Fatalf("block dir: %v %v", fi, err)
			}
			s.SetHosts(hosts.State{
				Hosts:    []hosts.Host{{ID: "h1", Name: "shop.example.test", Kind: hosts.KindProxy, Enabled: true}},
				Profiles: []hosts.ProxyProfile{{ID: "p1", CIDRs: []string{"198.51.100.0/24"}, Enabled: true}},
			})
			req := func(ip, path string, status int) {
				s.Observe(&analytics.Request{TS: clk.now().UnixMilli(), HostID: "h1", Path: path, Status: status, IP: netip.MustParseAddr(ip)})
			}
			hits := func(ip string, n int) {
				for range n {
					req(ip, "/.env", 404)
				}
			}
			active := func() []Block {
				t.Helper()
				l, err := s.ListBlocks(ctx, BlockFilter{State: "active"})
				if err != nil {
					t.Fatal(err)
				}
				return l
			}
			activeFor := func(ip string) []Block {
				t.Helper()
				var out []Block
				for _, b := range active() {
					if b.IP == netip.MustParseAddr(ip) {
						out = append(out, b)
					}
				}
				return out
			}

			// Five 404s on /.env → one auto block for 24 h.
			hits("203.0.113.9", 5)
			s.processQueue(ctx)
			l := active()
			if len(l) != 1 {
				t.Fatalf("active blocks = %+v", l)
			}
			b := l[0]
			if b.IP != netip.MustParseAddr("203.0.113.9") || b.Reason != "rule:attack_paths" || b.CreatedBy != "auto" || !b.ExpiresAt.Equal(t0.Add(24*time.Hour)) ||
				!slices.Equal(b.Patterns, []string{"/.env*"}) || !slices.Equal(b.HostIDs, []string{"h1"}) || b.Hits != 5 || !b.Active(clk.now()) {
				t.Fatalf("auto block = %+v", b)
			}
			if !hasFiles(t, dir, "203.0.113.9") || !slices.Contains(files(t, dir), "::ffff:203.0.113.9") {
				t.Fatalf("files = %v", files(t, dir))
			}
			req("203.0.113.9", "/.env", 444)
			s.processQueue(ctx)
			if n := len(active()); n != 1 {
				t.Fatalf("after 444: %d active blocks", n)
			}
			if v := metricValue(t, m, "npme_scanner_blocked_requests_total"); v != 1 {
				t.Fatalf("blocked requests = %v", v)
			}
			if v := metricValue(t, m, `npme_scanner_blocks_total{reason="auto"}`); v != 1 {
				t.Fatalf("auto blocks metric = %v", v)
			}

			// No hits: wrong status or no pattern; never-blocked addresses.
			for range 5 {
				req("203.0.113.30", "/.env", 200)
				req("203.0.113.30", "/index.html", 404)
			}
			hits("10.0.0.5", 5)
			hits("198.51.100.7", 5)
			s.processQueue(ctx)
			if n := len(active()); n != 1 {
				t.Fatalf("after non-hits: %d active blocks", n)
			}

			// Aggregate: three auto blocks within 20 minutes, published after 60 minutes.
			clk.set(t0.Add(5 * time.Minute))
			hits("203.0.113.21", 5)
			s.processQueue(ctx)
			clk.set(t0.Add(15 * time.Minute))
			hits("203.0.113.22", 5)
			s.processQueue(ctx)
			clk.set(t0.Add(20 * time.Minute))
			s.flushAggregate(ctx)
			if ev := pub.take(); len(ev) != 0 {
				t.Fatalf("events before the period end: %+v", ev)
			}
			clk.set(t0.Add(60 * time.Minute))
			s.flushAggregate(ctx)
			ev := pub.take()
			if len(ev) != 1 {
				t.Fatalf("events = %+v", ev)
			}
			e := ev[0]
			if e.Type != events.ScannerBlocked || e.Fields["count"] != "3" || !slices.Equal(e.HostIDs, []string{"h1"}) ||
				e.Key != "scanner:"+strconv.FormatInt(t0.Unix(), 10) || e.Fields["active_blocks"] != "3" {
				t.Fatalf("event = %+v", e)
			}
			all := e.Title + e.Message
			for _, v := range e.Fields {
				all += v
			}
			if strings.Contains(all, "203.0.113.") {
				t.Fatalf("event has an address: %+v", e)
			}

			// Expiry, then escalation.
			clk.set(t0.Add(24*time.Hour + time.Minute))
			s.sweep(ctx)
			got, err := s.repo.Get(ctx, st.DB, b.ID)
			if err != nil || got.ReleasedBy != "expired" || got.ReleasedAt.IsZero() || got.Active(clk.now()) {
				t.Fatalf("expired block = %+v %v", got, err)
			}
			if !noFiles(t, dir, "203.0.113.9") || len(activeFor("203.0.113.9")) != 0 {
				t.Fatalf("after expiry: files %v", files(t, dir))
			}
			hits("203.0.113.9", 5)
			s.processQueue(ctx)
			l = activeFor("203.0.113.9")
			if len(l) != 1 || !l[0].ExpiresAt.Equal(clk.now().Add(48*time.Hour)) || l[0].ID == b.ID {
				t.Fatalf("escalated block = %+v", l)
			}

			// Manual blocks.
			mb, replaced, err := s.Block(ctx, admin, "192.0.2.1", BlockInput{IP: "203.0.113.10", DurationMinutes: 60, Note: "test"}, false)
			if err != nil || replaced || mb.Reason != "manual" || mb.CreatedBy != "admin" || !mb.ExpiresAt.Equal(clk.now().Add(time.Hour)) || !hasFiles(t, dir, "203.0.113.10") {
				t.Fatalf("manual block = %+v %v %v", mb, replaced, err)
			}
			for _, ip := range []string{"127.0.0.1", "198.51.100.7"} {
				if _, _, err := s.Block(ctx, admin, "192.0.2.1", BlockInput{IP: ip}, false); !errors.Is(err, ErrNotBlockable) {
					t.Fatalf("Block(%s) = %v", ip, err)
				}
			}
			var ve *hosts.ValidationError
			if _, _, err := s.Block(ctx, admin, "192.0.2.1", BlockInput{IP: "nope"}, false); !errors.As(err, &ve) || ve.Field != "ip" {
				t.Fatalf("Block(nope) = %v", err)
			}
			if _, _, err := s.Block(ctx, admin, "192.0.2.1", BlockInput{IP: "203.0.113.11", DurationMinutes: 525601}, false); !errors.As(err, &ve) {
				t.Fatalf("Block(too long) = %v", err)
			}
			if _, _, err := s.Block(ctx, admin, "192.0.2.1", BlockInput{IP: "203.0.113.11"}, true); err != nil || !noFiles(t, dir, "203.0.113.11") || len(activeFor("203.0.113.11")) != 0 {
				t.Fatalf("dry run block: %v", err)
			}
			rb, replaced, err := s.Block(ctx, admin, "192.0.2.1", BlockInput{IP: "203.0.113.10", DurationMinutes: 0, Note: "forever"}, false)
			if err != nil || !replaced || rb.ID != mb.ID || !rb.ExpiresAt.IsZero() || rb.Note != "forever" {
				t.Fatalf("replace = %+v %v %v", rb, replaced, err)
			}
			if _, err := s.Unblock(ctx, admin, "192.0.2.1", mb.ID, true); err != nil || !hasFiles(t, dir, "203.0.113.10") || len(activeFor("203.0.113.10")) != 1 {
				t.Fatalf("dry run unblock: %v", err)
			}
			ub, err := s.Unblock(ctx, admin, "192.0.2.1", mb.ID, false)
			if err != nil || ub.ReleasedBy != "admin" || ub.ReleasedAt.IsZero() || !noFiles(t, dir, "203.0.113.10") {
				t.Fatalf("unblock = %+v %v", ub, err)
			}
			if _, err := s.Unblock(ctx, admin, "192.0.2.1", mb.ID, false); !errors.Is(err, hosts.ErrNotFound) {
				t.Fatalf("second unblock = %v", err)
			}
			entries, err := al.Find(ctx, audit.ListOptions{Limit: 10, ActionPrefix: "scanner."})
			if err != nil {
				t.Fatal(err)
			}
			var actions []string
			for _, en := range entries {
				actions = append(actions, en.Action)
			}
			if !slices.Equal(actions, []string{"scanner.ip_unblocked", "scanner.ip_blocked", "scanner.ip_blocked"}) {
				t.Fatalf("audit actions = %v", actions)
			}

			// Run publishes the open period (the escalated block) before it returns.
			pub.take()
			rctx, cancel := context.WithCancel(ctx)
			cancel()
			s.Run(rctx)
			if ev := pub.take(); len(ev) != 1 || ev[0].Fields["count"] != "1" {
				t.Fatalf("events at shutdown = %+v", ev)
			}
		})
	})

	t.Run("wider allow set releases blocks", func(t *testing.T) {
		storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
			ctx := context.Background()
			now := func() time.Time { return t0 }
			dir := filepath.Join(t.TempDir(), "blocks")
			s := New(Options{Store: st, BlockDir: dir, Now: now})
			if err := s.Load(ctx); err != nil {
				t.Fatal(err)
			}
			b1, _, err := s.Block(ctx, admin, "192.0.2.1", BlockInput{IP: "203.0.113.40"}, false)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := s.Block(ctx, admin, "192.0.2.1", BlockInput{IP: "203.0.113.41"}, false); err != nil {
				t.Fatal(err)
			}
			recheck := func() {
				t.Helper()
				select {
				case <-s.recheck:
				default:
					t.Fatal("no recheck signal")
				}
				s.releaseAllowed(ctx)
			}

			// An allow_cidrs entry releases the block inside it (and tells CrowdSec through the hook).
			nudged := 0
			s.SetOnSettingsSaved(func() { nudged++ })
			set := DefaultSettings()
			set.AllowCIDRs = []string{"203.0.113.40"}
			if _, err := s.UpdateSettings(ctx, admin, "192.0.2.1", set, false); err != nil {
				t.Fatal(err)
			}
			recheck()
			if nudged != 1 {
				t.Fatalf("settings hook called %d times", nudged)
			}
			got, err := s.repo.Get(ctx, st.DB, b1.ID)
			if err != nil || got.ReleasedBy != "allow_list" || got.ReleasedAt.IsZero() || !noFiles(t, dir, "203.0.113.40") ||
				!hasFiles(t, dir, "203.0.113.41") || s.ActiveCount() != 1 {
				t.Fatalf("after allow_cidrs: %+v %v, files %v", got, err, files(t, dir))
			}

			// A proxy profile added through SetHosts releases the other one.
			s.SetHosts(hosts.State{Profiles: []hosts.ProxyProfile{{ID: "p1", CIDRs: []string{"203.0.113.41/32"}, Enabled: true}}})
			recheck()
			if !noFiles(t, dir, "203.0.113.41") || s.ActiveCount() != 0 {
				t.Fatalf("after proxy profile: %d active, files %v", s.ActiveCount(), files(t, dir))
			}

			// Load releases an active row inside the stored allow set.
			b3 := &Block{IP: netip.MustParseAddr("203.0.113.40"), Reason: "manual", CreatedAt: t0, CreatedBy: "admin"}
			if err := s.repo.Insert(ctx, st.DB, b3); err != nil {
				t.Fatal(err)
			}
			s2 := New(Options{Store: st, BlockDir: dir, Now: now})
			if err := s2.Load(ctx); err != nil {
				t.Fatal(err)
			}
			if got, err := s.repo.Get(ctx, st.DB, b3.ID); err != nil || got.ReleasedBy != "allow_list" || s2.ActiveCount() != 0 {
				t.Fatalf("after Load: %+v %v, %d active", got, err, s2.ActiveCount())
			}
		})
	})

	t.Run("restart", func(t *testing.T) {
		storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
			ctx := context.Background()
			now := func() time.Time { return t0 }
			dir := t.TempDir()
			repo := NewRepo(st, now)

			// 1000 active rows: 250 IPv4 addresses (two files each) and 750 IPv6 addresses.
			want := []string{"README"}
			tx, err := st.DB.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			for i := range 1000 {
				var ip netip.Addr
				if i < 250 {
					ip = netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)})
				} else {
					ip = netip.MustParseAddr("2001:db8::" + strconv.FormatInt(int64(i), 16))
				}
				want = append(want, nginx.AddrNames(ip)...)
				b := &Block{IP: ip, Reason: "auto", CreatedAt: t0.Add(-time.Hour), CreatedBy: "auto", ExpiresAt: t0.Add(time.Hour)}
				if err := repo.Insert(ctx, tx, b); err != nil {
					t.Fatal(err)
				}
			}
			expired := &Block{IP: netip.MustParseAddr("192.0.2.88"), Reason: "auto", CreatedAt: t0.Add(-2 * time.Hour), CreatedBy: "auto", ExpiresAt: t0.Add(-time.Minute)}
			if err := repo.Insert(ctx, tx, expired); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			for _, n := range []string{"192.0.2.77", "README", "192.0.2.88"} {
				if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			s := New(Options{Store: st, BlockDir: dir, Now: now})
			if err := s.Load(ctx); err != nil {
				t.Fatal(err)
			}
			slices.Sort(want)
			if got := files(t, dir); !slices.Equal(got, want) {
				t.Fatalf("files: got %d names, want %d", len(got), len(want))
			}
			if n := s.ActiveCount(); n != 1000 {
				t.Fatalf("ActiveCount = %d", n)
			}
			got, err := repo.Get(ctx, st.DB, expired.ID)
			if err != nil || got.ReleasedBy != "expired" {
				t.Fatalf("expired row = %+v %v", got, err)
			}
		})
	})
}

// newLoaded returns a loaded service on st with the block directory in a temp folder.
func newLoaded(t *testing.T, st *store.Store, al *audit.Logger, now func() time.Time) *Service {
	t.Helper()
	s := New(Options{Store: st, Audit: al, BlockDir: filepath.Join(t.TempDir(), "blocks"), Now: now})
	if err := s.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAddAllowReleasesBlock(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	admin := authz.SessionPrincipal("u1", "admin")
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		now := func() time.Time { return t0 }
		al := audit.NewLogger(st, now)
		s := newLoaded(t, st, al, now)
		ip := netip.MustParseAddr("203.0.113.9")
		for range 5 {
			s.Observe(&analytics.Request{TS: t0.UnixMilli(), Path: "/.env", Status: 404, IP: ip})
		}
		s.processQueue(ctx)
		l, err := s.ListBlocks(ctx, BlockFilter{State: "active"})
		if err != nil || len(l) != 1 || l[0].Reason != "rule:attack_paths" {
			t.Fatalf("auto block = %+v %v", l, err)
		}
		cidr, added, err := s.AddAllow(ctx, admin, "192.0.2.1", "203.0.113.9", false)
		if err != nil || !added || cidr != "203.0.113.9/32" {
			t.Fatalf("AddAllow = %q %v %v", cidr, added, err)
		}
		// Run's recheck finds nothing left to release
		select {
		case <-s.recheck:
			s.releaseAllowed(ctx)
		default:
		}
		got, err := s.repo.Get(ctx, st.DB, l[0].ID)
		if err != nil || got.ReleasedBy != releasedByAllowList || s.ActiveCount() != 0 || s.Blockable(ip) {
			t.Fatalf("after AddAllow: %+v %v, %d active, blockable %v", got, err, s.ActiveCount(), s.Blockable(ip))
		}
		if set, _ := s.Settings(); !slices.Equal(set.AllowCIDRs, []string{"203.0.113.9/32"}) {
			t.Fatalf("allow_cidrs = %v", set.AllowCIDRs)
		}
		if _, added, err := s.AddAllow(ctx, admin, "192.0.2.1", "203.0.113.9/32", false); err != nil || added {
			t.Fatalf("second AddAllow = %v %v", added, err)
		}
		entries, err := al.Find(ctx, audit.ListOptions{Limit: 10, ActionPrefix: "scanner.allow"})
		if err != nil || len(entries) != 1 || entries[0].Action != "scanner.allow_added" {
			t.Fatalf("audit = %+v %v", entries, err)
		}
		if err := s.RemoveAllow(ctx, admin, "192.0.2.1", "203.0.113.9", false); err != nil || !s.Blockable(ip) {
			t.Fatalf("RemoveAllow = %v, blockable %v", err, s.Blockable(ip))
		}
		if err := s.RemoveAllow(ctx, admin, "192.0.2.1", "203.0.113.9", false); !errors.Is(err, hosts.ErrNotFound) {
			t.Fatalf("second RemoveAllow = %v", err)
		}
	})
}

func TestAllowCap(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	admin := authz.SessionPrincipal("u1", "admin")
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		s := newLoaded(t, st, nil, func() time.Time { return t0 })
		set := DefaultSettings()
		for i := range 100 {
			set.AllowCIDRs = append(set.AllowCIDRs, "198.51.100."+strconv.Itoa(i))
		}
		if _, err := s.UpdateSettings(ctx, admin, "192.0.2.1", set, false); err != nil {
			t.Fatal(err)
		}
		var ve *hosts.ValidationError
		if _, _, err := s.AddAllow(ctx, admin, "192.0.2.1", "203.0.113.9", false); !errors.As(err, &ve) || ve.Field != "allow_cidrs" {
			t.Fatalf("101st entry = %v", err)
		}
		if _, added, err := s.AddAllow(ctx, admin, "192.0.2.1", "198.51.100.5", false); err != nil || added {
			t.Fatalf("existing entry at the cap = %v %v", added, err)
		}
	})
}

func TestSharedAllowUnion(t *testing.T) {
	s := New(Options{BlockDir: "/run/npme/blocks"})
	ip := netip.MustParseAddr("198.51.100.7")
	if !s.Blockable(ip) {
		t.Fatal("blocked before the shared list")
	}
	s.SetSharedAllow([]string{"198.51.100.0/24"})
	if s.Blockable(ip) || !slices.Equal(s.SharedAllow(), []string{"198.51.100.0/24"}) {
		t.Fatal("shared entry not in the never-block set")
	}
	s.SetSharedAllow(nil)
	if !s.Blockable(ip) {
		t.Fatal("shared entry still in the never-block set")
	}
	// a local entry of the same CIDR stays effective when the shared one goes
	c := s.cfg.Load()
	set := c.set
	set.AllowCIDRs = []string{"198.51.100.0/24"}
	s.cfg.Store(buildConfig(set, false, hosts.State{}, nil))
	s.SetSharedAllow([]string{"198.51.100.0/24"})
	s.SetSharedAllow(nil)
	if s.Blockable(ip) {
		t.Fatal("local entry lost with the shared one")
	}
}

func TestForget(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	admin := authz.SessionPrincipal("u1", "admin")
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		s := newLoaded(t, st, nil, func() time.Time { return t0 })
		ip := netip.MustParseAddr("203.0.113.20")
		s.Observe(&analytics.Request{TS: t0.UnixMilli(), Path: "/.env", Status: 404, IP: ip})
		has := func() bool {
			st, err := s.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			return slices.ContainsFunc(st.Suspects, func(x Suspect) bool { return x.IP == ip })
		}
		if !has() {
			t.Fatal("address not watched")
		}
		if ok, err := s.Forget(ctx, admin, "192.0.2.1", ip, true); err != nil || !ok || !has() {
			t.Fatalf("dry run forget = %v %v", ok, err)
		}
		if ok, err := s.Forget(ctx, admin, "192.0.2.1", ip, false); err != nil || !ok || has() {
			t.Fatalf("forget = %v %v", ok, err)
		}
		if ok, err := s.Forget(ctx, admin, "192.0.2.1", ip, false); err != nil || ok {
			t.Fatalf("second forget = %v %v", ok, err)
		}
	})
}

// activeBlocks lists the active blocks of s.
func activeBlocks(t *testing.T, s *Service) []Block {
	t.Helper()
	l, err := s.ListBlocks(context.Background(), BlockFilter{State: "active"})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestDefaultServerHit(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		s := newLoaded(t, st, nil, func() time.Time { return t0 })
		req := func(ip, path string, status int) {
			s.Observe(&analytics.Request{TS: t0.UnixMilli(), Path: path, Status: status, UA: "curl/8", IP: netip.MustParseAddr(ip)})
		}
		for range 5 {
			req("203.0.113.50", "/", 421)                               // the HTTPS default server: never counts
			req("203.0.113.51", "/.well-known/acme-challenge/abc", 404) // ACME: never counts
		}
		s.processQueue(ctx)
		if l := activeBlocks(t, s); len(l) != 0 {
			t.Fatalf("421 or ACME blocked: %+v", l)
		}
		for range 5 {
			req("203.0.113.52", "/", 404)
		}
		s.processQueue(ctx)
		l := activeBlocks(t, s)
		if len(l) != 1 || l[0].IP != netip.MustParseAddr("203.0.113.52") || l[0].Reason != "rule:default_server" {
			t.Fatalf("default server block = %+v", l)
		}
	})
}

func TestNoUserAgentOff(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		s := newLoaded(t, st, nil, func() time.Time { return t0 })
		if set, _ := s.Settings(); set.NoUserAgent.Enabled {
			t.Fatal("no_user_agent is on by default")
		}
		for range 10 {
			s.Observe(&analytics.Request{TS: t0.UnixMilli(), HostID: "h1", Path: "/", Status: 200, IP: netip.MustParseAddr("203.0.113.60")})
		}
		s.processQueue(ctx)
		st2, err := s.Status(ctx)
		if err != nil || st2.TrackedIPs != 0 || len(activeBlocks(t, s)) != 0 {
			t.Fatalf("no user agent scored while off: %+v %v", st2, err)
		}
	})
}

func TestUABanAtOnce(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	admin := authz.SessionPrincipal("u1", "admin")
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		s := newLoaded(t, st, nil, func() time.Time { return t0 })
		set := DefaultSettings()
		set.UserAgents.BuiltinBan = []string{"l9scan"}
		if _, err := s.UpdateSettings(ctx, admin, "192.0.2.1", set, false); err != nil {
			t.Fatal(err)
		}
		s.Observe(&analytics.Request{TS: t0.UnixMilli(), HostID: "h1", Path: "/", Status: 444, Blocked: "ua", UAHit: "l9scan",
			IP: netip.MustParseAddr("203.0.113.70")})
		s.processQueue(ctx)
		l := activeBlocks(t, s)
		if len(l) != 1 || l[0].IP != netip.MustParseAddr("203.0.113.70") || l[0].Reason != "rule:user_agents" {
			t.Fatalf("UA ban = %+v", l)
		}
	})
}

func TestEscalationCountsRuleBlocks(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		s := newLoaded(t, st, nil, func() time.Time { return t0 })
		ip := netip.MustParseAddr("203.0.113.80")
		earlier := &Block{IP: ip, Reason: "rule:host_sweep", CreatedAt: t0.Add(-48 * time.Hour), CreatedBy: "auto",
			ExpiresAt: t0.Add(-24 * time.Hour), ReleasedAt: t0.Add(-24 * time.Hour), ReleasedBy: "expired"}
		if err := s.repo.Insert(ctx, st.DB, earlier); err != nil {
			t.Fatal(err)
		}
		for range 5 {
			s.Observe(&analytics.Request{TS: t0.UnixMilli(), HostID: "h1", Path: "/.env", Status: 404, UA: "x", IP: ip})
		}
		s.processQueue(ctx)
		l := activeBlocks(t, s)
		if len(l) != 1 || l[0].Reason != "rule:attack_paths" || !l[0].ExpiresAt.Equal(t0.Add(48*time.Hour)) {
			t.Fatalf("escalated block = %+v", l)
		}
	})
}

func TestUpdateRefusedWithFleetRules(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	admin := authz.SessionPrincipal("u1", "admin")
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		s := newLoaded(t, st, nil, func() time.Time { return t0 })
		r := DefaultSettings().Rules()
		s.SetFleetRules(&r)
		set := DefaultSettings()
		set.Threshold = 7
		if _, err := s.UpdateSettings(ctx, admin, "192.0.2.1", set, false); !errors.Is(err, ErrFleetManaged) {
			t.Fatalf("threshold change with fleet rules = %v", err)
		}
		set = DefaultSettings()
		set.AllowCIDRs = []string{"198.51.100.0/24"}
		if _, err := s.UpdateSettings(ctx, admin, "192.0.2.1", set, false); err != nil {
			t.Fatalf("allow_cidrs change with fleet rules = %v", err)
		}
	})
}

func TestHostSweepBlocks(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	admin := authz.SessionPrincipal("u1", "admin")
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		s := newLoaded(t, st, nil, func() time.Time { return t0 })
		var hl []hosts.Host
		for i := range 8 {
			hl = append(hl, hosts.Host{ID: "h" + strconv.Itoa(i), Kind: hosts.KindProxy, Domains: []string{"h" + strconv.Itoa(i) + ".example.com"}})
		}
		s.SetHosts(hosts.State{Hosts: hl})
		set := DefaultSettings()
		set.AllowCIDRs = []string{"198.51.100.0/24"}
		if _, err := s.UpdateSettings(ctx, admin, "192.0.2.1", set, false); err != nil {
			t.Fatal(err)
		}
		for _, ip := range []string{"203.0.113.90", "198.51.100.7"} {
			for i := range 8 {
				s.Observe(&analytics.Request{TS: t0.UnixMilli(), HostID: "h" + strconv.Itoa(i), Domain: "h" + strconv.Itoa(i) + ".example.com",
					Path: "/", Status: 200, UA: "x", IP: netip.MustParseAddr(ip)})
			}
		}
		s.mu.Lock()
		allowTracked := s.sw.m[netip.MustParseAddr("198.51.100.7")] != nil
		s.mu.Unlock()
		if allowTracked {
			t.Fatal("allow-listed address tracked")
		}
		s.processQueue(ctx)
		l := activeBlocks(t, s)
		if len(l) != 1 || l[0].IP != netip.MustParseAddr("203.0.113.90") || l[0].Reason != "rule:host_sweep" || len(l[0].Patterns) != 5 {
			t.Fatalf("host sweep block = %+v", l)
		}
	})
}

func TestFleetSweepUnion(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		s := newLoaded(t, st, nil, func() time.Time { return t0 })
		report := func(from int) []SweepReport {
			r := SweepReport{IP: "203.0.113.91"}
			for i := from; i < from+4; i++ {
				r.Hosts = append(r.Hosts, SweepHost{Name: "h" + strconv.Itoa(i) + ".example.com", AgeMS: 30000})
			}
			return []SweepReport{r, {IP: "192.168.1.5", Hosts: r.Hosts}}
		}
		s.ObserveFleetSweep(report(0), t0)
		s.ObserveFleetSweep(report(4), t0)
		sus := <-s.queue
		if sus.IP != netip.MustParseAddr("203.0.113.91") || sus.Rule != RuleHostSweep || !sus.Fleet {
			t.Fatalf("fleet suspect = %+v", sus)
		}
		if n := len(s.queue); n != 0 {
			t.Fatalf("%d more suspects queued (the private address)", n)
		}
		s.autoBlock(ctx, sus) // no fleet blocker: blocked here
		if l := activeBlocks(t, s); len(l) != 1 || l[0].Reason != "rule:host_sweep" {
			t.Fatalf("fleet sweep block = %+v", l)
		}
	})
}

func TestDefaultServerACMECleaned(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	s := sweepService(func() time.Time { return t0 }, hosts.State{})
	for _, p := range []string{"/.well-known/acme-challenge/../x", "/.well-known/acme-challenge/%2e%2e/x"} {
		s.Observe(&analytics.Request{TS: t0.UnixMilli(), Path: p, Status: 404, UA: "x", IP: netip.MustParseAddr("203.0.113.92")})
	}
	if v := s.EffectiveSettings(); !v.DefaultServer.Enabled {
		t.Fatal("default_server off")
	}
	s.mu.Lock()
	n := s.stats.sum(RuleDefaultServer, t0)
	s.mu.Unlock()
	if n != 2 {
		t.Fatalf("ACME path with .. skipped the default server hit: %d hits", n)
	}
}

// The scanner observer marks a request row with the rule of its hits before the analytics writer stores it: an
// attack-path request is stored with rule 1 (attack_paths); a request without a hit and a hit from a never-blocked
// address get none.
func TestObserveStoresRowRule(t *testing.T) {
	t0 := time.Now().UTC()
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		s := newLoaded(t, st, nil, func() time.Time { return t0 })
		adb, err := analytics.Open(ctx, npmeconfig.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "analytics.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = adb.Close() })
		w := analytics.NewWriter(adb, metrics.New(), nil)
		wctx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { w.Run(wctx); close(done) }()
		p := analytics.NewPipeline(w, nil, metrics.New(), nil, nil, nil)
		p.SetRequestObservers(s)
		for _, l := range []analytics.Line{
			{URI: "/.env", Status: "404", RemoteAddr: "203.0.113.91", UA: "x"},
			{URI: "/", Status: "200", RemoteAddr: "203.0.113.92", UA: "x"},
			{URI: "/.env", Status: "404", RemoteAddr: "127.0.0.1", UA: "x"},
		} {
			l.Msec, l.HostID, l.Host, l.Method = strconv.FormatInt(t0.Unix(), 10), "h1", "a.example.com", "GET"
			b, err := json.Marshal(l)
			if err != nil {
				t.Fatal(err)
			}
			p.Handle(append([]byte("<190>Dec 21 12:00:00 npme: "), b...))
		}
		stop()
		<-done // the writer stores every queued row before Run returns
		rules := map[string]int{}
		rs, err := adb.R.QueryContext(ctx, "SELECT ip, rule FROM an_requests")
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		for rs.Next() {
			var ip string
			var rule int
			if err := rs.Scan(&ip, &rule); err != nil {
				t.Fatal(err)
			}
			rules[ip] = rule
		}
		if len(rules) != 3 || rules["203.0.113.91"] != analytics.RuleAttackPaths || rules["203.0.113.92"] != analytics.RuleNone ||
			rules["127.0.0.1"] != analytics.RuleNone {
			t.Fatalf("stored rules %v", rules)
		}
	})
}
