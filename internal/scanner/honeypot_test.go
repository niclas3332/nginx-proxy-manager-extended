package scanner

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// scenarioRec records the CrowdSec scenarios of pushed blocks.
type scenarioRec struct {
	mu        sync.Mutex
	scenarios []string
}

func (p *scenarioRec) PushBlock(netip.Prefix, time.Time, []string) { p.add(ScenarioScanner) }
func (p *scenarioRec) PushBlockScenario(_ netip.Prefix, _ time.Time, _ []string, sc string) {
	p.add(sc)
}
func (p *scenarioRec) add(sc string) {
	p.mu.Lock()
	p.scenarios = append(p.scenarios, sc)
	p.mu.Unlock()
}
func (p *scenarioRec) list() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.scenarios...)
}

// syncBuf is a log buffer for concurrent writers.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) { b.mu.Lock(); defer b.mu.Unlock(); return b.b.Write(p) }
func (b *syncBuf) String() string              { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

func honeypotState(ban string) hosts.State {
	return hosts.State{Hosts: []hosts.Host{
		{ID: "pot", Name: "trap", Kind: hosts.KindHoneypot, Enabled: true, Domains: []string{"trap.example.com", "www.trap.example.com"},
			Network: hosts.NetworkPolicy{Mode: "everyone"}, Honeypot: &hosts.HoneypotConfig{Response: hosts.HoneypotClose, Ban: ban}},
		{ID: "web", Name: "web", Kind: hosts.KindProxy, Enabled: true, Domains: []string{"web.example.com"},
			Proxy: &hosts.ProxyConfig{Scheme: "http", Host: "app", Port: 80}, Network: hosts.NetworkPolicy{Mode: "everyone"}},
	}}
}

// TestHoneypot: one request to a honeypot host blocks the address at once (threshold irrelevant) with reason
// honeypot:<first domain>, the fleet report and the CrowdSec scenario npme/honeypot; the next request (444 of the
// marker check) blocks nothing again; ban forever has no end; an ACME challenge counts nothing; an address of the
// never-block set is never blocked (one log line and would_ban 1 for two requests); with the rule turned off the hit is
// counted and nothing is blocked.
func TestHoneypot(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
		clk := &fakeClock{t: t0}
		push := &scenarioRec{}
		logs := &syncBuf{}
		dir := filepath.Join(t.TempDir(), "blocks")
		s := New(Options{Store: st, BlockDir: dir, Alerts: push, Now: clk.now, Log: slog.New(slog.NewTextHandler(logs, nil))})
		if err := s.Load(ctx); err != nil {
			t.Fatal(err)
		}
		set := DefaultSettings()
		set.Threshold, set.AllowCIDRs = 1000, []string{"198.51.100.0/24"}
		admin := authz.SessionPrincipal("u1", "admin")
		if _, err := s.UpdateSettings(ctx, admin, "192.0.2.1", set, false); err != nil {
			t.Fatal(err)
		}
		var reports []BlockReport
		s.SetOnAutoBlock(func(r BlockReport) { reports = append(reports, r) })
		s.SetHosts(honeypotState(hosts.HoneypotBanRule))
		req := func(ip, path string, status int, blocked string) *analytics.Request {
			r := &analytics.Request{TS: clk.now().UnixMilli(), HostID: "pot", Path: path, Status: status, Blocked: blocked,
				UA: "curl", IP: netip.MustParseAddr(ip)}
			s.Observe(r)
			s.processQueue(ctx)
			return r
		}
		active := func(ip string) []Block {
			t.Helper()
			l, err := s.ListBlocks(ctx, BlockFilter{State: "active", IP: ip})
			if err != nil {
				t.Fatal(err)
			}
			return l
		}

		// one request blocks at once
		if r := req("203.0.113.5", "/", 444, ""); r.Rule != analytics.RuleHoneypot {
			t.Fatalf("row rule %d, want honeypot", r.Rule)
		}
		b := active("203.0.113.5")
		if len(b) != 1 || b[0].Reason != "honeypot:trap.example.com" || !b[0].ExpiresAt.Equal(t0.Add(1440*time.Minute)) ||
			!hasFiles(t, dir, "203.0.113.5") {
			t.Fatalf("honeypot block %+v", b)
		}
		if len(reports) != 1 || reports[0].Rule != "honeypot:trap.example.com" || reports[0].Forever ||
			reports[0].ExpiresInMS != (1440*time.Minute).Milliseconds() {
			t.Fatalf("reports %+v", reports)
		}
		if got := push.list(); len(got) != 1 || got[0] != ScenarioHoneypot {
			t.Fatalf("pushed scenarios %q", got)
		}
		// the next request is refused by the marker check: no second block
		req("203.0.113.5", "/", 444, analytics.BlockedScanner)
		if len(active("203.0.113.5")) != 1 || len(reports) != 1 {
			t.Fatal("a second request of a blocked address made another block")
		}

		// an ACME challenge counts nothing
		req("203.0.113.6", "/.well-known/acme-challenge/x", 404, "")
		if len(active("203.0.113.6")) != 0 {
			t.Fatal("an ACME challenge to a honeypot blocked")
		}

		// an address of the never-block set: no block, one log line and would_ban 1 for two requests
		req("198.51.100.7", "/", 444, "")
		req("198.51.100.7", "/x", 444, "")
		if len(active("198.51.100.7")) != 0 {
			t.Fatal("an allow-listed address was blocked")
		}
		if n := strings.Count(logs.String(), "honeypot: would have banned an address in the never-block set"); n != 1 {
			t.Fatalf("would-ban log lines %d, want 1:\n%s", n, logs.String())
		}
		v, err := s.Rules(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(v.Honeypots) != 1 {
			t.Fatalf("honeypots %+v", v.Honeypots)
		}
		hv := v.Honeypots[0]
		// hits: 203.0.113.5 (first request), the two allow-listed requests; the marker 444 and ACME do not count
		if hv.HostID != "pot" || hv.Hits24h != 3 || hv.WouldBan24h != 1 || hv.LastHitAt != t0.UnixMilli() || hv.Domains[0] != "trap.example.com" {
			t.Fatalf("honeypot view %+v", hv)
		}
		for _, it := range v.Items {
			if it.ID == RuleHoneypot && (!it.Enabled || it.Blocks24h != 1 || it.Hits24h != 3) {
				t.Fatalf("rule view %+v", it)
			}
		}

		// ban forever: no end
		s.SetHosts(honeypotState(hosts.HoneypotBanEver))
		req("203.0.113.7", "/", 444, "")
		if b := active("203.0.113.7"); len(b) != 1 || !b[0].ExpiresAt.IsZero() || len(reports) != 2 || !reports[1].Forever {
			t.Fatalf("forever block %+v, reports %+v", b, reports)
		}

		// the rule turned off on this instance (shared rules with an override): hit counted, no block
		rules := DefaultSettings().Rules()
		s.SetFleetRulesFrom(&rules, "home")
		if err := s.SetRuleOverrides(ctx, admin, "192.0.2.1", []string{RuleHoneypot}, false); err != nil {
			t.Fatal(err)
		}
		req("203.0.113.8", "/", 444, "")
		if len(active("203.0.113.8")) != 0 {
			t.Fatal("the honeypot blocked with the rule turned off")
		}
		if v, _ := s.Rules(ctx); v.Honeypots[0].Hits24h != 5 { // 3 + the forever block + this one
			t.Fatalf("hits with the rule off %+v", v.Honeypots[0])
		}

		// a request to the other host does not touch the honeypot
		s.Observe(&analytics.Request{TS: t0.UnixMilli(), HostID: "web", Path: "/", Status: 200, UA: "curl", IP: netip.MustParseAddr("203.0.113.9")})
		s.processQueue(ctx)
		if len(active("203.0.113.9")) != 0 {
			t.Fatal("a request to a normal host blocked")
		}
	})
}
