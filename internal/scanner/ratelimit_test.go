package scanner

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// TestRateLimitBan: 500 answers 429 of the request rate in one minute block the address (rule:rate_limit), 499 do not,
// 503s of a connection limit never ban, and an address of the never-block set is never counted.
func TestRateLimitBan(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 5, 0, time.UTC)
	admin := authz.SessionPrincipal("u1", "admin")
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		s := newLoaded(t, st, nil, func() time.Time { return t0 })
		set := DefaultSettings()
		set.AllowCIDRs = []string{"198.51.100.7"}
		if _, err := s.UpdateSettings(ctx, admin, "192.0.2.1", set, false); err != nil {
			t.Fatal(err)
		}
		send := func(ip, blk string, status, n int, at time.Time) {
			for range n {
				s.Observe(&analytics.Request{TS: at.UnixMilli(), HostID: "h1", Path: "/", Status: status, Blocked: blk, UA: "x",
					IP: netip.MustParseAddr(ip)})
			}
			s.processQueue(ctx)
		}
		blocked := func(ip string) bool {
			for _, b := range activeBlocks(t, s) {
				if b.IP == netip.MustParseAddr(ip) {
					return true
				}
			}
			return false
		}

		send("203.0.113.90", analytics.BlockedRate, 429, 499, t0)
		if blocked("203.0.113.90") {
			t.Fatal("499 rate-limited requests in one minute banned the address")
		}
		// the next minute starts at zero: 499 + 1 across two minutes is no ban
		send("203.0.113.90", analytics.BlockedRate, 429, 1, t0.Add(time.Minute))
		if blocked("203.0.113.90") {
			t.Fatal("requests of two minutes were added up")
		}

		send("203.0.113.91", analytics.BlockedRate, 429, 500, t0)
		l := activeBlocks(t, s)
		if len(l) != 1 || l[0].IP != netip.MustParseAddr("203.0.113.91") || l[0].Reason != "rule:rate_limit" || l[0].Hits != 500 {
			t.Fatalf("flood ban = %+v", l)
		}

		send("203.0.113.92", analytics.BlockedConn, 503, 2000, t0)
		if blocked("203.0.113.92") {
			t.Fatal("503s of a connection limit banned the address")
		}
		send("198.51.100.7", analytics.BlockedRate, 429, 2000, t0)
		if blocked("198.51.100.7") {
			t.Fatal("an address of the allow list was banned")
		}

		v, err := s.Rules(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(v.Limits) != 1 || v.Limits[0].HostID != "h1" || v.Limits[0].RateLimited24h != 3000 || v.Limits[0].ConnLimited24h != 2000 {
			t.Fatalf("per-host limits = %+v", v.Limits)
		}
		for _, r := range v.Items {
			if r.ID == RuleRateLimit && (r.Blocks24h != 1 || !r.Enabled) {
				t.Fatalf("rule rate_limit = %+v", r)
			}
		}

		// rate_limit off: no ban
		set.RateLimitBan.Enabled = false
		if _, err := s.UpdateSettings(ctx, admin, "192.0.2.1", set, false); err != nil {
			t.Fatal(err)
		}
		send("203.0.113.93", analytics.BlockedRate, 429, 600, t0)
		if blocked("203.0.113.93") {
			t.Fatal("banned with rate_limit off")
		}
	})
}

// ownRateHosts returns n enabled proxy hosts with the own request rates 1..n.
func ownRateHosts(n int) hosts.State {
	var st hosts.State
	for i := 1; i <= n; i++ {
		st.Hosts = append(st.Hosts, hosts.Host{ID: fmt.Sprintf("h%d", i), Kind: hosts.KindProxy, Enabled: true,
			Limits: hosts.HostLimits{Rate: hosts.LimitSetting{Mode: hosts.LimitOwn, Value: i}}})
	}
	return st
}

// TestTooManyRatesRefused: a settings save (also a dry run) and an override change that would need a 17th distinct
// request rate with the current hosts are refused and store nothing; a rate already in use is fine.
func TestTooManyRatesRefused(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	admin := authz.SessionPrincipal("u1", "admin")
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		s := newLoaded(t, st, nil, func() time.Time { return t0 })
		set := DefaultSettings()
		set.RequestRate.Enabled = false
		if _, err := s.UpdateSettings(ctx, admin, "192.0.2.1", set, false); err != nil {
			t.Fatal(err)
		}
		s.SetHosts(ownRateHosts(16)) // 16 own rates, the global rate off
		on := set
		on.RequestRate.Enabled = true // the global 50 would be the 17th
		for _, dry := range []bool{true, false} {
			_, err := s.UpdateSettings(ctx, admin, "192.0.2.1", on, dry)
			var verr *hosts.ValidationError
			if !errors.Is(err, ErrTooManyRates) || !errors.As(err, &verr) || verr.Field != "request_rate.rate" {
				t.Fatalf("dry run %v: %v, want ErrTooManyRates for request_rate.rate", dry, err)
			}
		}
		if got, _ := s.Settings(); got.RequestRate.Enabled {
			t.Fatal("the refused settings were stored")
		}
		on.RequestRate.Rate = 16 // a rate a host uses
		if _, err := s.UpdateSettings(ctx, admin, "192.0.2.1", on, false); err != nil {
			t.Fatalf("a rate in use: %v", err)
		}

		// overrides: the fleet's rules with the rate 50, request_rate off here; turning the override back on is refused
		s.SetHosts(hosts.State{})
		r := DefaultSettings().Rules()
		s.SetFleetRules(&r)
		if err := s.SetRuleOverrides(ctx, admin, "192.0.2.1", []string{RuleRequestRate}, false); err != nil {
			t.Fatal(err)
		}
		s.SetHosts(ownRateHosts(16))
		for _, dry := range []bool{true, false} {
			if err := s.SetRuleOverrides(ctx, admin, "192.0.2.1", []string{}, dry); !errors.Is(err, ErrTooManyRates) {
				t.Fatalf("override dry run %v: %v, want ErrTooManyRates", dry, err)
			}
		}
		if got := s.RuleOverrides(); len(got) != 1 || got[0] != RuleRequestRate {
			t.Fatalf("overrides after the refusal = %v", got)
		}
		// a fleet copy is checked with the overrides: request_rate is off here, so the copy fits
		if err := s.CheckFleetRules(r); err != nil {
			t.Fatalf("CheckFleetRules with request_rate turned off here: %v", err)
		}
	})
}
