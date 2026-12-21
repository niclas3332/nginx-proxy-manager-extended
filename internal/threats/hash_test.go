package threats

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// The address hashes of get-threats carry, per address, what each fleet figure needs: refused, detection rules (request
// rules and address-rule blocks), watched and the funnel steps; flagged addresses come first; no salt = no hashes.
func TestSummaryHashes(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		f := newFixture(t, driver, dsn, 7)
		day := 24 * time.Hour
		a, b, c, d, v := "203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.9"
		hitA := now.Add(-3 * day)
		f.row(hitA, a, 404, 0, analytics.RuleAttackPaths, "/.env", "zgrab/0.x")
		f.block(a, "rule:attack_paths", hitA.Add(5*time.Minute), now.Add(-2*day), now.Add(-2*day))
		f.cs(1, "crowdsec", "npme/scanner", a, hitA.Add(6*time.Minute), now.Add(-2*day))
		f.row(now.Add(-day), a, 444, analytics.BlockScanner, 0, "/", "zgrab/0.x")
		f.block(a, "rule:attack_paths", now.Add(-day+time.Hour), time.Time{}, time.Time{})
		f.row(now.Add(-2*day), b, 404, 0, analytics.RuleUserAgents, "/", "masscan")
		f.row(now.Add(-day), c, 404, 0, analytics.RuleNoUserAgent, "/", "")
		f.block(d, "rule:host_sweep", now.Add(-day), time.Time{}, time.Time{})
		f.row(now.Add(-time.Hour), v, 200, 0, 0, "/", "Mozilla/5.0")
		f.row(now.Add(-time.Hour), v, 200, 0, 0, "/a", "Mozilla/5.0")
		f.row(now.Add(-time.Hour), "192.0.2.0/24", 404, 0, analytics.RuleAttackPaths, "/.git", "")
		f.rollup()
		*f.svc.o.Scanner.(*watchList) = []netip.Addr{netip.MustParseAddr(c), netip.MustParseAddr("203.0.113.77")}
		salt := []byte("0123456789abcdef")

		s, err := f.svc.SummaryHashed(f.ctx, analytics.Filter{}, "7d", salt)
		if err != nil {
			t.Fatal(err)
		}
		hs := s.Hashes
		if hs == nil || hs.More || hs.Addresses != 5 || len(hs.Items) != 6 {
			t.Fatalf("hashes %+v", hs)
		}
		by := map[string]AddrHash{}
		for _, x := range hs.Items {
			by[x.Hash] = x
		}
		if x := by[addrHash(salt, a)]; x.Requests != 2 || x.RefusedRequests != 1 || x.RuleHits != 1 || !slices.Equal(x.Rules, []string{"attack_paths"}) ||
			x.Blocks != 2 || !x.Pushed || !x.Banned || !x.CameBack || x.KnownBefore || x.Watched || x.LastSeen != now.Add(-day).UnixMilli() {
			t.Fatalf("a %+v", x)
		}
		if x := by[addrHash(salt, b)]; x.RefusedRequests != 0 || !slices.Equal(x.Rules, []string{"user_agents"}) || x.Blocks != 0 {
			t.Fatalf("b %+v", x)
		}
		if x := by[addrHash(salt, c)]; !x.Watched || !slices.Equal(x.Rules, []string{"no_user_agent"}) {
			t.Fatalf("c %+v", x)
		}
		if x := by[addrHash(salt, d)]; x.Requests != 0 || !slices.Equal(x.Rules, []string{"host_sweep"}) {
			t.Fatalf("d (address-rule block only) %+v", x)
		}
		if x := by[addrHash(salt, "203.0.113.77")]; !x.Watched || x.Requests != 0 || len(x.Rules) != 0 {
			t.Fatalf("watched only %+v", x)
		}
		// the plain visitor comes last, the truncated address is no address
		if x := hs.Items[len(hs.Items)-1]; x.Hash != addrHash(salt, v) || x.Requests != 2 || x.RefusedRequests != 0 || len(x.Rules) != 0 {
			t.Fatalf("last %+v", x)
		}
		// the listed sets give the instance's own numbers
		var refused, detected, watched, blocked int64
		for _, x := range hs.Items {
			refused += b2i(x.RefusedRequests > 0)
			detected += b2i(len(x.Rules) > 0)
			watched += b2i(x.Watched)
			blocked += b2i(x.Blocks > 0)
		}
		if refused != *s.KPIs.RejectedAddresses || detected != *s.KPIs.DetectedAddresses || watched != s.KPIs.WatchedNow || blocked != s.Funnel.Blocked {
			t.Fatalf("sets %d %d %d %d, kpis %+v funnel %+v", refused, detected, watched, blocked, s.KPIs, s.Funnel)
		}

		if s, err := f.svc.Summary(f.ctx, analytics.Filter{}, "7d"); err != nil || s.Hashes != nil {
			t.Fatalf("without salt %+v %v", s.Hashes, err)
		}
		if _, err := f.svc.SummaryHashed(f.ctx, analytics.Filter{}, "7d", []byte("short")); err == nil {
			t.Fatal("a salt shorter than 16 bytes was accepted")
		}
		// beyond the raw retention: only the watched addresses
		s, err = f.svc.SummaryHashed(f.ctx, analytics.Filter{}, "30d", salt)
		if err != nil || s.Raw || s.Hashes == nil || s.Hashes.Addresses != 0 || len(s.Hashes.Items) != 2 || !s.Hashes.Items[0].Watched {
			t.Fatalf("30d %+v %v", s.Hashes, err)
		}
	})
}

// The browser hashes the addresses of its lists the same way (web/src/features/threats/addrHash.ts pins the same value).
func TestAddrHashVector(t *testing.T) {
	salt := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	if h := addrHash(salt, "203.0.113.9"); h != "c109f598ecbe8b2e" {
		t.Fatalf("hash %s", h)
	}
}

// An address with plain requests and an address-rule block (host sweep) is one address of the range, not two: the
// detection rate and address_hashes.addresses count it once.
func TestAllAddressesOnce(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		f := newFixture(t, driver, dsn, 7)
		a, v := "203.0.113.1", "203.0.113.9"
		f.row(now.Add(-2*time.Hour), a, 404, 0, analytics.RuleAttackPaths, "/.env", "")
		f.row(now.Add(-2*time.Hour), v, 200, 0, 0, "/", "Mozilla/5.0")
		f.block(v, "rule:host_sweep", now.Add(-time.Hour), time.Time{}, time.Time{})
		f.block("203.0.113.4", "rule:host_sweep", now.Add(-time.Hour), time.Time{}, time.Time{}) // no requests: an extra address
		f.rollup()
		s, err := f.svc.SummaryHashed(f.ctx, analytics.Filter{}, "24h", []byte("0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		// a, v and the blocked-only address: 3 addresses, all 3 detected
		if *s.KPIs.DetectedAddresses != 3 || *s.KPIs.DetectionRate != 1 || s.Hashes.Addresses != 3 {
			t.Fatalf("detected %d rate %v addresses %d", *s.KPIs.DetectedAddresses, *s.KPIs.DetectionRate, s.Hashes.Addresses)
		}
	})
}
