package threats

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// hpRow queues one request of ip (full address, or a CIDR text for a truncated one) to host from country.
func (f *fixture) hpRow(at time.Time, host, ip, country, path string, status, block int) {
	r := analytics.Row{Request: analytics.Request{TS: at.UnixMilli(), HostID: host, Domain: host + ".example", Method: "GET", Path: path,
		Status: status, BlockClass: block}, IP: ip}
	r.Country = country
	if p, err := netip.ParsePrefix(ip); err == nil {
		r.IPState = 1
		r.IP = p.String()
	} else {
		r.Request.IP = netip.MustParseAddr(ip)
	}
	f.w.Enqueue(r)
}

// The honeypot statistics: hits without ACME challenges, caught addresses with their countries, own honeypot blocks
// with the real-host requests before and the refused ones after, copies of fleet honeypot blocks, the first hit and the
// address hashes.
func TestHoneypotStats(t *testing.T) {
	salt := []byte("0123456789abcdef")
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		f := newFixture(t, driver, dsn, 30)
		h := time.Hour
		a, b, c, d := "203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"
		// A: visits the real host, hits the honeypot, is blocked, then 3 refused requests to the real host
		f.hpRow(now.Add(-5*h), "real", a, "DE", "/", 200, 0)
		f.hpRow(now.Add(-4*h), "hp1", a, "DE", "/wp-login.php", 404, 0)
		f.block(a, "honeypot:Trap.example", now.Add(-4*h+time.Second), time.Time{}, time.Time{})
		for range 3 {
			f.hpRow(now.Add(-3*h), "real", a, "DE", "/", 444, analytics.BlockScanner)
		}
		// B: two hits, never blocked (never-block set); C: only an ACME challenge; a truncated address hits too
		f.hpRow(now.Add(-3*h), "hp1", b, "US", "/", 404, 0)
		f.hpRow(now.Add(-3*h), "hp1", b, "US", "/.git/config", 404, 0)
		f.hpRow(now.Add(-3*h), "hp1", c, "DE", "/.well-known/acme-challenge/tok", 200, 0)
		f.hpRow(now.Add(-2*h), "hp1", "198.51.100.0/24", "FR", "/", 404, 0)
		// D: a copy of another instance's honeypot block; it visited the real host before and is refused 2 times after
		f.hpRow(now.Add(-6*h), "real", d, "NL", "/", 200, 0)
		f.block(d, "fleet:honeypot:other.example", now.Add(-2*h), time.Time{}, time.Time{})
		f.hpRow(now.Add(-h), "real", d, "NL", "/", 444, analytics.BlockScanner)
		f.hpRow(now.Add(-h), "real", d, "NL", "/x", 444, analytics.BlockScanner)
		// the first hit of hp1, 9 days ago (outside 24h)
		f.hpRow(now.Add(-9*24*h), "hp1", "192.0.2.7", "", "/", 404, 0)
		f.rollup()

		hps := []HoneypotHost{
			{ID: "hp1", Domains: []string{"trap.example"}, Enabled: true, CreatedAt: now.Add(-10 * 24 * h)},
			{ID: "hp2", Domains: []string{"bait.example"}, Enabled: true, CreatedAt: now.Add(-2 * h)},
		}
		st, err := f.svc.Honeypots(f.ctx, hps, "24h", salt)
		if err != nil {
			t.Fatal(err)
		}
		if st.Partial || len(st.Hosts) != 2 || st.Hosts[0].ID != "hp1" {
			t.Fatalf("stats %+v", st)
		}
		hp1, hp2 := st.Hosts[0], st.Hosts[1]
		// the truncated address counts in its stored form (198.51.100.0/24)
		if hp1.Hits != 4 || hp1.Addresses != 3 || hp1.Blocked != 1 || hp1.HitRealBefore != 1 || hp1.SavedRequests != 3 {
			t.Fatalf("hp1 %+v", hp1.HoneypotNumbers)
		}
		if len(hp1.Countries) != 3 || hp1.Countries[0].Country != "DE" || hp1.Countries[1].Country != "FR" || hp1.Countries[2].Country != "US" {
			t.Fatalf("hp1 countries %+v", hp1.Countries)
		}
		if !hp1.FirstHit.Equal(now.Add(-9*24*h)) || hp1.FirstHitHourly || !hp2.FirstHit.IsZero() || hp2.Hits != 0 {
			t.Fatalf("first hits %v %v, hp2 %+v", hp1.FirstHit, hp1.FirstHitHourly, hp2)
		}
		if tt := st.Total; tt.Hits != 4 || tt.Addresses != 3 || tt.Blocked != 1 || tt.HitRealBefore != 1 || tt.SavedRequests != 3 {
			t.Fatalf("total %+v", tt)
		}
		if st.FleetBlocked != 1 || st.FleetHitRealBefore != 1 || st.FleetSavedRequests != 2 {
			t.Fatalf("fleet %d %d %d", st.FleetBlocked, st.FleetHitRealBefore, st.FleetSavedRequests)
		}
		by := map[string]HoneypotHash{}
		for _, x := range st.Hashes {
			by[x.Hash] = x
		}
		if len(st.Hashes) != 4 || st.Hashes[0].Hash != addrHash(salt, b) || by[addrHash(salt, "198.51.100.0/24")].Country != "FR" {
			t.Fatalf("hashes %+v", st.Hashes)
		}
		if x := by[addrHash(salt, a)]; !x.Caught || !x.Blocked || x.Fleet || !x.HitRealBefore || x.Country != "DE" {
			t.Fatalf("hash of A %+v", x)
		}
		if x := by[addrHash(salt, d)]; x.Caught || x.Blocked || !x.Fleet || !x.HitRealBefore {
			t.Fatalf("hash of D %+v", x)
		}

		st, err = f.svc.Honeypots(f.ctx, hps, "30d", nil)
		if err != nil || st.Total.Hits != 5 || st.Total.Addresses != 4 || len(st.Hashes) != 0 {
			t.Fatalf("30d without salt %+v %d hashes %v", st.Total, len(st.Hashes), err)
		}
		if _, err := f.svc.Honeypots(f.ctx, hps, "24h", []byte("short")); err == nil {
			t.Fatal("a salt shorter than 16 bytes was accepted")
		}
	})
}

// Two instances hash the same address with the same salt to the same value; another salt gives another value.
func TestHoneypotHashSalt(t *testing.T) {
	hps := []HoneypotHost{{ID: "hp1", Domains: []string{"trap.example"}, Enabled: true, CreatedAt: now.Add(-48 * time.Hour)}}
	hashOn := func(t *testing.T, salt []byte) string {
		f := newFixture(t, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"), 30)
		f.hpRow(now.Add(-time.Hour), "hp1", "203.0.113.9", "DE", "/", 404, 0)
		f.rollup()
		st, err := f.svc.Honeypots(f.ctx, hps, "24h", salt)
		if err != nil || len(st.Hashes) != 1 {
			t.Fatalf("%+v %v", st.Hashes, err)
		}
		return st.Hashes[0].Hash
	}
	s1, s2 := []byte("salt-one-16bytes"), []byte("salt-two-16bytes")
	a, b := hashOn(t, s1), hashOn(t, s1)
	if a != b {
		t.Fatalf("same salt, two instances: %s != %s", a, b)
	}
	if c := hashOn(t, s2); c == a {
		t.Fatalf("another salt gave the same hash %s", c)
	}
}
