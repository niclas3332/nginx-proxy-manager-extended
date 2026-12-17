package scanner

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

func TestPatterns(t *testing.T) {
	if len(Builtin) != 39 {
		t.Fatalf("len(Builtin) = %d, want 39", len(Builtin))
	}
	for _, p := range Builtin {
		if err := ValidatePattern(p); err != nil {
			t.Errorf("built-in %q: %v", p, err)
		}
	}
	m := compile(Builtin)
	for _, c := range []struct{ path, want string }{
		{"/wp-login.php", "/wp-login.php"},
		{strings.ToLower("/WP-LOGIN.PHP"), "/wp-login.php"},
		{"/blog/wp-login.php", "*/wp-login.php"},
		{"/.env.production", "/.env*"},
		{"/.env", "/.env*"},
		{"/backup/db.sql", "*.sql"},
		{"/.git/config", "/.git/*"},
		{"/wp-content/themes/x.css", ""},
		{"/index.html", ""},
	} {
		got, ok := m.match(c.path)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("match(%q) = %q, %v; want %q", c.path, got, ok, c.want)
		}
	}
	for _, p := range []string{"wp-login", "/a*b", "**", "/a b", "/" + strings.Repeat("a", 200)} {
		if ValidatePattern(p) == nil {
			t.Errorf("ValidatePattern(%q) = nil, want an error", p)
		}
	}
	if err := ValidatePattern("*admin*"); err != nil {
		t.Errorf("ValidatePattern(*admin*) = %v", err)
	}
}

func TestScoring(t *testing.T) {
	set := DefaultSettings()
	set.Threshold, set.WindowMinutes = 5, 10
	t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("192.0.2.7")

	var tr tracker
	for i := range 4 {
		if _, block := tr.observe(ip, t0.Add(time.Duration(i)*time.Minute), "/.env*", "h1", true, set); block {
			t.Fatalf("hit %d blocks", i+1)
		}
	}
	got, block := tr.observe(ip, t0.Add(5*time.Minute), "/.env*", "h1", true, set)
	if !block || got.IP != ip || got.Hits != 5 || !slices.Equal(got.Patterns, []string{"/.env*"}) || !slices.Equal(got.HostIDs, []string{"h1"}) {
		t.Fatalf("5th hit = %+v, %v", got, block)
	}

	// Hits older than the window do not count.
	spread := netip.MustParseAddr("192.0.2.8")
	for i := range 5 {
		if _, block := tr.observe(spread, t0.Add(time.Duration(i)*225*time.Second), "/.env*", "h1", false, set); block {
			t.Fatalf("spread hit %d blocks", i+1)
		}
	}

	// With not_found_threshold 0, plain 404s are not tracked.
	var plain tracker
	for i := range 100 {
		plain.observe(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), t0, "", "h1", true, set)
	}
	if n := plain.len(); n != 0 {
		t.Fatalf("plain 404s with threshold 0: len = %d, want 0", n)
	}

	// Plain 404s block at not_found_threshold.
	set.NotFoundThreshold = 20
	nf := netip.MustParseAddr("2001:db8::9")
	for i := range 20 {
		got, block = tr.observe(nf, t0.Add(time.Duration(i)*time.Second), "", "h2", true, set)
		if block != (i == 19) {
			t.Fatalf("404 %d: block = %v", i+1, block)
		}
	}
	if got.NotFound != 20 || got.Hits != 0 {
		t.Fatalf("404 suspect = %+v", got)
	}

	tr.forget(ip)
	for _, s := range tr.best(10, t0.Add(5*time.Minute), 10*time.Minute, nil) {
		if s.IP == ip {
			t.Fatalf("after forget: %+v still scored", s)
		}
	}

	// best keeps the first n in the sort order: address i has i+1 hits, the filter drops 12+ hits.
	var many tracker
	for i := range 30 {
		for range i + 1 {
			many.observe(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), t0, "/.env*", "h1", false, Settings{Threshold: 1000, WindowMinutes: 10})
		}
	}
	top := many.best(3, t0, 10*time.Minute, func(hits, _ int) bool { return hits < 12 })
	sortSuspects(top)
	if len(top) != 3 || top[0].Hits != 11 || top[1].Hits != 10 || top[2].Hits != 9 {
		t.Fatalf("best = %+v", top)
	}

	var full tracker
	a := netip.MustParseAddr("2001:db8::").As16()
	for i := range maxTracked + 1 {
		a[12], a[13], a[14], a[15] = byte(i>>24), byte(i>>16), byte(i>>8), byte(i)
		full.observe(netip.AddrFrom16(a), t0, "/.env*", "h1", false, set)
	}
	if n := full.len(); n > maxTracked {
		t.Fatalf("len = %d, want <= %d", n, maxTracked)
	}
}

func TestAllow(t *testing.T) {
	contains := func(a *allowSet, ip string) bool { return a.contains(netip.MustParseAddr(ip)) }

	def := newAllowSet(hosts.State{}, DefaultSettings())
	for _, ip := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "10.0.0.1", "192.168.1.5", "100.64.1.1", "fd00::1", "fe80::1", "169.254.1.1"} {
		if !contains(def, ip) {
			t.Errorf("defaults: %s not contained", ip)
		}
	}
	if contains(def, "203.0.113.9") {
		t.Error("defaults: 203.0.113.9 contained")
	}

	set := DefaultSettings()
	set.NeverBlockPrivate = false
	noPriv := newAllowSet(hosts.State{}, set)
	if contains(noPriv, "10.0.0.1") || !contains(noPriv, "127.0.0.1") {
		t.Error("never_block_private off: want 10.0.0.1 out, 127.0.0.1 in")
	}

	prof := hosts.ProxyProfile{ID: "p1", CIDRs: []string{"198.51.100.0/24"}, Enabled: true}
	if !contains(newAllowSet(hosts.State{Profiles: []hosts.ProxyProfile{prof}}, DefaultSettings()), "198.51.100.7") {
		t.Error("enabled profile CIDR not contained")
	}
	prof.Enabled = false
	if contains(newAllowSet(hosts.State{Profiles: []hosts.ProxyProfile{prof}}, DefaultSettings()), "198.51.100.7") {
		t.Error("disabled profile CIDR contained")
	}

	set = DefaultSettings()
	set.AllowCIDRs = []string{"203.0.113.0/24"}
	if !contains(newAllowSet(hosts.State{}, set), "203.0.113.9") {
		t.Error("allow_cidrs not contained")
	}

	set.AllowCIDRs = []string{"203.0.113.5/24"}
	if err := set.Normalize(); err == nil {
		t.Error("Normalize accepted a CIDR with host bits")
	}
	set.AllowCIDRs = []string{"::ffff:203.0.113.5"}
	if err := set.Normalize(); err != nil || !slices.Equal(set.AllowCIDRs, []string{"203.0.113.5/32"}) {
		t.Errorf("Normalize = %v, allow_cidrs %v", err, set.AllowCIDRs)
	}
}
