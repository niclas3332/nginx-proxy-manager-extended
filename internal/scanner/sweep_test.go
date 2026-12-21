package scanner

import (
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

func TestSweepTracker(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("203.0.113.5")
	window := 10 * time.Minute

	t.Run("reached at the 8th name", func(t *testing.T) {
		var tr sweepTracker
		for i := range 8 {
			n, reached := tr.observe(ip, "h"+strconv.Itoa(i)+".example.com", t0.Add(time.Duration(i)*time.Minute), window, 8)
			if n != i+1 || reached != (i == 7) {
				t.Fatalf("name %d: distinct %d reached %v", i+1, n, reached)
			}
		}
	})

	t.Run("same name counts once, old names drop out", func(t *testing.T) {
		var tr sweepTracker
		tr.observe(ip, "a.example.com", t0, window, 8)
		if n, _ := tr.observe(ip, "a.example.com", t0.Add(time.Minute), window, 8); n != 1 {
			t.Fatalf("same name twice = %d", n)
		}
		tr.observe(ip, "b.example.com", t0.Add(2*time.Minute), window, 8)
		// a was last seen at t0+1m: outside the window at t0+11m
		if n, _ := tr.observe(ip, "c.example.com", t0.Add(11*time.Minute), window, 8); n != 2 {
			t.Fatalf("after the window = %d, want 2 (b, c)", n)
		}
	})

	t.Run("65 names keep 64, the oldest replaced", func(t *testing.T) {
		var tr sweepTracker
		for i := range 65 {
			tr.observe(ip, "h"+strconv.Itoa(i), t0.Add(time.Duration(i)*time.Second), window, 64)
		}
		a := tr.m[ip]
		if len(a.hosts) != 64 {
			t.Fatalf("hosts = %d", len(a.hosts))
		}
		names := make([]string, 0, 64)
		for _, h := range a.hosts {
			names = append(names, tr.names[h.name])
		}
		if slices.Contains(names, "h0") || !slices.Contains(names, "h64") || !slices.Contains(names, "h1") {
			t.Fatalf("oldest not replaced: %v", names)
		}
	})

	t.Run("full table refuses after a sweep found nothing", func(t *testing.T) {
		tr := fullSweepTable(t0, window)
		if n, _ := tr.observe(ip, "x", t0.Add(time.Minute), window, 8); n != 0 || tr.refused != 1 || tr.m[ip] != nil {
			t.Fatalf("50 001st address: distinct %d refused %d", n, tr.refused)
		}
		// after the window the full table drops the old addresses
		if n, _ := tr.observe(ip, "x", t0.Add(11*time.Minute), window, 8); n != 1 || len(tr.m) != 1 {
			t.Fatalf("after the window: distinct %d, %d addresses", n, len(tr.m))
		}
	})

	t.Run("full table sweeps at most once a minute with out-of-order times", func(t *testing.T) {
		tr := fullSweepTable(t0, window)
		for i := range 100 {
			at := t0.Add(9 * time.Minute) // ages alternate like the union's reports
			if i%2 == 1 {
				at = t0
			}
			tr.observe(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), "x", at, window, 8)
		}
		if tr.fullSweeps != 1 || tr.refused != 100 {
			t.Fatalf("full sweeps %d, refused %d", tr.fullSweeps, tr.refused)
		}
	})

	t.Run("full table drops one-host addresses first", func(t *testing.T) {
		tr := fullSweepTable(t0, window)
		single := netip.AddrFrom4([4]byte{10, 0, 0, 0})
		tr.forget(single)
		tr.observe(single, "x", t0, window, 8) // one host only
		next := netip.MustParseAddr("192.0.2.2")
		if n, _ := tr.observe(next, "x", t0.Add(time.Minute), window, 8); n != 1 || tr.m[single] != nil || len(tr.m) != maxSweepAddrs {
			t.Fatalf("new address: distinct %d, single kept %v, %d addresses", n, tr.m[single] != nil, len(tr.m))
		}
	})
}

// fullSweepTable returns a sweep tracker with 50 000 addresses of two hosts each at t0 (none can be dropped inside
// the window).
func fullSweepTable(t0 time.Time, window time.Duration) *sweepTracker {
	tr := &sweepTracker{}
	for i := range maxSweepAddrs {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		tr.observe(a, "x", t0, window, 8)
		tr.observe(a, "y", t0, window, 8)
	}
	return tr
}

// sweepService returns a service with the default settings in use and st as its hosts.
func sweepService(now func() time.Time, st hosts.State) *Service {
	s := New(Options{BlockDir: "/run/npme/blocks", Now: now})
	s.cfg.Store(buildConfig(DefaultSettings(), false, hosts.State{}, nil))
	s.SetHosts(st)
	return s
}

func TestTakeSweep(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	var hl []hosts.Host
	for i := range 3 {
		hl = append(hl, hosts.Host{ID: "h" + strconv.Itoa(i), Kind: hosts.KindProxy, Domains: []string{"h" + strconv.Itoa(i) + ".example.com"}})
	}
	s := sweepService(clk.now, hosts.State{Hosts: hl})
	req := func(ip string, host int) {
		s.Observe(&analytics.Request{TS: clk.now().UnixMilli(), HostID: "h" + strconv.Itoa(host), Domain: "h" + strconv.Itoa(host) + ".example.com",
			Path: "/", Status: 200, UA: "x", IP: netip.MustParseAddr(ip)})
	}
	req("203.0.113.1", 0) // one host: never reported
	req("203.0.113.2", 0)
	req("203.0.113.2", 1)
	clk.set(clk.now().Add(5 * time.Second))
	got := s.TakeSweep(500)
	if len(got) != 1 || got[0].IP != "203.0.113.2" || len(got[0].Hosts) != 2 || got[0].Hosts[0].AgeMS != 5000 {
		t.Fatalf("first take = %+v", got)
	}
	if got := s.TakeSweep(500); len(got) != 0 {
		t.Fatalf("second take without a change = %+v", got)
	}
	clk.set(clk.now().Add(61 * time.Second))
	req("203.0.113.2", 1)
	if got := s.TakeSweep(500); len(got) != 1 || got[0].IP != "203.0.113.2" {
		t.Fatalf("take after a host advanced 61 s = %+v", got)
	}
}

func TestSweepWildcardHost(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	s := sweepService(clk.now, hosts.State{Hosts: []hosts.Host{
		{ID: "w", Kind: hosts.KindProxy, Domains: []string{"*.apps.example.com"}},
		{ID: "a", Kind: hosts.KindAdmin, Domains: []string{"npme.example.com"}},
	}})
	ip := netip.MustParseAddr("203.0.113.9")
	for i := range 10 {
		s.Observe(&analytics.Request{TS: clk.now().UnixMilli(), HostID: "w", Domain: "s" + strconv.Itoa(i) + ".apps.example.com",
			Path: "/", Status: 200, UA: "x", IP: ip})
	}
	s.Observe(&analytics.Request{TS: clk.now().UnixMilli(), HostID: "a", Domain: "npme.example.com", Path: "/", Status: 200, UA: "x", IP: ip})
	s.Observe(&analytics.Request{TS: clk.now().UnixMilli(), Domain: "other.example.com", Path: "/", Status: 200, UA: "x", IP: ip})
	s.mu.Lock()
	a := s.sw.m[ip]
	s.mu.Unlock()
	if a == nil || len(a.hosts) != 1 || s.sw.names[a.hosts[0].name] != "*.apps.example.com" {
		t.Fatalf("wildcard subdomains, the admin host or the default server counted: %+v", a)
	}
}

func BenchmarkSweepObserve(b *testing.B) {
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("203.0.113.5")
	var tr sweepTracker
	names := make([]string, 64)
	for i := range names {
		names[i] = "h" + strconv.Itoa(i) + ".example.com"
		tr.observe(ip, names[i], t0, 10*time.Minute, 64)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		tr.observe(ip, names[i%64], t0.Add(time.Duration(i%600)*time.Second), 10*time.Minute, 8)
	}
}
