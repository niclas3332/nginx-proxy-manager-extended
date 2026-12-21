package dnscheck

import (
	"context"
	"net/netip"
	"slices"
	"testing"
)

// A host only private networks may reach is judged against the LAN addresses of the instance; other hosts keep the
// public verdicts.
func TestCheckReachLAN(t *testing.T) {
	r := fakeResolver{
		ips: map[string][]string{
			"npme.local.example.com":  {"192.168.1.9"},
			"nas.local.example.com":   {"192.168.1.20"},
			"pub.local.example.com":   {"203.0.113.10"},
			"cf.local.example.com":    {"104.16.1.1"},
			"mixed.local.example.com": {"192.168.1.9", "203.0.113.10"},
			"shop.example.com":        {"203.0.113.10"},
			"lanpub.example.com":      {"192.168.1.9"},
		},
		ns: map[string][]string{"example.com": {"ns1.example.com."}},
	}
	c := &Checker{Resolver: r}
	public := []string{"203.0.113.10"}
	lan := []string{"192.168.1.9"}
	domains := []string{"npme.local.example.com", "nas.local.example.com", "pub.local.example.com", "cf.local.example.com",
		"mixed.local.example.com", "missing.local.example.com", "shop.example.com", "lanpub.example.com"}
	local := []bool{true, true, true, true, true, true, false, false}
	got := c.CheckReach(context.Background(), domains, local, public, lan)
	want := []struct{ expect, verdict string }{
		{ExpectLAN, PointsHere}, // a LAN address of this instance
		{ExpectLAN, LANOther},   // another private address: npme cannot confirm it
		{ExpectLAN, NotLocal},   // the public address of this instance: wrong for a local-only host
		{ExpectLAN, NotLocal},   // Cloudflare's proxy ranges are public
		{ExpectLAN, PointsHere}, // points here, the public record is in other
		{ExpectLAN, None},
		{ExpectPublic, PointsHere}, // a public host: unchanged
		{ExpectPublic, Elsewhere},  // a public host pointing to the LAN address
	}
	for i, w := range want {
		if got[i].Expect != w.expect || got[i].Verdict != w.verdict {
			t.Errorf("%s: expect %q verdict %q, want %q %q (%+v)", got[i].Domain, got[i].Expect, got[i].Verdict, w.expect, w.verdict, got[i])
		}
	}
	if o := got[4].Other; !slices.Equal(o, []string{"203.0.113.10"}) {
		t.Errorf("mixed: other = %v, want the public record", o)
	}

	// no LAN address known: a private answer cannot be judged (no red verdict); a public one is still not local
	got = c.CheckReach(context.Background(), []string{"npme.local.example.com", "pub.local.example.com"}, []bool{true, true}, public, nil)
	if got[0].Verdict != Resolves || got[1].Verdict != NotLocal {
		t.Errorf("without LAN addresses: %q / %q, want %q / %q", got[0].Verdict, got[1].Verdict, Resolves, NotLocal)
	}

	// records read through the Cloudflare API: a proxied record to a LAN origin is not reachable from the LAN
	res := Result{Expect: ExpectLAN}
	judgeLAN(&res, []netip.Addr{netip.MustParseAddr("192.168.1.9")}, nil, map[netip.Addr]bool{netip.MustParseAddr("192.168.1.9"): true}, true)
	if res.Verdict != NotLocal {
		t.Errorf("proxied LAN origin: verdict %q, want %q", res.Verdict, NotLocal)
	}
}

func TestLocalOnly(t *testing.T) {
	for _, tc := range []struct {
		cidrs []string
		want  bool
	}{
		{[]string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"}, true},
		{[]string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"}, true},
		{[]string{"192.168.1.0/24", "192.168.1.5"}, true},
		{[]string{"192.168.0.0/15"}, false}, // wider than 192.168/16
		{[]string{"10.0.0.0/8", "203.0.113.0/24"}, false},
		{[]string{"0.0.0.0/0"}, false},
		{[]string{"::ffff:192.168.1.0/120"}, true},
		{nil, false},
		{[]string{"junk"}, false},
	} {
		if got := LocalOnly(tc.cidrs); got != tc.want {
			t.Errorf("LocalOnly(%v) = %v, want %v", tc.cidrs, got, tc.want)
		}
	}
}

func TestLANFromInterfaces(t *testing.T) {
	a := func(list ...string) []netip.Addr {
		var out []netip.Addr
		for _, s := range list {
			out = append(out, netip.MustParseAddr(s))
		}
		return out
	}
	ifaces := []Iface{
		{Name: "lo", Up: true, Loopback: true, Addrs: a("127.0.0.1", "::1")},
		{Name: "eth0", Up: true, Addrs: a("192.168.1.9", "fe80::1", "fd00::9", "203.0.113.10")},
		{Name: "docker0", Up: true, Addrs: a("172.17.0.1")},
		{Name: "br-1234", Up: true, Addrs: a("172.18.0.1")},
		{Name: "veth0", Up: true, Addrs: a("10.9.9.9")},
		{Name: "eth1", Up: false, Addrs: a("10.0.0.5")},
		{Name: "tailscale0", Up: true, Addrs: a("100.101.102.103")},
	}
	if got, want := LANFromInterfaces(ifaces, false), []string{"100.101.102.103", "192.168.1.9", "fd00::9"}; !slices.Equal(got, want) {
		t.Errorf("host: %v, want %v", got, want)
	}
	// a container on a Docker bridge network sees only 172.x: no LAN address
	bridge := []Iface{{Name: "lo", Up: true, Loopback: true, Addrs: a("127.0.0.1")}, {Name: "eth0", Up: true, Addrs: a("172.17.0.2")}}
	if got := LANFromInterfaces(bridge, true); len(got) != 0 {
		t.Errorf("container on a bridge: %v, want none", got)
	}
	// a container on macvlan has its LAN address on eth0
	macvlan := []Iface{{Name: "eth0", Up: true, Addrs: a("192.168.1.9")}}
	if got := LANFromInterfaces(macvlan, true); !slices.Equal(got, []string{"192.168.1.9"}) {
		t.Errorf("container on macvlan: %v", got)
	}
}

type mapKV map[string]string

func (m mapKV) KVGet(_ context.Context, k string) (string, bool, error) {
	v, ok := m[k]
	return v, ok, nil
}

func TestLANAddrs(t *testing.T) {
	kv := mapKV{LANKey: `{"lan_addresses":["fd00::9","10.0.0.2","not an ip","10.0.0.2"]}`}
	got, err := LANAddrs(context.Background(), kv, func() []string { return []string{"192.168.1.9", "10.0.0.2"} })
	if err != nil {
		t.Fatal(err)
	}
	// set addresses replace the detection (a wrongly detected address can be fixed)
	want := []LANAddr{{"fd00::9", LANSetting}, {"10.0.0.2", LANSetting}}
	if !slices.Equal(got, want) {
		t.Errorf("LANAddrs = %v, want %v", got, want)
	}
	// empty setting = automatic detection
	for _, stored := range []string{"", `{"lan_addresses":[]}`} {
		kv := mapKV{}
		if stored != "" {
			kv[LANKey] = stored
		}
		auto, err := LANAddrs(context.Background(), kv, func() []string { return []string{"192.168.1.9", "192.168.1.9"} })
		if err != nil || !slices.Equal(auto, []LANAddr{{"192.168.1.9", LANInterface}}) {
			t.Errorf("LANAddrs with %q = %v, %v; want the detected address", stored, auto, err)
		}
	}
	if f := FirstLAN(got); f != "10.0.0.2" {
		t.Errorf("FirstLAN = %q, want the first IPv4 address", f)
	}
	for _, bad := range []string{"127.0.0.1", "fe80::1", "224.0.0.1", "0.0.0.0", "x"} {
		if _, err := ParseLAN(bad); err == nil {
			t.Errorf("ParseLAN(%q) accepted", bad)
		}
	}
}
