package analytics

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

func TestClassify(t *testing.T) {
	snap := SnapshotFromState(hosts.State{Hosts: []hosts.Host{
		{ID: "open", Kind: hosts.KindProxy, Domains: []string{"a.example"}},
		{ID: "lan", Kind: hosts.KindProxy, Domains: []string{"b.example"}, Network: hosts.NetworkPolicy{Mode: "local"}},
		{ID: "acl", Kind: hosts.KindProxy, Domains: []string{"c.example"}, AccessListID: "al1"},
		{ID: "pot", Kind: kindHoneypot, Domains: []string{"d.example"}},
	}})
	own := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("10.1.0.0/16")}

	blocked := []struct {
		name     string
		r        Request
		want     int
		wantName string
	}{
		{"scanner", Request{HostID: "open", Status: 444, Blocked: BlockedScanner}, BlockScanner, "scanner"},
		{"crowdsec", Request{HostID: "open", Status: 444, Blocked: BlockedCrowdSec}, BlockCrowdSec, "crowdsec"},
		{"ua", Request{HostID: "open", Status: 444, Blocked: BlockedUA}, BlockUA, "ua"},
		{"rate", Request{HostID: "open", Status: 429, Blocked: BlockedRate}, BlockRate, "rate"},
		{"conn", Request{HostID: "open", Status: 503, Blocked: BlockedConn}, BlockConn, "conn"},
		{"appsec", Request{HostID: "open", Status: 403, Blocked: BlockedAppSec}, BlockAppSec, "appsec"},
		{"captcha", Request{HostID: "open", Status: 302, Blocked: BlockedCaptcha}, BlockCaptcha, "captcha"},
		{"blk wins over the default server", Request{HostID: "", Status: 444, Blocked: BlockedScanner}, BlockScanner, "scanner"},
		{"deny on a network host", Request{HostID: "lan", Status: 403}, BlockDeny, "deny"},
		{"deny on an access list host", Request{HostID: "acl", Status: 403}, BlockDeny, "deny"},
		{"403 of an open host", Request{HostID: "open", Status: 403}, BlockNone, ""},
		{"403 from the upstream", Request{HostID: "lan", Status: 403, UpstreamAddr: "192.0.2.1:80", UpstreamStatus: 403}, BlockNone, ""},
		{"421", Request{HostID: "open", Status: 421}, BlockMisdirected, "misdirected"},
		{"default server", Request{HostID: "", Status: 200}, BlockMisdirected, "misdirected"},
		{"honeypot", Request{HostID: "pot", Status: 200}, BlockHoneypot, "honeypot"},
		{"plain", Request{HostID: "open", Status: 200}, BlockNone, ""},
	}
	for _, c := range blocked {
		r := c.r
		r.IP = netip.MustParseAddr("203.0.113.5")
		Classify(&r, snap, own)
		if r.BlockClass != c.want || BlockName(r.BlockClass) != c.wantName {
			t.Errorf("blocked %s: %d %q, want %d %q", c.name, r.BlockClass, BlockName(r.BlockClass), c.want, c.wantName)
		}
	}

	traffic := []struct {
		name, ip, ua, host string
		want               int
	}{
		{"remote", "203.0.113.5", "Mozilla/5.0", "open", TrafficRemote},
		{"loopback", "127.0.0.1", "Mozilla/5.0", "open", TrafficSpecial},
		{"IPv4-mapped loopback", "::ffff:127.0.0.1", "Mozilla/5.0", "open", TrafficSpecial},
		{"rfc 1918", "192.168.1.2", "", "open", TrafficSpecial},
		{"ula", "fd00::1", "", "open", TrafficSpecial},
		{"link-local v4", "169.254.1.1", "", "open", TrafficSpecial},
		{"link-local v6", "fe80::1", "", "open", TrafficSpecial},
		{"cgnat", "100.64.0.1", "", "open", TrafficSpecial},
		{"own", "198.51.100.9", "", "open", TrafficOwn},
		{"own wins over special", "10.1.2.3", "", "open", TrafficOwn},
		{"uptime check from a public address", "203.0.113.5", "npme-uptime/1.2", "open", TrafficCheck},
		{"health check", "127.0.0.1", "npme-health", "", TrafficCheck},
		{"check wins over own", "198.51.100.9", "npme-uptime/1.2", "open", TrafficCheck},
		{"honeypot from an own address", "198.51.100.9", "npme-uptime/1.2", "pot", TrafficHoneypot},
	}
	for _, c := range traffic {
		r := Request{HostID: c.host, Status: 200, UA: c.ua, IP: netip.MustParseAddr(c.ip)}
		Classify(&r, snap, own)
		if r.Traffic != c.want {
			t.Errorf("traffic %s: %d (%s), want %d", c.name, r.Traffic, TrafficName(r.Traffic), c.want)
		}
	}

	// a honeypot request from an own address stays in the default query (traffic class 4 is never hidden)
	def, hidden, err := TrafficFilter("", DefaultSettings())
	if err != nil || !hidden || !slices.Equal(def, []int{TrafficRemote, TrafficHoneypot}) {
		t.Fatalf("default classes %v %v %v", def, hidden, err)
	}
	if f := (Filter{Traffic: def}); !f.Match(RequestRow{Traffic: TrafficName(TrafficHoneypot)}) || f.Match(RequestRow{Traffic: "own"}) {
		t.Fatal("default filter: honeypot must match, own must not")
	}
}

func TestTrafficFilterAndOwnList(t *testing.T) {
	set := DefaultSettings()
	set.Hide = HideSettings{}
	if c, hidden, err := TrafficFilter("", set); err != nil || hidden || c != nil {
		t.Fatalf("nothing hidden: %v %v %v", c, hidden, err)
	}
	set.Hide.Own = true
	if c, hidden, _ := TrafficFilter("", set); !hidden || !slices.Equal(c, []int{0, 1, 3, 4}) {
		t.Fatalf("own hidden: %v %v", c, hidden)
	}
	for param, want := range map[string][]int{"all": nil, "remote": {0, 4}, "local": {1, 2, 3}} {
		if c, _, err := TrafficFilter(param, set); err != nil || !slices.Equal(c, want) {
			t.Fatalf("%s: %v %v", param, c, err)
		}
	}
	if _, _, err := TrafficFilter("mine", set); err == nil {
		t.Fatal("unknown traffic value accepted")
	}

	got, err := NormalizeOwnExtra([]string{"203.0.113.7", "::ffff:198.51.100.0/120", "Home.Example.COM.", "203.0.113.7/32", "2001:db8::/48"})
	if err != nil || !slices.Equal(got, []string{"203.0.113.7/32", "198.51.100.0/24", "home.example.com", "2001:db8::/48"}) {
		t.Fatalf("normalized %v %v", got, err)
	}
	for _, bad := range [][]string{{"203.0.113.7/24"}, {"*.example.com"}, {"nodot"}} {
		if _, err := NormalizeOwnExtra(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	names := make([]string, MaxOwnExtraHosts+1)
	for i := range names {
		names[i] = string(rune('a'+i)) + ".example.com"
	}
	if _, err := NormalizeOwnExtra(names); err == nil {
		t.Fatal("21 host names accepted")
	}
}
