package scanner

import (
	"net/netip"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// CrowdSec finds the own-address check on its Blocker by this method set.
var _ interface{ OwnAddr(netip.Addr) bool } = (*Service)(nil)

// TestOwnAddr: own addresses (allow_cidrs, shared entries, resolved hostnames, automatic fleet addresses) are the only
// ones CrowdSec deletes decisions for; a proxy profile address and a private address never count, also when an own
// entry covers them.
func TestOwnAddr(t *testing.T) {
	set := DefaultSettings()
	set.AllowCIDRs = []string{"203.0.113.0/24", "10.0.0.0/8", "198.51.100.0/24"}
	prof := hosts.ProxyProfile{ID: "p1", CIDRs: []string{"198.51.100.0/25"}, Enabled: true}
	a := newAllowSet(hosts.State{Profiles: []hosts.ProxyProfile{prof}}, set,
		allowExtra{Shared: []string{"192.0.2.0/28"}, Auto: []string{"2001:db8::1/128"}, Resolved: []netip.Addr{netip.MustParseAddr("192.0.2.200")}})
	for ip, want := range map[string]bool{
		"203.0.113.9":    true,  // allow_cidrs
		"192.0.2.3":      true,  // shared entry
		"2001:db8::1":    true,  // automatic fleet address
		"192.0.2.200":    true,  // resolved hostname entry
		"198.51.100.7":   false, // allow entry, but inside an enabled proxy profile
		"198.51.100.200": true,  // allow entry outside the profile
		"10.0.0.5":       false, // private, also inside an allow entry
		"192.168.1.5":    false, // private, never_block_private
		"127.0.0.1":      false,
		"203.0.114.1":    false,
	} {
		if !a.contains(netip.MustParseAddr(ip)) && ip != "203.0.114.1" {
			t.Errorf("%s not in the never-block set", ip)
		}
		if got := a.ownAddr(netip.MustParseAddr(ip)); got != want {
			t.Errorf("ownAddr(%s) = %v, want %v", ip, got, want)
		}
	}
}
