package scanner

import (
	"net/netip"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/adminnet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// loopbackCIDRs are never blocked, whatever the settings say.
var loopbackCIDRs = []string{"127.0.0.0/8", "::1/128"}

// privateCIDRs are never blocked while never_block_private is on: adminnet.DefaultCIDRs (loopback,
// private and IPv6 link-local), IPv4 link-local and CGNAT (Tailscale).
var privateCIDRs = append(append([]string{}, adminnet.DefaultCIDRs...), "169.254.0.0/16", "100.64.0.0/10")

// allowSet holds the addresses that are never blocked (automatically or manually).
type allowSet struct {
	prefixes []netip.Prefix
}

// newAllowSet builds the never-block set: loopback, the CIDRs of every enabled proxy profile (a
// blocked proxy address would block everyone behind it), allow_cidrs and, while never_block_private
// is on, the private ranges. Entries that do not parse are skipped.
func newAllowSet(st hosts.State, set Settings) *allowSet {
	a := &allowSet{}
	add := func(cidrs []string) {
		for _, c := range cidrs {
			if p, err := netip.ParsePrefix(c); err == nil {
				c = p.Masked().String() // host bits widen the range instead of dropping it
			}
			if p, err := canonicalPrefix(c); err == nil {
				a.prefixes = append(a.prefixes, p)
			}
		}
	}
	add(loopbackCIDRs)
	for _, p := range st.Profiles {
		if p.Enabled {
			add(p.CIDRs)
		}
	}
	add(set.AllowCIDRs)
	if set.NeverBlockPrivate {
		add(privateCIDRs)
	}
	return a
}

// contains reports whether ip must never be blocked. IPv4-mapped IPv6 addresses are unmapped and
// zones dropped first; an invalid address is reported as contained (it can never be blocked).
func (a *allowSet) contains(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.WithZone("").Unmap()
	for _, p := range a.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// overlaps reports whether any address of p must never be blocked (a range block is refused or released then).
func (a *allowSet) overlaps(p netip.Prefix) bool {
	if !p.IsValid() {
		return true
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	p = p.Masked()
	for _, q := range a.prefixes {
		if q.Overlaps(p) {
			return true
		}
	}
	return false
}
