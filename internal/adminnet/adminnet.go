// Package adminnet restricts the admin port to an IP allowlist.
package adminnet

import (
	"fmt"
	"net/http"
	"net/netip"
)

// DefaultCIDRs is used when no allowlist is configured: loopback, private and link-local ranges.
var DefaultCIDRs = []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"}

// Allowlist is a set of IP prefixes.
type Allowlist struct {
	prefixes []netip.Prefix
}

// Parse builds an Allowlist from CIDR strings. nil or empty means DefaultCIDRs.
func Parse(cidrs []string) (*Allowlist, error) {
	if len(cidrs) == 0 {
		cidrs = DefaultCIDRs
	}
	a := &Allowlist{}
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", c, err)
		}
		a.prefixes = append(a.prefixes, p.Masked())
	}
	return a, nil
}

// Allowed reports whether addr is in the allowlist. IPv4-mapped IPv6 addresses are unmapped and zones are dropped first.
func (a *Allowlist) Allowed(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	for _, p := range a.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// AllowsEverything reports whether the list contains 0.0.0.0/0 or ::/0.
func (a *Allowlist) AllowsEverything() bool {
	for _, p := range a.prefixes {
		if p.Bits() == 0 {
			return true
		}
	}
	return false
}

// Middleware calls next for allowed clients and deny for all others. It only
// looks at r.RemoteAddr and never at forwarding headers. An unparsable
// RemoteAddr is denied.
func (a *Allowlist) Middleware(next http.Handler, deny http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !a.Allowed(ap.Addr()) {
			deny(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
