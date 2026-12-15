// Package adminnet restricts the admin port to an IP allowlist.
package adminnet

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
)

// DefaultCIDRs is used when no allowlist is configured: loopback, private and link-local ranges.
var DefaultCIDRs = []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"}

// Allowlist is a set of IP prefixes.
type Allowlist struct {
	prefixes []netip.Prefix
}

// loopbackCIDRs are added to every list, so the Docker health check
// (npme healthcheck on 127.0.0.1) keeps working with a custom list.
var loopbackCIDRs = []string{"127.0.0.0/8", "::1/128"}

// Parse builds an Allowlist from CIDR strings. nil or empty means DefaultCIDRs.
// The loopback ranges 127.0.0.0/8 and ::1/128 are always included.
func Parse(cidrs []string) (*Allowlist, error) {
	if len(cidrs) == 0 {
		cidrs = DefaultCIDRs
	}
	a := &Allowlist{}
	for _, c := range append(append([]string{}, cidrs...), loopbackCIDRs...) {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", c, err)
		}
		if p = p.Masked(); !slices.Contains(a.prefixes, p) {
			a.prefixes = append(a.prefixes, p)
		}
	}
	return a, nil
}

// CIDRs returns the prefixes of the list, for example for the startup log.
func (a *Allowlist) CIDRs() []string {
	out := make([]string, 0, len(a.prefixes))
	for _, p := range a.prefixes {
		out = append(out, p.String())
	}
	return out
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
