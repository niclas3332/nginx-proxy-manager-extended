package nginx

import (
	"net/netip"
	"strconv"
	"strings"
)

// AddrNames returns the texts nginx can print as $remote_addr for a: an IPv4 address (also an IPv4-mapped one)
// gives "a.b.c.d" and "::ffff:a.b.c.d" (realip from a header keeps the mapped form), an IPv6 address gives the
// text of ngx_inet6_ntop (src/core/ngx_inet.c). An invalid address gives nil.
func AddrNames(a netip.Addr) []string {
	if !a.IsValid() {
		return nil
	}
	a = a.WithZone("").Unmap()
	if a.Is4() {
		s := a.String()
		return []string{s, "::ffff:" + s}
	}
	return []string{inet6Ntop(a.As16())}
}

// inet6Ntop mirrors ngx_inet6_ntop: lowercase hex without leading zeros, the first longest run of at least two
// zero groups compressed to "::", and the tail of an IPv4-mapped or IPv4-compatible address in dotted form.
func inet6Ntop(p [16]byte) string {
	zero, last := -1, -1
	maxRun, n := 1, 0
	for i := 0; i < 16; i += 2 {
		if p[i] != 0 || p[i+1] != 0 {
			if maxRun < n {
				zero, maxRun = last, n
			}
			n = 0
			continue
		}
		if n == 0 {
			last = i
		}
		n++
	}
	if maxRun < n {
		zero, maxRun = last, n
	}

	var b strings.Builder
	end := 16
	if zero == 0 {
		if (maxRun == 5 && p[10] == 0xff && p[11] == 0xff) || maxRun == 6 || (maxRun == 7 && p[14] != 0 && p[15] != 1) {
			end = 12
		}
		b.WriteByte(':')
	}
	for i := 0; i < end; i += 2 {
		if i == zero {
			b.WriteByte(':')
			i += (maxRun - 1) * 2
			continue
		}
		b.WriteString(strconv.FormatUint(uint64(p[i])<<8|uint64(p[i+1]), 16))
		if i < 14 {
			b.WriteByte(':')
		}
	}
	if end == 12 {
		b.WriteString(netip.AddrFrom4([4]byte{p[12], p[13], p[14], p[15]}).String())
	}
	return b.String()
}
