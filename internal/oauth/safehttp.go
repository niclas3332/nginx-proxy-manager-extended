package oauth

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

const (
	cimdTimeout  = 5 * time.Second
	cimdMaxBytes = 64 << 10
)

// errBlockedAddress: the dial check refused the resolved address (not public), or the URL is not https.
var errBlockedAddress = errors.New("oauth: address not allowed")

// blockedPrefixes are refused even when net/netip calls them global unicast (Ruling 15).
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("2001::/32"), // Teredo: a relay connects to the IPv4 address it carries
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// IPv6 ranges whose addresses carry an IPv4 address that a gateway or the kernel connects to.
var (
	ipv4Compat = netip.MustParsePrefix("::/96")           // IPv4-compatible (also :: and ::1)
	siit       = netip.MustParsePrefix("::ffff:0:0:0/96") // SIIT IPv4-translated
	nat64      = netip.MustParsePrefix("64:ff9b::/96")    // well-known NAT64
	localNAT64 = netip.MustParsePrefix("64:ff9b:1::/48")  // local-use NAT64 (RFC 8215)
	localN64x  = netip.MustParsePrefix("64:ff9b:1::/96")  // the only local-use layout whose IPv4 part is known
	sixToFour  = netip.MustParsePrefix("2002::/16")       // 6to4, IPv4 in bits 16–47
)

// embeddedIPv4 returns the IPv4 address carried by an IPv6 address of the ranges above; ok is false for a local-use
// NAT64 address in another layout than /96 (its IPv4 part cannot be read safely).
func embeddedIPv4(a netip.Addr) (netip.Addr, bool) {
	b := a.As16()
	switch {
	case ipv4Compat.Contains(a), siit.Contains(a), nat64.Contains(a), localN64x.Contains(a):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case localNAT64.Contains(a):
		return netip.Addr{}, false
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	}
	return a, true
}

// publicAddr reports whether a may be dialled by the CIMD client: global unicast and in no blocked range, also in its
// IPv4-mapped, IPv4-compatible, SIIT, NAT64 and 6to4 forms; Teredo addresses are never public.
func publicAddr(a netip.Addr) bool {
	a = a.WithZone("").Unmap()
	if a.Is6() {
		var ok bool
		if a, ok = embeddedIPv4(a); !ok {
			return false
		}
	}
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsMulticast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// SafeClient returns the client for client metadata documents (Ruling 15): https only, every resolved address
// checked before the connection (so DNS rebinding cannot pass), no proxy, no redirects, 5 s timeout,
// User-Agent npme/<version>. The caller caps the body.
func SafeClient(version string) *http.Client { return safeClient(version, nil, netip.AddrPort{}) }

// safeClient is SafeClient with an own TLS config (nil = system roots) and one address the dial check lets through
// (tests only; the zero value allows none).
func safeClient(version string, tlsConf *tls.Config, allow netip.AddrPort) *http.Client {
	d := &net.Dialer{
		Timeout: cimdTimeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return errBlockedAddress
			}
			if allow.IsValid() && ap == allow {
				return nil
			}
			if !publicAddr(ap.Addr()) {
				return errBlockedAddress
			}
			return nil
		},
	}
	if tlsConf != nil {
		tlsConf = tlsConf.Clone()
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		TLSClientConfig:       tlsConf,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   cimdTimeout,
		ResponseHeaderTimeout: cimdTimeout,
		MaxIdleConns:          8,
		IdleConnTimeout:       90 * time.Second,
	}
	return &http.Client{
		Transport:     safeTransport{next: tr, ua: "npme/" + version},
		Timeout:       cimdTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// safeTransport refuses non-https URLs and sets the User-Agent.
type safeTransport struct {
	next http.RoundTripper
	ua   string
}

func (t safeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, errBlockedAddress
	}
	r = r.Clone(r.Context())
	r.Header.Set("User-Agent", t.ua)
	return t.next.RoundTrip(r)
}
