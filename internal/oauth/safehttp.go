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
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// nat64 is the well-known NAT64 prefix: its addresses carry an IPv4 address that a NAT64 gateway connects to.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// publicAddr reports whether a may be dialled by the CIMD client: global unicast and in no blocked range, also in its
// IPv4-mapped and NAT64 forms.
func publicAddr(a netip.Addr) bool {
	a = a.WithZone("").Unmap()
	if nat64.Contains(a) {
		b := a.As16()
		a = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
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
