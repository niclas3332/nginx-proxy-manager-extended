package api

import (
	"net/netip"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
)

// A public address that sends forwarding headers gets no ready profile (anyone could send them); local ones do.
func TestProxySuggestionPublicHasNoProfile(t *testing.T) {
	for _, tc := range []struct {
		addr   string
		public bool
	}{
		{"192.0.2.10", true}, {"2001:db8::1", true},
		{"172.18.0.5", false}, {"127.0.0.1", false}, {"100.64.1.2", false}, {"169.254.1.1", false},
		{"fd00::5", false}, {"::ffff:10.0.0.7", false},
	} {
		b := proxySuggestionBody(analytics.ProxyHint{Address: netip.MustParseAddr(tc.addr), Header: analytics.ForwardedCF})
		if b.Public != tc.public || (b.Profile == nil) != tc.public {
			t.Errorf("%s: public=%v profile=%v, want public=%v", tc.addr, b.Public, b.Profile, tc.public)
		}
		if b.Header != "CF-Connecting-IP" {
			t.Errorf("%s: header %q", tc.addr, b.Header)
		}
	}
}
