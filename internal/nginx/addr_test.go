package nginx

import (
	"net/netip"
	"slices"
	"testing"
)

func TestAddrNames(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"192.0.2.1", []string{"192.0.2.1", "::ffff:192.0.2.1"}},
		{"::ffff:192.0.2.1", []string{"192.0.2.1", "::ffff:192.0.2.1"}},
		{"2001:db8::1", []string{"2001:db8::1"}},
		{"2001:db8:0:0:1:0:0:1", []string{"2001:db8::1:0:0:1"}},
		{"2001:db8:0:1:1:1:1:1", []string{"2001:db8:0:1:1:1:1:1"}}, // one zero group is not compressed
		{"2001:db8:aaaa::", []string{"2001:db8:aaaa::"}},
		{"2001:DB8::A", []string{"2001:db8::a"}},
		{"::c000:201", []string{"::192.0.2.1"}}, // nginx dots IPv4-compatible tails, Go does not
	}
	for _, tc := range tests {
		if got := AddrNames(netip.MustParseAddr(tc.in)); !slices.Equal(got, tc.want) {
			t.Errorf("AddrNames(%s) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if got := AddrNames(netip.Addr{}); got != nil {
		t.Errorf("AddrNames(invalid) = %q, want nil", got)
	}
}
