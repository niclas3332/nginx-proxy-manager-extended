package adminnet

import (
	"net/netip"
	"testing"
)

func TestGate(t *testing.T) {
	base, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	g := NewGate(base)
	for _, s := range []string{"192.168.1.5", "127.0.0.1"} {
		if !g.Allowed(netip.MustParseAddr(s)) {
			t.Errorf("network: %s should be allowed", s)
		}
	}
	g.Set(AccessLoopback)
	if g.Access() != AccessLoopback {
		t.Fatalf("access %q", g.Access())
	}
	if g.Allowed(netip.MustParseAddr("192.168.1.5")) {
		t.Error("loopback: 192.168.1.5 should be denied")
	}
	for _, s := range []string{"127.0.0.1", "::1"} {
		if !g.Allowed(netip.MustParseAddr(s)) {
			t.Errorf("loopback: %s should be allowed", s)
		}
	}
}
