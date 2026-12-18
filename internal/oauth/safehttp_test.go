package oauth

import (
	"net/netip"
	"testing"
)

func TestPublicAddrTeredo(t *testing.T) {
	// The Teredo address of the client 192.0.2.45: a Teredo relay connects to that IPv4 address.
	if publicAddr(netip.MustParseAddr("2001:0:4136:e378:8000:63bf:3fff:fdd2")) {
		t.Fatal("Teredo address allowed")
	}
}
