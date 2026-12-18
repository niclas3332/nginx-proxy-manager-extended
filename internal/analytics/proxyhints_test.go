package analytics

import (
	"net/netip"
	"testing"
	"time"
)

// Requests with a forwarding header from an untrusted address are counted per address for 24 hours; a trusted
// address (trusted_proxy 1) never counts, and only addresses with enough requests are suggested.
func TestProxyHints(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	h := NewProxyHints(func() time.Time { return now })
	line := func(addr, trusted, fwd string, _ time.Time) Line {
		return Line{Msec: "1", Status: "200", RemoteAddr: addr, TrustedProxy: trusted, Fwd: fwd, BytesSent: "1", RequestLength: "1", RequestTime: "0"}
	}
	observe := func(l Line, at time.Time) {
		t.Helper()
		r, err := Normalize(l, &Snapshot{})
		if err != nil {
			t.Fatal(err)
		}
		r.TS = at.UnixMilli()
		h.Observe(&r)
	}
	for i := range 60 {
		observe(line("192.0.2.200", "0", "cf", now), now.Add(-time.Duration(i)*time.Minute))
		observe(line("192.0.2.10", "1", "cf", now), now) // trusted: Normalize drops fwd
		observe(line("192.0.2.11", "0", "", now), now)   // no header
	}
	for range 30 { // xff, but below the minimum within 24 hours (20 more are older)
		observe(line("2001:db8::1", "0", "xff", now), now)
	}
	for range 20 {
		observe(line("2001:db8::1", "0", "xff", now), now.Add(-25*time.Hour))
	}
	got := h.Suggestions(HintMinRequests)
	want := netip.MustParseAddr("192.0.2.200")
	if len(got) != 1 || got[0].Address != want || got[0].Header != ForwardedCF || got[0].Requests != 60 {
		t.Fatalf("suggestions = %+v", got)
	}
	if all := h.Suggestions(1); len(all) != 2 || all[1].Requests != 30 || all[1].Header != ForwardedXFF {
		t.Fatalf("all = %+v", all)
	}
}
