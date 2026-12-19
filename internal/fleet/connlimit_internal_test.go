package fleet

import (
	"fmt"
	"testing"
	"time"
)

func TestConnectLimiterBounded(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	l := newConnectLimiter(func() time.Time { return now })
	for i := range connectMaxKeys + 500 {
		ip := fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)
		l.fail(addrKey(ip), keyKey(ip, "fp"))
	}
	if n := len(l.fails); n > connectMaxKeys+2 {
		t.Fatalf("map grew to %d", n)
	}
	// an address already in the table still counts
	first := addrKey("10.0.0.0")
	for range connectMaxPerAddr {
		l.fail(first)
	}
	if l.wait(first) == 0 {
		t.Fatal("known address not limited")
	}
	// after the window, a sweep frees the table and new keys are accepted again
	now = now.Add(connectWindow + 2*time.Second)
	l.fail(addrKey("192.0.2.1"))
	if len(l.fails) != 1 {
		t.Fatalf("after window: %d entries", len(l.fails))
	}
}

func TestConnectLimiterResetKey(t *testing.T) {
	now := time.Now()
	l := newConnectLimiter(func() time.Time { return now })
	l.fail(keyKey("1.1.1.1", "A"), keyKey("2.2.2.2", "A"), keyKey("1.1.1.1", "B"))
	l.resetKey("A")
	if len(l.fails) != 1 || l.fails[keyKey("1.1.1.1", "B")] == nil {
		t.Fatalf("%v", l.fails)
	}
}
