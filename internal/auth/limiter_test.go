package auth

import (
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	clock := newClock()
	l := NewLoginLimiter(clock.Now)
	for i := 0; i < 5; i++ {
		if ok, _ := l.Allowed("1.1.1.1"); !ok {
			t.Fatalf("blocked after %d failures", i)
		}
		l.Fail("1.1.1.1")
	}
	ok, retry := l.Allowed("1.1.1.1")
	if ok || retry <= 0 {
		t.Fatalf("ok=%v retry=%v, want blocked with retry>0", ok, retry)
	}
	if ok, _ := l.Allowed("2.2.2.2"); !ok {
		t.Fatal("other IP must not be blocked")
	}
	clock.Add(15 * time.Minute)
	if ok, _ := l.Allowed("1.1.1.1"); !ok {
		t.Fatal("still blocked after 15 minutes")
	}

	for i := 0; i < 5; i++ {
		l.Fail("1.1.1.1")
	}
	l.Reset("1.1.1.1")
	if ok, _ := l.Allowed("1.1.1.1"); !ok {
		t.Fatal("blocked after Reset")
	}
}

func TestLimiterSweepsExpiredEntries(t *testing.T) {
	clock := newClock()
	l := NewLoginLimiter(clock.Now)
	for i := 0; i < 20; i++ {
		l.Fail("1.1.1.1") // capped at loginMaxFailures
	}
	l.Fail("2.2.2.2")
	if got := len(l.fails["1.1.1.1"]); got != loginMaxFailures {
		t.Fatalf("list length = %d, want %d", got, loginMaxFailures)
	}
	clock.Add(15 * time.Minute)
	l.Fail("3.3.3.3") // triggers the sweep; neither old IP is accessed again
	if len(l.fails) != 1 {
		t.Fatalf("map has %d entries, want 1 (only 3.3.3.3)", len(l.fails))
	}
}
