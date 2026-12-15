package auth

import (
	"testing"
	"time"
)

// fail records one failed attempt for key if the limiter allows the attempt.
func fail(l *LoginLimiter, key string) {
	if done, _, ok := l.Reserve(key); ok {
		done(true)
	}
}

func TestLimiter(t *testing.T) {
	clock := newClock()
	l := NewLoginLimiter(clock.Now)
	for i := 0; i < 5; i++ {
		done, _, ok := l.Reserve("1.1.1.1")
		if !ok {
			t.Fatalf("blocked after %d failures", i)
		}
		done(true)
	}
	_, retry, ok := l.Reserve("1.1.1.1")
	if ok || retry <= 0 {
		t.Fatalf("ok=%v retry=%v, want blocked with retry>0", ok, retry)
	}
	done, _, ok := l.Reserve("2.2.2.2")
	if !ok {
		t.Fatal("other IP must not be blocked")
	}
	done(false)
	clock.Add(15 * time.Minute)
	done, _, ok = l.Reserve("1.1.1.1")
	if !ok {
		t.Fatal("still blocked after 15 minutes")
	}
	done(false)

	for i := 0; i < 5; i++ {
		fail(l, "1.1.1.1")
	}
	l.Reset("1.1.1.1")
	done, _, ok = l.Reserve("1.1.1.1")
	if !ok {
		t.Fatal("blocked after Reset")
	}
	done(false)
}

func TestLimiterSweepsExpiredEntries(t *testing.T) {
	clock := newClock()
	l := NewLoginLimiter(clock.Now)
	for i := 0; i < 20; i++ {
		fail(l, "1.1.1.1") // capped at loginMaxFailures
	}
	fail(l, "2.2.2.2")
	if got := len(l.fails["1.1.1.1"]); got != loginMaxFailures {
		t.Fatalf("list length = %d, want %d", got, loginMaxFailures)
	}
	clock.Add(15 * time.Minute)
	fail(l, "3.3.3.3") // triggers the sweep; neither old IP is accessed again
	if len(l.fails) != 1 {
		t.Fatalf("map has %d entries, want 1 (only 3.3.3.3)", len(l.fails))
	}
}
