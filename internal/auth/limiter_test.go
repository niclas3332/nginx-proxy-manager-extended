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
