package analytics

import (
	"errors"
	"testing"
)

func TestLiveHub(t *testing.T) {
	l := NewLive(8, 3, 256)
	if l.Active() {
		t.Fatal("active without subscribers")
	}
	sub, err := l.Subscribe("a", Filter{Domain: "a.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !l.Active() {
		t.Fatal("not active with a subscriber")
	}
	l.Publish(RequestRow{Domain: "b.example.com", Path: "/b"})
	l.Publish(RequestRow{Domain: "a.example.com", Path: "/a"})
	if r := <-sub.C; r.Path != "/a" {
		t.Fatalf("got %q, want only the matching row", r.Path)
	}

	for range 300 {
		l.Publish(RequestRow{Domain: "a.example.com"})
	}
	if n := len(sub.C); n != 256 {
		t.Fatalf("buffered %d, want 256", n)
	}
	if n := sub.TakeDropped(); n != 44 {
		t.Fatalf("dropped %d, want 44", n)
	}
	if n := sub.TakeDropped(); n != 0 {
		t.Fatalf("dropped after take %d, want 0", n)
	}

	// At most 3 per key, 8 in total.
	subs := []*Subscription{sub}
	for _, key := range []string{"a", "a", "b", "c", "d", "e", "f"} {
		s, err := l.Subscribe(key, Filter{})
		if err != nil {
			t.Fatal(err)
		}
		subs = append(subs, s)
	}
	if _, err := l.Subscribe("a", Filter{}); !errors.Is(err, ErrTooManyStreams) {
		t.Fatalf("4th subscribe of a key: %v", err)
	}
	if _, err := l.Subscribe("z", Filter{}); !errors.Is(err, ErrTooManyStreams) {
		t.Fatalf("9th subscribe: %v", err)
	}
	subs[1].Close()
	subs[1].Close() // idempotent
	if s, err := l.Subscribe("a", Filter{}); err != nil {
		t.Fatalf("subscribe after a close: %v", err)
	} else {
		subs[1] = s
	}

	l.Close()
	l.Close() // idempotent
	for len(sub.C) > 0 {
		<-sub.C
	}
	if _, ok := <-sub.C; ok {
		t.Fatal("C open after Close")
	}
	if _, err := l.Subscribe("z", Filter{}); !errors.Is(err, ErrLiveClosed) {
		t.Fatalf("subscribe after Close: %v", err)
	}
	subs[2].Close() // after Live.Close: no double close
	if l.Active() {
		t.Fatal("active after Close")
	}
}
