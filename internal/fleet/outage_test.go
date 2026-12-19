package fleet

import (
	"slices"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

func TestOutageSingleInstance(t *testing.T) {
	o := &outageTracker{delay: 3 * time.Minute, window: time.Minute}
	down := map[string]time.Time{"a": t0}
	if p, r, own := o.Tick(t0.Add(time.Minute), down, 1); p != nil || r != nil || own != nil {
		t.Fatalf("before delay: %v %v %v", p, r, own)
	}
	if p, _, _ := o.Tick(t0.Add(4*time.Minute), down, 1); !slices.Equal(p, []string{"a"}) {
		t.Fatalf("after delay: %v", p)
	}
	if p, _, _ := o.Tick(t0.Add(5*time.Minute), down, 1); p != nil {
		t.Fatalf("published twice: %v", p)
	}
	if p, r, own := o.Tick(t0.Add(6*time.Minute), map[string]time.Time{}, 1); p != nil || !slices.Equal(r, []string{"a"}) || own != nil {
		t.Fatalf("back online: %v %v %v", p, r, own)
	}
}

func TestOutageAllDownIsOwn(t *testing.T) {
	o := &outageTracker{delay: 3 * time.Minute, window: time.Minute}
	down := map[string]time.Time{"a": t0, "b": t0.Add(10 * time.Second), "c": t0.Add(20 * time.Second)}
	for _, at := range []time.Duration{4 * time.Minute, 10 * time.Minute} {
		if p, r, own := o.Tick(t0.Add(at), down, 3); p != nil || r != nil || own != nil {
			t.Fatalf("all down at +%v: %v %v %v", at, p, r, own)
		}
	}
	up := t0.Add(11 * time.Minute)
	p, r, own := o.Tick(up, map[string]time.Time{}, 3)
	if p != nil || r != nil || own == nil || !own[0].Equal(t0) || !own[1].Equal(up) {
		t.Fatalf("all back: %v %v %v", p, r, own)
	}
	// One instance stays down after the own outage: its delay counts from the end of the own outage.
	o2 := &outageTracker{delay: 3 * time.Minute, window: time.Minute}
	o2.Tick(t0.Add(4*time.Minute), down, 3)
	late := map[string]time.Time{"c": t0.Add(20 * time.Second)}
	if p, _, own := o2.Tick(up, late, 3); p != nil || own == nil {
		t.Fatalf("first back: %v %v", p, own)
	}
	if p, _, _ := o2.Tick(up.Add(3*time.Minute), late, 3); !slices.Equal(p, []string{"c"}) {
		t.Fatalf("still down after the own outage: %v", p)
	}
}

func TestOutagePartial(t *testing.T) {
	o := &outageTracker{delay: 3 * time.Minute, window: time.Minute}
	down := map[string]time.Time{"a": t0, "b": t0.Add(5 * time.Second)}
	p, _, own := o.Tick(t0.Add(4*time.Minute), down, 3)
	if !slices.Equal(p, []string{"a", "b"}) || own != nil {
		t.Fatalf("partial: %v %v", p, own)
	}
}

func TestOutageOwnIgnoresLongOffline(t *testing.T) {
	o := &outageTracker{delay: 3 * time.Minute, window: time.Minute}
	aDown := t0.Add(-time.Hour)
	if p, _, _ := o.Tick(t0, map[string]time.Time{"a": aDown}, 3); !slices.Equal(p, []string{"a"}) {
		t.Fatalf("a not published: %v", p)
	}
	drop := t0.Add(10 * time.Minute)
	down := map[string]time.Time{"a": aDown, "b": drop, "c": drop.Add(20 * time.Second)}
	for _, at := range []time.Duration{4 * time.Minute, 30 * time.Minute} {
		if p, r, own := o.Tick(drop.Add(at), down, 3); p != nil || r != nil || own != nil {
			t.Fatalf("own outage at +%v: %v %v %v", at, p, r, own)
		}
	}
	up := drop.Add(31 * time.Minute)
	p, r, own := o.Tick(up, map[string]time.Time{"a": aDown}, 3)
	if p != nil || r != nil || own == nil || !own[0].Equal(drop) || !own[1].Equal(up) {
		t.Fatalf("back: %v %v %v", p, r, own)
	}
	if !o.published["a"] {
		t.Fatal("a must stay published")
	}
}
