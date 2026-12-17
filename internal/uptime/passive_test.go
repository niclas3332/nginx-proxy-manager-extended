package uptime

import (
	"testing"
	"time"
)

func TestPassive(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 30, 0, time.UTC)
	tr := NewTracker(func() time.Time { return now })
	ts := now.UnixMilli()
	for i := range 20 {
		tr.ObserveUpstream("h1", ts, i < 12, 100)
	}
	w := tr.Window("h1", 5)
	if w.Requests != 20 || w.Errors != 12 || w.AvgMS != 100 {
		t.Fatalf("window %+v", w)
	}
	cfg := PassiveConfig{ErrorRatePercent: 50, MinRequests: 10, WindowMinutes: 5}
	if o := passiveOutcome(cfg, w); o.OK || o.Error != "error rate 60% (12 of 20 requests)" || o.MS != 100 {
		t.Fatalf("outcome %+v", o)
	}
	if o := passiveOutcome(cfg, Window{Requests: 5, Errors: 5, AvgMS: -1}); !o.OK || o.Error != "" {
		t.Fatalf("below min_requests: %+v", o)
	}

	tr.ObserveUpstream("h1", now.Add(-2*time.Hour).UnixMilli(), true, 5)
	if w := tr.Window("h1", 60); w.Requests != 20 {
		t.Fatalf("old observation counted: %+v", w)
	}

	now = now.Add(6 * time.Minute)
	if w := tr.Window("h1", 5); w.Requests != 0 || w.AvgMS != -1 {
		t.Fatalf("window after 6 min %+v", w)
	}
	if w := tr.Window("h1", 10); w.Requests != 20 {
		t.Fatalf("10 min window %+v", w)
	}

	tr.SetHosts(map[string]bool{"h2": true})
	if w := tr.Window("h1", 10); w.Requests != 0 {
		t.Fatalf("window of a removed host %+v", w)
	}
}
