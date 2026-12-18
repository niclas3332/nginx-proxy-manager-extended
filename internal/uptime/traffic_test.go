package uptime

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestTrafficOutcome(t *testing.T) {
	c := TrafficConfig{MinPercent: 20, MinBaseline: 100}
	for _, tc := range []struct {
		name     string
		current  int64
		baseline float64
		ok       bool
		err      string
	}{
		{"baseline too small", 0, 99.4, true, ""},
		{"exactly the share", 40, 200, true, ""},
		{"below the share", 39, 200, false, "traffic low: 39 requests in the last hour, usually 200"},
		{"nothing", 0, 150.6, false, "traffic low: 0 requests in the last hour, usually 151"},
	} {
		o := trafficOutcome(c, tc.current, tc.baseline)
		if o.OK != tc.ok || o.Error != tc.err || o.Unknown || o.MS != -1 {
			t.Errorf("%s: %+v", tc.name, o)
		}
	}

	m := DefaultMonitor(TypeTraffic)
	m.HostID = "h1"
	if o := (&Prober{}).Check(context.Background(), m); !o.Unknown || o.Error != "analytics storage is off" {
		t.Fatalf("no source: %+v", o)
	}
	p := &Prober{Traffic: func(context.Context, string, time.Time) (int64, float64, error) { return 0, 0, errors.New("db") }}
	if o := p.Check(context.Background(), m); !o.Unknown || o.Error != "analytics query failed" {
		t.Fatalf("query error: %+v", o)
	}
	if m.Interval != trafficInterval || m.FailureThreshold != 1 || m.Traffic.MinPercent != 20 || m.Traffic.MinBaseline != 100 {
		t.Fatalf("defaults: %+v %+v", m, m.Traffic)
	}
	m.HostID, m.Name = "", "t"
	if err := m.Normalize(); fieldOf(err) != "host_id" {
		t.Fatalf("without host: %v", err)
	}
}

// A traffic check publishes uptime.traffic_low when it goes down and only resolves it when traffic is back.
func TestTrafficEvents(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
		clock := &fakeClock{t: t0}
		e := &schedEnv{t: t, ctx: context.Background(), st: st, repo: NewRepo(st, clock.now), clock: clock, sc: &script{t: t, q: map[string][]Outcome{}}}
		m := DefaultMonitor(TypeTraffic)
		m.Name, m.HostID = "shop traffic", "h1"
		m = e.monitor(m)
		pub := &recPub{}
		s, w := e.newScheduler(pub, nil)
		if err := s.load(e.ctx); err != nil {
			t.Fatal(err)
		}
		e.checkAt(s, w, t0, m.ID, Outcome{MS: -1, Error: "traffic low: 3 requests in the last hour, usually 400"})
		_, evs := pub.take()
		if len(evs) != 1 || evs[0].Type != events.TrafficLow || evs[0].Title != "Traffic low: shop traffic" ||
			!strings.Contains(evs[0].Message, "has low traffic since") || evs[0].HostIDs[0] != "h1" {
			t.Fatalf("down: %+v", evs)
		}
		e.clock.set(t0.Add(15 * time.Minute))
		s.flapTick(e.ctx)
		e.flush(w)
		if _, evs := pub.take(); len(evs) != 1 || evs[0].Type != events.TrafficLow || !evs[0].Repeat || evs[0].Title != "Traffic still low: shop traffic" {
			t.Fatalf("reminder: %+v", evs)
		}
		e.checkAt(s, w, t0.Add(20*time.Minute), m.ID, Outcome{OK: true, MS: -1})
		calls, evs := pub.take()
		if len(evs) != 0 || strings.Join(calls, "|") != "resolve uptime.traffic_low "+m.ID {
			t.Fatalf("recovery: %v %+v", calls, evs)
		}
	})
}
