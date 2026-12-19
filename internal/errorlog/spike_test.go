package errorlog

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// recPub records Publish and Resolve calls in order.
type recPub struct {
	mu     sync.Mutex
	calls  []string
	events []events.Event
}

func (p *recPub) Publish(e events.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, "publish "+e.Type)
	p.events = append(p.events, e)
}

func (p *recPub) Resolve(typ, key string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, "resolve "+typ+" "+key)
}

// take returns the calls and events since the last take.
func (p *recPub) take() ([]string, []events.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, e := p.calls, p.events
	p.calls, p.events = nil, nil
	return c, e
}

type spikeEnv struct {
	t    *testing.T
	s    *Service
	clk  *fakeClock
	pub  *recPub
	st   *store.Store
	conn int64
}

func newSpikeEnv(t *testing.T, st *store.Store, start time.Time) *spikeEnv {
	t.Helper()
	clk := &fakeClock{t: start}
	pub := &recPub{}
	s := New(Options{Store: st, Events: pub, Now: clk.now})
	if err := s.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.SetHosts(hosts.State{Hosts: []hosts.Host{
		{ID: "h1", Name: "shop.example.test", Kind: hosts.KindProxy, Enabled: true},
		{ID: "h2", Name: "flaky.example.test", Kind: hosts.KindProxy, Enabled: true},
		{ID: "h3", Name: "small.example.test", Kind: hosts.KindProxy, Enabled: true},
	}})
	return &spikeEnv{t: t, s: s, clk: clk, pub: pub, st: st}
}

// traffic feeds n requests of host in minute m (unix minutes), errs of them 502. With refused every 502 gets a
// "connection refused" error line, else it has the upstream status 500.
func (e *spikeEnv) traffic(m int64, host string, n, errs int, refused bool) {
	e.clk.set(time.UnixMilli(m*60000 + 30000).UTC())
	ts := e.clk.now().UnixMilli()
	for i := range n {
		e.conn++
		r := &analytics.Request{TS: ts, HostID: host, Domain: "x.example.test", Method: "GET", Path: "/", Status: 200, PID: 21, Conn: e.conn}
		if i < errs {
			r.Status = 502
			if refused {
				e.s.HandleDatagram(errLine(21, e.conn, refusedMsg))
			} else {
				r.UpstreamStatus = 500
			}
		}
		e.s.Observe(r)
	}
	e.s.finalize(time.Time{})
}

// eval runs the evaluation of minute m (5 s after its start).
func (e *spikeEnv) eval(m int64) {
	e.clk.set(time.UnixMilli(m*60000 + 5000).UTC())
	e.s.evaluateAll(context.Background())
}

func (e *spikeEnv) open() []Incident {
	e.t.Helper()
	l, err := e.s.repo.Open(context.Background(), e.st.DB)
	if err != nil {
		e.t.Fatal(err)
	}
	return l
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestSpike(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	m0 := t0.Add(2*time.Hour).UnixMilli() / 60000

	// history feeds 120 minutes from minute m0: h1 1 %, h2 50 %, h3 without errors.
	history := func(e *spikeEnv) {
		for m := m0; m < m0+120; m++ {
			e.traffic(m, "h1", 100, 1, false)
			e.traffic(m, "h2", 100, 50, false)
			e.traffic(m, "h3", 10, 0, false)
		}
		e.eval(m0 + 120)
	}

	st := openStore(t)
	e := newSpikeEnv(t, st, t0)
	history(e)
	if calls, _ := e.pub.take(); len(calls) != 0 || len(e.open()) != 0 {
		t.Fatalf("history: calls %v", calls)
	}

	// Five minutes: h1 30 % (connection refused), h2 60 %, h3 one error per minute, the default server 100 %.
	for m := m0 + 120; m < m0+125; m++ {
		e.traffic(m, "h1", 100, 30, true)
		e.traffic(m, "h2", 100, 60, false)
		e.traffic(m, "h3", 10, 1, false)
		e.traffic(m, "", 100, 100, false)
	}
	e.eval(m0 + 125)
	calls, evs := e.pub.take()
	if !slices.Equal(calls, []string{"resolve errors.spike_ended h1", "publish errors.spike"}) {
		t.Fatalf("open: calls %v", calls)
	}
	ev := evs[0]
	if ev.Key != "h1" || !slices.Equal(ev.HostIDs, []string{"h1"}) || ev.Fields["error_rate"] != "30.0" ||
		ev.Fields["baseline_rate"] != "1.0" || ev.Fields["top_cause"] != "upstream_refused" || ev.Fields["errors"] != "150" ||
		ev.Fields["requests"] != "500" || ev.Title != "Error spike: shop.example.test" || ev.Path != "/errors/incidents" {
		t.Fatalf("spike event = %+v", ev)
	}
	if want := "30.0 % of the requests to shop.example.test failed in the last 5 minutes (150 of 500), usually 1.0 %. " +
		"Most common cause: Connection refused."; ev.Message != want {
		t.Fatalf("message = %q", ev.Message)
	}
	inc := e.open()
	if len(inc) != 1 || inc[0].HostID != "h1" || inc[0].PeakBP != 3000 || inc[0].BaselineBP != 100 || inc[0].TopCause != "upstream_refused" {
		t.Fatalf("incidents = %+v", inc)
	}
	if e.s.OpenSpikes() != 1 {
		t.Fatalf("open spikes = %d", e.s.OpenSpikes())
	}
	peakAt := time.UnixMilli((m0 + 125) * 60000).UTC()
	if !inc[0].PeakAt.Equal(peakAt) {
		t.Fatalf("peak_at = %v, want %v", inc[0].PeakAt, peakAt)
	}

	// 14 quiet minutes: the window holds spike minutes for 4 evaluations, then 10 evaluations without the condition.
	for i := int64(1); i <= 14; i++ {
		m := m0 + 124 + i
		e.traffic(m, "h1", 100, 1, false)
		e.eval(m + 1)
		calls, evs := e.pub.take()
		if i < 14 {
			if len(calls) != 0 || len(e.open()) != 1 {
				t.Fatalf("quiet minute %d: calls %v", i, calls)
			}
			continue
		}
		if !slices.Equal(calls, []string{"resolve errors.spike h1", "publish errors.spike_ended"}) || evs[0].Key != "h1" ||
			evs[0].Fields["peak_rate"] != "30.0" || evs[0].Fields["peak_at"] != peakAt.Format(time.RFC3339) ||
			!strings.Contains(evs[0].Message, "Peak: 30.0 % of the requests failed at "+peakAt.Format("15:04")+" UTC") {
			t.Fatalf("close: calls %v events %+v", calls, evs)
		}
	}
	if len(e.open()) != 0 || e.s.OpenSpikes() != 0 {
		t.Fatal("incident still open")
	}
	l, err := e.s.Incidents(context.Background(), IncidentFilter{})
	if err != nil || len(l) != 1 || l[0].HostName != "shop.example.test" || l[0].EndedAt.IsZero() || l[0].Errors < 150 {
		t.Fatalf("incidents = %+v %v", l, err)
	}

	// A new burst opens again; the minutes of the first incident are not in its baseline.
	for m := m0 + 140; m < m0+145; m++ {
		e.traffic(m, "h1", 100, 30, true)
	}
	e.eval(m0 + 145)
	if calls, _ := e.pub.take(); len(calls) != 2 {
		t.Fatalf("second burst: calls %v", calls)
	}
	if inc := e.open(); len(inc) != 1 || inc[0].BaselineBP != 100 {
		t.Fatalf("second incident = %+v", inc)
	}

	t.Run("restart", func(t *testing.T) {
		r := newSpikeEnv(t, st, time.UnixMilli((m0+146)*60000).UTC())
		if calls, _ := r.pub.take(); len(calls) != 0 || r.s.OpenSpikes() != 1 {
			t.Fatalf("load: calls %v, open %d", calls, r.s.OpenSpikes())
		}
		for i := int64(1); i <= 10; i++ {
			r.eval(m0 + 146 + i)
			calls, _ := r.pub.take()
			if i < 10 && len(calls) != 0 {
				t.Fatalf("evaluation %d: calls %v", i, calls)
			}
			if i == 10 && !slices.Equal(calls, []string{"resolve errors.spike h1", "publish errors.spike_ended"}) {
				t.Fatalf("close after restart: calls %v", calls)
			}
		}
		if len(r.open()) != 0 {
			t.Fatal("incident still open after restart")
		}
	})

	t.Run("warm-up", func(t *testing.T) {
		start := time.Date(2026, 12, 17, 0, 0, 30, 0, time.UTC)
		w := newSpikeEnv(t, openStore(t), start)
		base := start.UnixMilli() / 60000
		for i := int64(1); i <= 30; i++ {
			if (i >= 5 && i <= 9) || (i >= 26 && i <= 30) {
				w.traffic(base+i, "h1", 10, 5, false)
			}
			w.eval(base + i + 1)
			calls, _ := w.pub.take()
			if i < 30 && len(calls) != 0 {
				t.Fatalf("evaluation at minute %d: calls %v", i+1, calls)
			}
			if i == 30 && !slices.Equal(calls, []string{"resolve errors.spike_ended h1", "publish errors.spike"}) {
				t.Fatalf("evaluation at minute 31: calls %v", calls)
			}
		}
	})

	t.Run("open incidents not loaded at start", func(t *testing.T) {
		// Load failed (here: never ran), so the open row of h1 is not in memory. The evaluation adopts it before it
		// opens anything: the burst continues that incident instead of opening a second one.
		lst := openStore(t)
		old := Incident{HostID: "h1", StartedAt: t0, PeakBP: 2000}
		if err := NewRepo(lst, time.Now).Insert(context.Background(), lst.DB, &old); err != nil {
			t.Fatal(err)
		}
		clk, pub := &fakeClock{t: t0}, &recPub{}
		l := &spikeEnv{t: t, s: New(Options{Store: lst, Events: pub, Now: clk.now}), clk: clk, pub: pub, st: lst}
		l.s.SetHosts(hosts.State{Hosts: []hosts.Host{{ID: "h1", Name: "shop.example.test", Kind: hosts.KindProxy, Enabled: true}}})
		for m := m0; m < m0+120; m++ {
			l.traffic(m, "h1", 100, 1, false)
		}
		for m := m0 + 120; m < m0+125; m++ {
			l.traffic(m, "h1", 100, 30, true)
		}
		l.eval(m0 + 125)
		if inc := l.open(); len(inc) != 1 || inc[0].ID != old.ID || l.s.OpenSpikes() != 1 {
			t.Fatalf("open incidents = %+v, open spikes %d", inc, l.s.OpenSpikes())
		}
		if calls, _ := l.pub.take(); len(calls) != 0 {
			t.Fatalf("calls %v", calls)
		}
	})

	t.Run("spike detection off", func(t *testing.T) {
		d := newSpikeEnv(t, openStore(t), t0)
		set := DefaultSettings()
		set.SpikeDetection = false
		if _, err := d.s.UpdateSettings(context.Background(), authz.Principal{}, "", set, false); err != nil {
			t.Fatal(err)
		}
		history(d)
		for m := m0 + 120; m < m0+125; m++ {
			d.traffic(m, "h1", 100, 30, true)
		}
		d.eval(m0 + 125)
		if calls, _ := d.pub.take(); len(calls) != 0 || len(d.open()) != 0 {
			t.Fatalf("calls %v", calls)
		}
	})

	t.Run("seeded from analytics", func(t *testing.T) {
		// A restart with analytics: the last 24 h come from the hourly rollups (h1 at 1 %), so a burst right after
		// the start opens an incident without the 30-minute warm-up.
		start := time.UnixMilli(m0 * 60000).UTC()
		lst := openStore(t)
		clk, pub := &fakeClock{t: start}, &recPub{}
		var asked [2]time.Time
		hist := func(_ context.Context, from, to time.Time) ([]analytics.HostHour, error) {
			asked = [2]time.Time{from, to}
			var out []analytics.HostHour
			for h := from; h.Before(to); h = h.Add(time.Hour) {
				out = append(out, analytics.HostHour{HostID: "h1", Hour: h.UnixMilli(), Requests: 6000, Errors: 60},
					analytics.HostHour{HostID: "", Hour: h.UnixMilli(), Requests: 6000, Errors: 6000})
			}
			return out, nil
		}
		sd := &spikeEnv{t: t, s: New(Options{Store: lst, Events: pub, Now: clk.now, History: hist}), clk: clk, pub: pub, st: lst}
		if err := sd.s.Load(context.Background()); err != nil {
			t.Fatal(err)
		}
		if !asked[1].Equal(start) || start.Sub(asked[0]) < 24*time.Hour-time.Minute {
			t.Fatalf("history range = %v", asked)
		}
		sd.s.SetHosts(hosts.State{Hosts: []hosts.Host{{ID: "h1", Name: "shop.example.test", Kind: hosts.KindProxy, Enabled: true}}})
		for m := m0; m < m0+5; m++ {
			sd.traffic(m, "h1", 100, 30, true)
		}
		sd.eval(m0 + 5)
		if calls, _ := sd.pub.take(); !slices.Equal(calls, []string{"resolve errors.spike_ended h1", "publish errors.spike"}) {
			t.Fatalf("calls %v", calls)
		}
		if inc := sd.open(); len(inc) != 1 || inc[0].BaselineBP != 100 {
			t.Fatalf("incidents = %+v", inc)
		}
	})

	t.Run("seed leaves the window empty", func(t *testing.T) {
		// A restart 30 minutes into an hour whose rollup holds an outage (50 % errors): the spread-out hour must not
		// fill the first window, so no spike opens from seeded data alone.
		start := time.UnixMilli((m0 + 30) * 60000).UTC()
		lst := openStore(t)
		clk, pub := &fakeClock{t: start}, &recPub{}
		hist := func(_ context.Context, from, to time.Time) ([]analytics.HostHour, error) {
			var out []analytics.HostHour
			for h := from; h.Before(to); h = h.Add(time.Hour) {
				errs := int64(60)
				if h.Add(time.Hour).After(to) {
					errs = 3000
				}
				out = append(out, analytics.HostHour{HostID: "h1", Hour: h.UnixMilli(), Requests: 6000, Errors: errs})
			}
			return out, nil
		}
		sd := &spikeEnv{t: t, s: New(Options{Store: lst, Events: pub, Now: clk.now, History: hist}), clk: clk, pub: pub, st: lst}
		if err := sd.s.Load(context.Background()); err != nil {
			t.Fatal(err)
		}
		sd.s.SetHosts(hosts.State{Hosts: []hosts.Host{{ID: "h1", Name: "shop.example.test", Kind: hosts.KindProxy, Enabled: true}}})
		sd.eval(m0 + 31)
		if calls, _ := sd.pub.take(); len(calls) != 0 || len(sd.open()) != 0 {
			t.Fatalf("calls %v", calls)
		}
	})
}
