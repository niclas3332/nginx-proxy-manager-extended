package uptime

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// TestRemoteRunner: two definitions are probed (with their secrets) and their results arrive in one batch; Pause stops
// probing and drops what was queued; Set(nil) drops every definition.
func TestRemoteRunner(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	var (
		mu     sync.Mutex
		probed []Monitor
	)
	probe := func(_ context.Context, m Monitor) Outcome {
		mu.Lock()
		probed = append(probed, m)
		mu.Unlock()
		if m.Type == TypeTCP {
			return Outcome{MS: -1, Error: "connection refused"}
		}
		return Outcome{OK: true, MS: 12, StatusCode: 200}
	}
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(probed) }
	r := newRemoteRunner(probe, func() time.Time { return now }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.jitter = func(time.Duration) time.Duration { return 0 }

	defs := []ProbeDef{
		{ID: "m-http", Name: "Shop", Type: TypeHTTP, IntervalMS: 60000, TimeoutMS: 10000, HTTP: &ProbeHTTP{
			HTTPConfig: HTTPConfig{URL: "https://shop.example.test/health", Headers: []HTTPHeader{{Name: "X-Api-Key", Value: "key-123", Secret: true}},
				BasicAuthUser: "probe"}, BasicAuthPassword: "pw-456"}},
		{ID: "m-tcp", Name: "DB", Type: TypeTCP, IntervalMS: 30000, TimeoutMS: 5000, TCP: &TCPConfig{Host: "db.example.test", Port: 5432}},
	}
	r.Resume()
	r.Set(defs)
	r.startDue(ctx)
	r.workers.Wait()
	r.flush()
	var batch []RemoteResult
	select {
	case batch = <-r.Results():
	default:
		t.Fatal("no batch")
	}
	if len(batch) != 2 {
		t.Fatalf("batch %+v", batch)
	}
	got := map[string]RemoteResult{}
	for _, x := range batch {
		got[x.MonitorID] = x
	}
	if h := got["m-http"]; !h.OK || h.MS != 12 || h.StatusCode != 200 || !h.At.Equal(now) {
		t.Fatalf("http result %+v", h)
	}
	if c := got["m-tcp"]; c.OK || c.Error != "connection refused" {
		t.Fatalf("tcp result %+v", c)
	}
	for _, m := range probed {
		if m.Type == TypeHTTP && (m.HTTP.Headers[0].Value != "key-123" || m.HTTP.BasicAuthPassword != "pw-456") {
			t.Fatalf("the probe did not get the secrets: %+v", m.HTTP)
		}
	}

	// not due again before the interval; Set with the same definitions keeps the due time
	r.Set(defs)
	r.startDue(ctx)
	r.workers.Wait()
	if count() != 2 {
		t.Fatalf("probed again before the interval: %d", count())
	}

	// paused: nothing is probed, queued results are dropped
	now = now.Add(2 * time.Minute)
	r.Pause()
	r.startDue(ctx)
	r.workers.Wait()
	r.flush()
	if count() != 2 || len(r.Results()) != 0 {
		t.Fatalf("probed while paused: %d", count())
	}
	if !r.CheckNow("m-http") || r.CheckNow("other") {
		t.Fatal("CheckNow")
	}

	// Set(nil) drops every definition
	r.Resume()
	r.Set(nil)
	now = now.Add(5 * time.Minute)
	r.startDue(ctx)
	r.workers.Wait()
	r.flush()
	if count() != 2 || len(r.entries) != 0 || len(r.Results()) != 0 {
		t.Fatalf("after Set(nil): probed %d, entries %d", count(), len(r.entries))
	}
}

// A probe definition carries the secrets of the monitor and normalizes like it; an invalid one is refused.
func TestProbeDefRoundTrip(t *testing.T) {
	m := DefaultMonitor(TypeHTTP)
	m.ID, m.Name = "m1", "Shop"
	m.HTTP.URL = "https://shop.example.test/"
	m.HTTP.Headers = []HTTPHeader{{Name: "X-Api-Key", Value: "key-123", Secret: true}}
	m.HTTP.BasicAuthUser, m.HTTP.BasicAuthPassword = "probe", "pw-456"
	m.CheckFrom = CheckFrom{Mode: CheckAll}
	if err := m.Normalize(); err != nil {
		t.Fatal(err)
	}
	got, err := probeDefOf(m).Monitor()
	if err != nil {
		t.Fatal(err)
	}
	if got.HTTP.Headers[0].Value != "key-123" || got.HTTP.BasicAuthPassword != "pw-456" || got.Interval != m.Interval {
		t.Fatalf("round trip %+v", got.HTTP)
	}
	bad := probeDefOf(m)
	bad.Type = TypePassive
	if _, err := bad.Monitor(); err == nil {
		t.Fatal("a passive probe definition was accepted")
	}
}
