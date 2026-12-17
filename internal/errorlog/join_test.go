package errorlog

import (
	"bufio"
	"context"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

// fakeSink records stored rows; rows of host "hoff" are not stored. With block set, StoreErrors signals entered
// and waits for block to close.
type fakeSink struct {
	mu      sync.Mutex
	rows    []analytics.ErrorRow
	block   chan struct{}
	entered chan struct{}
	once    sync.Once
}

func (f *fakeSink) StoreErrors(ctx context.Context, rows []analytics.ErrorRow) error {
	if f.block != nil {
		f.once.Do(func() { close(f.entered) })
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows = append(f.rows, rows...)
	return nil
}

func (f *fakeSink) StoresRequests(hostID string) bool { return hostID != "hoff" }

func (f *fakeSink) stored() []analytics.ErrorRow {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]analytics.ErrorRow(nil), f.rows...)
}

const refusedMsg = "connect() failed (111: Connection refused) while connecting to upstream"

func errLine(pid int, conn int64, msg string) []byte {
	return fmt.Appendf(nil, `<187>Dec 17 10:00:00 npme_err: 2026/12/17 10:00:00 [error] %d#%d: *%d %s, client: 192.0.2.10, server: shop.example.test, request: "GET /api HTTP/1.1", upstream: "http://192.0.2.50:8080/api", host: "shop.example.test"`, pid, pid, conn, msg)
}

func metricValue(t *testing.T, m *metrics.Metrics, series string) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	sc := bufio.NewScanner(rec.Body)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), series+" "); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				t.Fatal(err)
			}
			return f
		}
	}
	t.Fatalf("series %s not found", series)
	return 0
}

func TestJoin(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	newEnv := func(t *testing.T) (*Service, *fakeClock, *fakeSink, *metrics.Metrics) {
		clk := &fakeClock{t: t0}
		sink := &fakeSink{}
		m := metrics.New()
		s := New(Options{Sink: sink, Now: clk.now, Metrics: m})
		s.SetHosts(hosts.State{Hosts: []hosts.Host{
			{ID: "h1", Name: "shop.example.test", Kind: hosts.KindProxy, Enabled: true, Domains: []string{"shop.example.test"}},
			{ID: "s1", Name: "postgres", Kind: hosts.KindStream, Enabled: true, Stream: &hosts.StreamConfig{Port: 5432, Protocol: "tcp"}},
			{ID: "hoff", Name: "off.example.test", Kind: hosts.KindProxy, Enabled: true, Domains: []string{"off.example.test"}},
		}})
		return s, clk, sink, m
	}
	req := func(host string, status, upstream int, conn int64) *analytics.Request {
		return &analytics.Request{TS: t0.UnixMilli(), HostID: host, Domain: host + ".example.test", Method: "GET", Path: "/api",
			Status: status, UpstreamStatus: upstream, UpstreamAddr: "192.0.2.50:8080", PID: 21, Conn: conn, RequestID: "r1", RequestMS: 12}
	}
	want := analytics.ErrorRow{TS: t0.UnixMilli(), HostID: "h1", Source: "request", Domain: "h1.example.test", Method: "GET", Path: "/api",
		Status: 502, UpstreamAddr: "192.0.2.50:8080", Cause: "upstream_refused", Message: refusedMsg, RequestID: "r1", RequestMS: 12}

	t.Run("error line first", func(t *testing.T) {
		s, _, _, _ := newEnv(t)
		s.HandleDatagram(errLine(21, 7, refusedMsg))
		s.Observe(req("h1", 502, 0, 7))
		if rows := s.finalize(t0.Add(time.Second)); len(rows) != 0 {
			t.Fatalf("finalized before the deadline: %+v", rows)
		}
		if rows := s.finalize(t0.Add(2 * time.Second)); len(rows) != 1 || rows[0] != want {
			t.Fatalf("rows = %+v", rows)
		}
	})

	t.Run("access line first", func(t *testing.T) {
		s, clk, _, _ := newEnv(t)
		s.Observe(req("h1", 502, 0, 7))
		clk.set(t0.Add(time.Second))
		s.HandleDatagram(errLine(21, 7, refusedMsg))
		if rows := s.finalize(t0.Add(2 * time.Second)); len(rows) != 1 || rows[0] != want {
			t.Fatalf("rows = %+v", rows)
		}
	})

	t.Run("fallback causes", func(t *testing.T) {
		s, _, _, _ := newEnv(t)
		s.Observe(req("h1", 504, 0, 1))
		s.Observe(req("h1", 500, 500, 2))
		s.Observe(req("h1", 404, 0, 3))
		s.Observe(req("h1", 200, 200, 4))
		rows := s.finalize(t0.Add(2 * time.Second))
		if len(rows) != 2 || rows[0].Cause != "upstream_timeout" || rows[1].Cause != "upstream_5xx" || rows[0].Message != "" {
			t.Fatalf("rows = %+v", rows)
		}
	})

	t.Run("stream and system rows", func(t *testing.T) {
		s, _, sink, _ := newEnv(t)
		s.HandleDatagram([]byte(`<187>Dec 17 10:00:00 npme_serr: 2026/12/17 10:00:00 [error] 21#21: *9 ` + refusedMsg +
			`, client: 192.0.2.10, server: 0.0.0.0:5432, upstream: "192.0.2.50:5432", bytes from/to client:0/0, bytes from/to upstream:0/0`))
		s.Publish(events.Event{Type: events.NginxReloadFailed, Message: "nginx did not load the new configuration (apply).",
			HostIDs: []string{"h1", "s1"}, Fields: map[string]string{"action": "apply", "stage": "config_test"}})
		s.Publish(events.Event{Type: events.CertOrderFailed, Message: "order failed"})
		s.Publish(events.Event{Type: events.LoginNewIP, Message: "new ip"})
		s.Resolve(events.NginxReloadFailed, "nginx")
		s.flush(ctx, false)
		got := sink.stored()
		if len(got) != 4 {
			t.Fatalf("stored %d rows: %+v", len(got), got)
		}
		st := got[0]
		if st.HostID != "s1" || st.Source != "stream" || st.Status != 0 || st.Cause != "upstream_refused" || st.Domain != "postgres" ||
			st.Method != "" || st.Path != "" || st.Message != refusedMsg || st.UpstreamAddr != "" {
			t.Fatalf("stream row = %+v", st)
		}
		for i, host := range []string{"h1", "s1"} {
			if r := got[1+i]; r.HostID != host || r.Source != "system" || r.Cause != "config_test_failed" || r.Message == "" {
				t.Fatalf("reload row %d = %+v", i, r)
			}
		}
		if r := got[3]; r.HostID != "" || r.Source != "system" || r.Cause != "certificate_failed" || r.Message != "order failed" {
			t.Fatalf("certificate row = %+v", r)
		}
	})

	t.Run("host without storage", func(t *testing.T) {
		s, _, sink, m := newEnv(t)
		s.Observe(req("hoff", 502, 0, 7))
		if rows := s.finalize(t0.Add(2 * time.Second)); len(rows) != 1 {
			t.Fatalf("rows = %+v", rows)
		}
		s.flush(ctx, false)
		if got := sink.stored(); len(got) != 0 {
			t.Fatalf("stored %+v", got)
		}
		if v := metricValue(t, m, `npme_errors_total{cause="bad_gateway"}`); v != 1 {
			t.Fatalf("bad_gateway count = %v", v)
		}
	})

	t.Run("bounded", func(t *testing.T) {
		s, _, sink, m := newEnv(t)
		for i := range maxHeld + 1 {
			s.Observe(req("h1", 500, 0, int64(i+1)))
		}
		s.mu.Lock()
		held := len(s.held)
		s.mu.Unlock()
		s.flush(ctx, false)
		if got := sink.stored(); held > maxHeld || len(got) != 1 || got[0].Cause != "nginx_error" {
			t.Fatalf("held %d, stored %+v", held, got)
		}
		if v := metricValue(t, m, `npme_errors_dropped_total{reason="held_full"}`); v != 1 {
			t.Fatalf("held_full = %v", v)
		}

		for i := range maxCauses + 1 {
			s.HandleDatagram(errLine(22, int64(i+1), refusedMsg))
		}
		s.mu.Lock()
		kept := len(s.causes)
		s.mu.Unlock()
		if kept > maxCauses {
			t.Fatalf("kept %d causes", kept)
		}
		if v := metricValue(t, m, `npme_error_log_lines_total{result="ignored"}`); v != 1 {
			t.Fatalf("ignored = %v", v)
		}

		sink.block, sink.entered = make(chan struct{}), make(chan struct{})
		runCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { s.RunStore(runCtx); close(done) }()
		cert := events.Event{Type: events.CertOrderFailed, Message: "order failed"}
		for range storeBatch {
			s.Publish(cert)
		}
		<-sink.entered // RunStore took those rows and waits in the sink
		for range maxBuffer + 1 {
			s.Publish(cert)
		}
		if v := metricValue(t, m, `npme_errors_dropped_total{reason="buffer_full"}`); v != 1 {
			t.Fatalf("buffer_full = %v", v)
		}
		close(sink.block)
		cancel()
		<-done
	})

	t.Run("shutdown", func(t *testing.T) {
		s, _, sink, _ := newEnv(t)
		for i := range 3 {
			s.Observe(req("h1", 502, 0, int64(i+1)))
		}
		runCtx, cancel := context.WithCancel(ctx)
		cancel()
		s.RunStore(runCtx)
		if got := sink.stored(); len(got) != 3 {
			t.Fatalf("stored %d rows, want 3", len(got))
		}
	})

	t.Run("hostile error line", func(t *testing.T) {
		s, _, sink, _ := newEnv(t)
		line := fmt.Sprintf(`<187>Dec 17 10:00:00 npme_err: 2026/12/17 10:00:00 [error] 21#21: *7 %s, client: 192.0.2.10, server: shop.example.test, request: "GET /%s", upstream: "http://evil.example.test/ HTTP/1.1", upstream: "http://192.0.2.50:8080/", host: "shop.example.test"`,
			refusedMsg, strings.Repeat("a", 2700))
		if len(line) < 3000 {
			t.Fatalf("line has %d bytes", len(line))
		}
		s.HandleDatagram([]byte(line))
		s.Observe(req("h1", 502, 0, 7))
		s.finalize(time.Time{})
		s.flush(ctx, false)
		got := sink.stored()
		if len(got) != 1 || len(got[0].Message) > 300 || strings.Contains(got[0].Message, "evil.example.test") ||
			got[0].UpstreamAddr != "192.0.2.50:8080" || got[0].Cause != "upstream_refused" {
			t.Fatalf("stored %+v", got)
		}
	})
}
