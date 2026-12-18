package histimport

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// fakeCollector answers like accesslog-collector: /api/logs compares timestamp text like MongoDB ($gte/$lte), sorts
// newest first and applies limit. While block is set, a window starting at or after it waits until the client gives up.
type fakeCollector struct {
	mu       sync.Mutex
	docs     []map[string]any
	requests int
	block    string
	blocked  chan struct{}
}

func (f *fakeCollector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	var data []map[string]any
	switch r.URL.Path {
	case "/api/hosts":
		byHost := map[string]map[string]any{}
		for _, d := range f.docs {
			h, ts := d["http_host"].(string), d["timestamp"].(string)
			e := byHost[h]
			if e == nil {
				e = map[string]any{"http_host": h, "server_name": h, "request_count": 0, "first_seen": ts, "last_seen": ts}
				byHost[h] = e
				data = append(data, e)
			}
			e["request_count"] = e["request_count"].(int) + 1
			e["first_seen"] = min(e["first_seen"].(string), ts)
			e["last_seen"] = max(e["last_seen"].(string), ts)
		}
	case "/api/logs":
		f.requests++
		q := r.URL.Query()
		start, end := q.Get("startDate"), q.Get("endDate")
		limit, _ := strconv.Atoi(q.Get("limit"))
		if f.block != "" && start >= f.block {
			f.mu.Unlock()
			select {
			case f.blocked <- struct{}{}:
			default:
			}
			<-r.Context().Done()
			return
		}
		for _, d := range f.docs {
			if ts := d["timestamp"].(string); ts >= start && ts <= end {
				data = append(data, d)
			}
		}
		sort.SliceStable(data, func(i, j int) bool { return data[i]["timestamp"].(string) > data[j]["timestamp"].(string) })
		data = data[:min(len(data), limit)]
	default:
		f.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	f.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": data})
}

// testEnv is a running analytics service (raw rows kept 10 years, so the hourly retention never removes imported rows
// during a test) with host ha (a.example.test) and a stream host.
type testEnv struct {
	an    *analytics.Service
	cfg   *store.Store
	adb   *analytics.DB
	deps  *analytics.HistoryDeps
	state hosts.State
}

func newTestEnv(t *testing.T, driver config.DBDriver, dsn string) *testEnv {
	t.Helper()
	ctx := context.Background()
	cfg, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cfg.Close() })
	if err := analytics.SaveSettings(ctx, cfg, analytics.Settings{Privacy: "full", AnonymizeDays: 7, RawRetentionDays: 3650, Bots: "store"}); err != nil {
		t.Fatal(err)
	}
	adb, err := analytics.Open(ctx, driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adb.Close() })
	an, err := analytics.NewService(ctx, analytics.Options{DB: adb, Config: cfg, Metrics: metrics.New()})
	if err != nil {
		t.Fatal(err)
	}
	state := hosts.State{Hosts: []hosts.Host{
		{ID: "ha", Kind: hosts.KindProxy, Domains: []string{"a.example.test"}},
		{ID: "hs", Kind: hosts.KindStream},
	}}
	an.SetHosts(state)
	actx, astop := context.WithCancel(ctx)
	aran := make(chan struct{})
	go func() { an.Run(actx); close(aran) }()
	t.Cleanup(func() { astop(); <-aran })
	<-an.Ready()
	return &testEnv{an: an, cfg: cfg, adb: adb, deps: an.History(), state: state}
}

// start runs a history import service until the test ends.
func (e *testEnv) start(t *testing.T, limit int) *Service {
	t.Helper()
	hist := New(Options{Deps: e.deps, Hosts: func(context.Context) (hosts.State, error) { return e.state, nil },
		Audit: audit.NewLogger(e.cfg, time.Now), Limit: limit})
	hctx, hstop := context.WithCancel(context.Background())
	hran := make(chan struct{})
	go func() { hist.Run(hctx); close(hran) }()
	t.Cleanup(func() { hstop(); <-hran })
	return hist
}

// exec runs a statement through the analytics writer.
func (e *testEnv) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if err := e.deps.Writer.Exec(context.Background(), func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, e.adb.Rebind(q), args...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// seedRollupDay stores one day rollup row: npme has analytics data from that day on.
func (e *testEnv) seedRollupDay(t *testing.T, d time.Time) {
	t.Helper()
	e.exec(t, `INSERT INTO an_rollup_day (bucket, host_id, domain_id, country, status_class, bot,
requests, bytes_out, bytes_in, time_sum_ms, upstream_errors) VALUES (?, 'ha', 1, '', 2, 0, 1, 0, 0, 0, 0)`, d.UnixMilli())
}

// requestIDs returns the request IDs of the raw rows, sorted.
func (e *testEnv) requestIDs(t *testing.T) []string {
	t.Helper()
	rows, err := e.adb.R.QueryContext(context.Background(), "SELECT request_id FROM an_requests ORDER BY request_id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		out = append(out, id)
	}
	return out
}

// rolledUp returns the requests of the day rollups before the given time.
func (e *testEnv) rolledUp(t *testing.T, before time.Time) int {
	t.Helper()
	var n sql.NullInt64
	if err := e.adb.R.QueryRowContext(context.Background(), e.adb.Rebind("SELECT SUM(requests) FROM an_rollup_day WHERE bucket < ?"),
		before.UnixMilli()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return int(n.Int64)
}

// waitJob polls until the job is no longer running.
func waitJob(t *testing.T, hist *Service) Job {
	t.Helper()
	for range 6000 {
		if _, j := hist.Status(); j != nil && j.State != StateRunning {
			return *j
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the job did not end")
	return Job{}
}

// add appends a document of a GET request.
func (f *fakeCollector) add(ts, host, id string) {
	f.docs = append(f.docs, testDoc(ts, host, id, "access-"+strconv.Itoa(len(f.docs))+".log"))
}

func testDoc(ts, host, id, sourceFile string) map[string]any {
	return map[string]any{"timestamp": ts, "http_host": host, "server_name": host, "request_id": id, "source_file": sourceFile,
		"remote_addr": "192.0.2.10", "request_method": "GET", "request_uri": "/x?id=1", "status": "200", "bytes_sent": 512,
		"request_time": "0.010", "http_user_agent": "Mozilla/5.0"}
}

// storeRow stores the document as a row of host ha (rolled up when rollup is set), like a live row or a part of a day
// that a stopped job left.
func (e *testEnv) storeRow(t *testing.T, doc map[string]any, rollup bool) {
	t.Helper()
	ctx := context.Background()
	b, _ := json.Marshal(doc)
	var cd analytics.CollectorDoc
	if err := json.Unmarshal(b, &cd); err != nil {
		t.Fatal(err)
	}
	row, _, ok, err := analytics.HistoryRow(cd, analytics.HistoryInput{HostID: "ha", Snap: e.deps.Snapshot(), Settings: e.deps.Settings(),
		Salt: []byte("fake-salt")})
	if err != nil || !ok {
		t.Fatalf("row: %v %v", ok, err)
	}
	if err := e.deps.Writer.EnqueueWait(ctx, row); err != nil {
		t.Fatal(err)
	}
	e.exec(t, "SELECT 1") // stores the queued row
	if rollup {
		if err := e.deps.Jobs.Rollup(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCollectorImport(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		ctx := context.Background()
		env := newTestEnv(t, driver, dsn)
		deps := env.deps

		native := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
		env.seedRollupDay(t, native)

		fc := &fakeCollector{blocked: make(chan struct{}, 1)}
		add := fc.add
		want := []string{}
		a := func(ts, id string) { add(ts, "a.example.test", id); want = append(want, id) }
		// Spring forward 2026-03-29 (01:00 UTC, +01:00 → +02:00); wall dates differ from UTC days.
		a("2026-03-28T23:30:00.000+01:00", "m1")
		a("2026-03-29T00:30:00.000+01:00", "m2") // UTC 2026-03-28
		a("2026-03-29T01:59:59.999+01:00", "m3")
		a("2026-03-29T03:00:00.000+02:00", "m4")
		a("2026-03-30T01:30:00.000+02:00", "m5") // UTC 2026-03-29
		a("2026-03-29T12:00:00.000+02:00", "dup")
		add("2026-03-29T12:00:00.000+02:00", "a.example.test", "dup") // same request from another source file
		// The day before the fold: its rows are queued when the first job is cancelled.
		a("2026-10-24T20:00:00.000+02:00", "o1")
		// Fall back 2026-10-25 (01:00 UTC): wall hour 02 holds documents of both offsets (4 > Limit 3: split).
		a("2026-10-25T02:10:00.000+02:00", "f1")
		a("2026-10-25T02:20:00.000+02:00", "f2")
		a("2026-10-25T02:20:00.000+01:00", "f3")
		a("2026-10-25T02:40:00.000+01:00", "f4")
		add("2026-10-26T10:00:00.000+01:00", "b.example.test", "b1")
		add("2026-10-26T11:00:00.000+01:00", "b.example.test", "b2")
		// Native-start day: only the document of UTC 2026-11-01 is imported.
		a("2026-11-02T00:30:00.000+01:00", "n1")
		add("2026-11-02T01:30:00.000+01:00", "a.example.test", "n2")
		add("2026-11-02T15:00:00.000+01:00", "a.example.test", "n3")
		srv := httptest.NewServer(fc)
		t.Cleanup(srv.Close)

		hist := env.start(t, 3)

		open := func() Session {
			t.Helper()
			sess, err := hist.Open(ctx, srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			return sess
		}
		mappings := map[string]string{"a.example.test": "ha", "b.example.test": ""}
		wait := func() Job { t.Helper(); return waitJob(t, hist) }
		doneUntil := func() string {
			t.Helper()
			key := kvPrefix + mustClient(t, srv.URL).Key() + kvDoneSuffix
			v, _, err := deps.KV(ctx, key)
			if err != nil {
				t.Fatal(err)
			}
			return v
		}
		ids := func() []string { t.Helper(); return env.requestIDs(t) }

		sess := open()
		if !sess.NativeStart.Equal(native) || !sess.From.Equal(time.Date(2026, 3, 28, 0, 0, 0, 0, time.UTC)) || !sess.To.Equal(native) {
			t.Fatalf("session range %v – %v, native start %v", sess.From, sess.To, sess.NativeStart)
		}
		for _, h := range sess.Hosts {
			if want := map[string]string{"a.example.test": "ha"}[h.Host]; h.SuggestedHostID != want {
				t.Fatalf("suggestion for %s = %q, want %q", h.Host, h.SuggestedHostID, want)
			}
		}

		// Job 1 is cancelled in a slow window of 2026-10-24: the day's queued rows are wiped, the marker stays at its start.
		fc.mu.Lock()
		fc.block = "2026-10-25T12:00:00.000"
		fc.mu.Unlock()
		if _, err := hist.Start(ctx, Actor{IP: "local"}, RunInput{SessionID: sess.ID, Mappings: mappings}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-fc.blocked:
		case <-time.After(60 * time.Second):
			t.Fatal("the job did not reach the slow window")
		}
		if v, _, err := deps.KV(ctx, kvOpenDay); err != nil || v != "2026-10-24T00:00:00Z" {
			t.Fatalf("open day while blocked = %q, err %v", v, err)
		}
		hist.Cancel()
		if j := wait(); j.State != StateCancelled {
			t.Fatalf("job 1: %+v", j)
		}
		if got := doneUntil(); got != "2026-10-24T00:00:00Z" {
			t.Fatalf("done_until after cancel = %q", got)
		}
		if got := ids(); !slices.Equal(got, []string{"dup", "m1", "m2", "m3", "m4", "m5"}) {
			t.Fatalf("rows after cancel: %v", got)
		}

		// Job 2 resumes: it wipes 2026-10-24 again and imports the rest.
		fc.mu.Lock()
		fc.block, fc.requests = "", 0
		fc.mu.Unlock()
		sess = open()
		if _, err := hist.Start(ctx, Actor{IP: "local"}, RunInput{SessionID: sess.ID, Mappings: mappings}); err != nil {
			t.Fatal(err)
		}
		j := wait()
		if j.State != StateDone || j.AlreadyImported == 0 || j.Unmapped != 2 || j.Queued != 6 || j.DaysClosed != 3 {
			t.Fatalf("job 2: %+v", j)
		}
		fc.mu.Lock()
		requests := fc.requests
		fc.mu.Unlock()
		if fetched := j.WindowsTotal - int(j.AlreadyImported); requests <= fetched {
			t.Fatalf("%d requests for %d windows: no window was split", requests, fetched)
		}
		slices.Sort(want)
		if got := ids(); !slices.Equal(got, want) {
			t.Fatalf("rows = %v, want %v", got, want)
		}
		rolled := env.rolledUp(t, native)
		if rolled != len(want) {
			t.Fatalf("day rollups count %d requests, want %d", rolled, len(want))
		}
		if got := doneUntil(); got != native.Format(time.RFC3339) {
			t.Fatalf("done_until = %q", got)
		}

		// Job 3: everything is imported already.
		sess = open()
		if _, err := hist.Start(ctx, Actor{IP: "local"}, RunInput{SessionID: sess.ID, Mappings: mappings}); err != nil {
			t.Fatal(err)
		}
		if j := wait(); j.State != StateDone || j.Queued != 0 || j.AlreadyImported == 0 {
			t.Fatalf("job 3: %+v", j)
		}
		if got := ids(); len(got) != len(want) {
			t.Fatalf("rows after job 3: %d, want %d", len(got), len(want))
		}
	})
}

func mustClient(t *testing.T, raw string) *Client {
	t.Helper()
	c, err := NewClient(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestOpenDayWipedAtStart: a stop without the exit wipe (crash) during the first day of a job leaves the open-day key
// and a part of that day; a job with an earlier from wipes it before importing, so nothing counts twice.
func TestOpenDayWipedAtStart(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		ctx := context.Background()
		env := newTestEnv(t, driver, dsn)
		native := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
		env.seedRollupDay(t, native)
		fc := &fakeCollector{}
		fc.add("2026-10-20T10:00:00.000+02:00", "a.example.test", "e1")
		fc.add("2026-10-24T20:00:00.000+02:00", "a.example.test", "o1")
		srv := httptest.NewServer(fc)
		t.Cleanup(srv.Close)

		hist := env.start(t, 3)
		if _, err := hist.Open(ctx, srv.URL); err != nil { // writes the native start, as before every job
			t.Fatal(err)
		}
		if err := env.deps.SetKV(ctx, kvOpenDay, "2026-10-24T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
		env.storeRow(t, fc.docs[1], true)
		sess, err := hist.Open(ctx, srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hist.Start(ctx, Actor{}, RunInput{SessionID: sess.ID, Mappings: map[string]string{"a.example.test": "ha"},
			From: time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)}); err != nil {
			t.Fatal(err)
		}
		if j := waitJob(t, hist); j.State != StateDone || j.Queued != 2 {
			t.Fatalf("job: %+v", j)
		}
		if got := env.requestIDs(t); !slices.Equal(got, []string{"e1", "o1"}) {
			t.Fatalf("rows = %v", got)
		}
		if n := env.rolledUp(t, native); n != 2 {
			t.Fatalf("day rollups count %d requests, want 2", n)
		}
		if v, _, err := env.deps.KV(ctx, kvOpenDay); err != nil || v != "" {
			t.Fatalf("open day after the job = %q, err %v", v, err)
		}
	})
}

// TestNativeStartCountsRawRows: a live row that the minute rollup has not seen yet moves the native start to its day,
// so that day is never wiped or imported.
func TestNativeStartCountsRawRows(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		ctx := context.Background()
		env := newTestEnv(t, driver, dsn)
		env.seedRollupDay(t, time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC))
		env.storeRow(t, testDoc("2026-10-30T12:00:00.000+01:00", "a.example.test", "live", "live"), false)
		fc := &fakeCollector{}
		fc.add("2026-10-29T12:00:00.000+01:00", "a.example.test", "p1")
		fc.add("2026-10-30T09:00:00.000+01:00", "a.example.test", "p2")
		srv := httptest.NewServer(fc)
		t.Cleanup(srv.Close)

		hist := env.start(t, 3)
		sess, err := hist.Open(ctx, srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		if want := time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC); !sess.NativeStart.Equal(want) {
			t.Fatalf("native start %v, want %v", sess.NativeStart, want)
		}
		if _, err := hist.Start(ctx, Actor{}, RunInput{SessionID: sess.ID, Mappings: map[string]string{"a.example.test": "ha"}}); err != nil {
			t.Fatal(err)
		}
		if j := waitJob(t, hist); j.State != StateDone {
			t.Fatalf("job: %+v", j)
		}
		if got := env.requestIDs(t); !slices.Equal(got, []string{"live", "p1"}) {
			t.Fatalf("rows = %v", got)
		}
	})
}

// TestRangeDays: the UI sends the end of the last selected day (next midnight); from = to imports that one day
// (Ruling B-I1).
func TestRangeDays(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "analytics.db"))
	native := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	env.seedRollupDay(t, native)
	fc := &fakeCollector{}
	fc.add("2026-10-20T10:00:00.000+00:00", "a.example.test", "d1")
	fc.add("2026-10-24T10:00:00.000+00:00", "a.example.test", "d5")
	fc.add("2026-10-25T10:00:00.000+00:00", "a.example.test", "d6")
	srv := httptest.NewServer(fc)
	t.Cleanup(srv.Close)
	hist := env.start(t, 100)
	mappings := map[string]string{"a.example.test": "ha"}
	run := func(from, to time.Time) Job {
		t.Helper()
		sess, err := hist.Open(ctx, srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		j, err := hist.Start(ctx, Actor{}, RunInput{SessionID: sess.ID, Mappings: mappings, From: from, To: to})
		if err != nil {
			t.Fatal(err)
		}
		if done := waitJob(t, hist); done.State != StateDone {
			t.Fatalf("job: %+v", done)
		}
		return j
	}
	d1 := time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)
	if j := run(d1, d1); j.WindowsTotal != windowsPerDay {
		t.Fatalf("one day: %d windows", j.WindowsTotal)
	}
	if got := env.requestIDs(t); !slices.Equal(got, []string{"d1"}) {
		t.Fatalf("rows after one day = %v", got)
	}
	if j := run(d1, d1.AddDate(0, 0, 5)); j.WindowsTotal != 5*windowsPerDay {
		t.Fatalf("five days: %d windows", j.WindowsTotal)
	}
	if got := env.requestIDs(t); !slices.Equal(got, []string{"d1", "d5"}) {
		t.Fatalf("rows after five days = %v", got)
	}
}

// TestRetentionHoldOnlyOpenDay: while a job imports its second day, the raw rows of its closed first day are subject
// to the normal raw retention; the rollups of that day stay (Ruling B-I2).
func TestRetentionHoldOnlyOpenDay(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "analytics.db"))
	today := time.Now().UTC().Truncate(24 * time.Hour)
	d1, d2, native := today.AddDate(0, 0, -10), today.AddDate(0, 0, -9), today.AddDate(0, 0, -5)
	env.seedRollupDay(t, native)
	fc := &fakeCollector{blocked: make(chan struct{}, 1), block: d2.AddDate(0, 0, 1).Format("2006-01-02") + "T00:00:00.000"}
	fc.add(d1.Format("2006-01-02")+"T10:00:00.000+00:00", "a.example.test", "r1")
	fc.add(d2.Format("2006-01-02")+"T10:00:00.000+00:00", "a.example.test", "r2")
	srv := httptest.NewServer(fc)
	t.Cleanup(srv.Close)
	hist := env.start(t, 100)
	sess, err := hist.Open(ctx, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hist.Start(ctx, Actor{}, RunInput{SessionID: sess.ID, Mappings: map[string]string{"a.example.test": "ha"},
		From: d1, To: d2.AddDate(0, 0, 1)}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-fc.blocked:
	case <-time.After(60 * time.Second):
		t.Fatal("the job did not reach day 2")
	}
	if _, err := env.an.UpdateSettings(ctx, authz.Principal{}, "local",
		analytics.Settings{Privacy: "full", AnonymizeDays: 1, RawRetentionDays: 1, Bots: "store"}, false); err != nil {
		t.Fatal(err)
	}
	if err := env.deps.Jobs.Retention(ctx); err != nil {
		t.Fatal(err)
	}
	// r1 (closed day 1) is gone; r2 (the open day 2, held) stays
	if got := env.requestIDs(t); !slices.Equal(got, []string{"r2"}) {
		t.Fatalf("raw rows after retention: %v", got)
	}
	if n := env.rolledUp(t, d2); n != 1 {
		t.Fatalf("day rollups of the closed day count %d requests, want 1", n)
	}
	hist.Cancel()
	if j := waitJob(t, hist); j.State != StateCancelled {
		t.Fatalf("job: %+v", j)
	}
}
