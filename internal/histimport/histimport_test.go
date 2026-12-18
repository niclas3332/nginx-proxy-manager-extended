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

func TestCollectorImport(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		ctx := context.Background()
		cfg, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cfg.Close() })
		// Raw rows are kept 10 years, so the hourly retention never removes the imported rows during the test.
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
		deps := an.History()

		native := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
		if err := deps.Writer.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, adb.Rebind(`INSERT INTO an_rollup_day (bucket, host_id, domain_id, country, status_class, bot,
requests, bytes_out, bytes_in, time_sum_ms, upstream_errors) VALUES (?, 'ha', 1, '', 2, 0, 1, 0, 0, 0, 0)`), native.UnixMilli())
			return err
		}); err != nil {
			t.Fatal(err)
		}

		fc := &fakeCollector{blocked: make(chan struct{}, 1)}
		add := func(ts, host, id string) {
			fc.docs = append(fc.docs, map[string]any{"timestamp": ts, "http_host": host, "server_name": host, "request_id": id,
				"source_file": "access-" + strconv.Itoa(len(fc.docs)) + ".log", "remote_addr": "192.0.2.10", "request_method": "GET",
				"request_uri": "/x?id=1", "status": "200", "bytes_sent": 512, "request_time": "0.010", "http_user_agent": "Mozilla/5.0"})
		}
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

		hist := New(Options{Deps: deps, Hosts: func(context.Context) (hosts.State, error) { return state, nil },
			Audit: audit.NewLogger(cfg, time.Now), Limit: 3})
		hctx, hstop := context.WithCancel(ctx)
		hran := make(chan struct{})
		go func() { hist.Run(hctx); close(hran) }()
		t.Cleanup(func() { hstop(); <-hran })

		open := func() Session {
			t.Helper()
			sess, err := hist.Open(ctx, srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			return sess
		}
		mappings := map[string]string{"a.example.test": "ha", "b.example.test": ""}
		wait := func() Job {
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
		doneUntil := func() string {
			t.Helper()
			key := kvPrefix + mustClient(t, srv.URL).Key() + kvDoneSuffix
			v, _, err := deps.KV(ctx, key)
			if err != nil {
				t.Fatal(err)
			}
			return v
		}
		ids := func() []string {
			t.Helper()
			rows, err := adb.R.QueryContext(ctx, "SELECT request_id FROM an_requests ORDER BY request_id")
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
		var rolled int
		if err := adb.R.QueryRowContext(ctx, adb.Rebind("SELECT SUM(requests) FROM an_rollup_day WHERE bucket < ?"), native.UnixMilli()).Scan(&rolled); err != nil {
			t.Fatal(err)
		}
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
