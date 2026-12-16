package analytics

import (
	"context"
	"database/sql"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func openTestDB(t *testing.T, driver config.DBDriver, dsn string) *DB {
	t.Helper()
	d, err := Open(context.Background(), driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func openSQLite(t *testing.T) *DB {
	return openTestDB(t, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
}

// startWriter runs w until the returned stop function or the test cleanup is called.
func startWriter(t *testing.T, w *Writer) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return stop
}

// sync waits until all rows queued so far are stored.
func syncWriter(t *testing.T, w *Writer) {
	t.Helper()
	if err := w.Exec(context.Background(), func(context.Context, *sql.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

// metricValue scrapes m and returns the value of one series, e.g. `npme_ingest_lines_total`.
func metricValue(t *testing.T, m *metrics.Metrics, series string) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	for line := range strings.SplitSeq(rec.Body.String(), "\n") {
		if v, ok := strings.CutPrefix(line, series+" "); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				t.Fatal(err)
			}
			return f
		}
	}
	return 0
}

func TestWriterDictionaries(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		long := "/" + strings.Repeat("p", 16<<10)
		row := func(path string) Row {
			return Row{Request: Request{TS: 1765886400123, HostID: "h1", Domain: "example.com", Method: "GET", Path: path, Status: 200}}
		}
		pathIDs := func() []int64 {
			t.Helper()
			rs, err := d.R.QueryContext(ctx, "SELECT path_id FROM an_requests ORDER BY id")
			if err != nil {
				t.Fatal(err)
			}
			defer rs.Close()
			var ids []int64
			for rs.Next() {
				var id int64
				if err := rs.Scan(&id); err != nil {
					t.Fatal(err)
				}
				ids = append(ids, id)
			}
			return ids
		}

		m := metrics.New()
		w := NewWriter(d, m, nil)
		stop := startWriter(t, w)
		w.Enqueue(row(long))
		w.Enqueue(row(long))
		syncWriter(t, w)
		stop()
		var n int
		if err := d.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM an_paths").Scan(&n); err != nil || n != 1 {
			t.Fatalf("an_paths rows = %d, err %v", n, err)
		}
		ids := pathIDs()
		if len(ids) != 2 || ids[0] != ids[1] {
			t.Fatalf("path ids %v", ids)
		}

		w2 := NewWriter(d, m, nil)
		stop2 := startWriter(t, w2)
		w2.Enqueue(row(long))
		w2.Enqueue(row("/new"))
		syncWriter(t, w2)
		ids = pathIDs()
		if len(ids) != 4 || ids[2] != ids[0] || ids[3] != ids[0]+1 {
			t.Fatalf("path ids after restart %v", ids)
		}

		// Retention deleted all raw rows after the rollup passed id 1000: new IDs stay above the watermark.
		if err := w2.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "DELETE FROM an_requests"); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, d.Rebind("INSERT INTO an_kv (key, value) VALUES (?, ?)"), kvRollupLastID, "1000")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		stop2()
		w3 := NewWriter(d, m, nil)
		startWriter(t, w3)
		w3.Enqueue(row("/after"))
		syncWriter(t, w3)
		var id int64
		if err := d.R.QueryRowContext(ctx, "SELECT id FROM an_requests").Scan(&id); err != nil || id <= 1000 {
			t.Fatalf("request id after watermark 1000 = %d, err %v", id, err)
		}
	})
}

func TestQueueFullDrops(t *testing.T) {
	m := metrics.New()
	w := NewWriter(nil, m, nil)
	var ok bool
	for range queueSize + 1 {
		ok = w.Enqueue(Row{})
	}
	if ok {
		t.Fatal("enqueue into a full queue succeeded")
	}
	if v := metricValue(t, m, `npme_ingest_dropped_total{reason="queue_full"}`); v != 1 {
		t.Fatalf("queue_full drops = %v", v)
	}
}
