package analytics

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestErrorStore(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		nowMS := now.UnixMilli()
		clock := func() time.Time { return now }
		q := NewQuery(d, clock, nil)

		row := func(host, path string, status int, cause string, ts int64) ErrorRow {
			return ErrorRow{TS: ts, HostID: host, Source: "request", Domain: "example.com", Method: "GET", Path: path,
				Status: status, UpstreamStatus: status, UpstreamAddr: "192.0.2.10:8080", Cause: cause,
				Message: "connect() failed (111: Connection refused) while connecting to upstream", RequestID: "r", RequestMS: 3}
		}
		a := row("h1", "/api", 502, "upstream_refused", nowMS-2*minuteMS)
		b := row("h1", "/api", 502, "upstream_refused", nowMS-minuteMS)
		c := row("h2", "/", 504, "upstream_timeout", nowMS-minuteMS)
		old := row("h1", "/api", 502, "upstream_refused", nowMS-40*dayMS)
		if err := w.StoreErrors(ctx, []ErrorRow{a, b, c, old}); err != nil {
			t.Fatal(err)
		}
		lastHour := ErrorFilter{From: now.Add(-time.Hour), To: now.Add(time.Minute)}

		groups, total, err := q.ErrorGroups(ctx, lastHour, ErrorGroupKeys, 50)
		if err != nil {
			t.Fatal(err)
		}
		want := ErrorGroup{HostID: "h1", Domain: "example.com", Path: "/api", Status: 502, Cause: "upstream_refused",
			Count: 2, FirstSeen: a.TS, LastSeen: b.TS, Message: a.Message}
		if len(groups) != 2 || groups[0] != want || total != 3 {
			t.Fatalf("groups %+v total %d", groups, total)
		}
		groups, _, err = q.ErrorGroups(ctx, lastHour, []string{"cause"}, 50)
		if err != nil {
			t.Fatal(err)
		}
		if len(groups) != 2 || groups[0].Cause != "upstream_refused" || groups[0].HostID != "" || groups[0].Path != "" {
			t.Fatalf("cause groups %+v", groups)
		}
		h2 := lastHour
		h2.HostIDs = []string{"h2"}
		groups, total, err = q.ErrorGroups(ctx, h2, nil, 50)
		if err != nil {
			t.Fatal(err)
		}
		if len(groups) != 1 || groups[0].HostID != "h2" || total != 1 {
			t.Fatalf("h2 groups %+v total %d", groups, total)
		}

		page, next, err := q.Errors(ctx, lastHour, "", 2)
		if err != nil {
			t.Fatal(err)
		}
		// B and C have the same ts: C was stored after B and has the larger id.
		if len(page) != 2 || page[0].HostID != "h2" || page[1].TS != b.TS || page[1].HostID != "h1" || next == "" {
			t.Fatalf("first page %+v next %q", page, next)
		}
		page, next, err = q.Errors(ctx, lastHour, next, 2)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) != 1 || page[0].TS != a.TS || next != "" {
			t.Fatalf("second page %+v next %q", page, next)
		}
		maxID := page[0].ID
		if _, _, err := q.Errors(ctx, lastHour, "x", 2); !isValidation(err, "cursor") {
			t.Fatalf("invalid cursor: %v", err)
		}

		long := row("h1", "/"+strings.Repeat("p", 4999), 500, "server_error", nowMS-2*hourMS)
		if err := w.StoreErrors(ctx, []ErrorRow{long}); err != nil {
			t.Fatal(err)
		}
		var id int64
		var path string
		if err := d.R.QueryRowContext(ctx, "SELECT id, path FROM an_errors WHERE status = 500").Scan(&id, &path); err != nil {
			t.Fatal(err)
		}
		if id <= maxID || len(path) != 2048 {
			t.Fatalf("second store: id %d (previous max %d), path length %d", id, maxID, len(path))
		}

		step, series, err := q.ErrorTimeseries(ctx, lastHour)
		if err != nil {
			t.Fatal(err)
		}
		if step != "minute" || len(series) != 2 || series[0].Cause != "upstream_refused" || len(series[0].Points) != 2 {
			t.Fatalf("timeseries %s %+v", step, series)
		}

		far := lastHour
		far.From = now.Add(-40 * 24 * time.Hour)
		if _, _, err := q.ErrorGroups(ctx, far, nil, 50); !errors.Is(err, ErrOutsideRawRetention) {
			t.Fatalf("groups before raw retention: %v", err)
		}
		if _, _, err := q.ErrorGroups(ctx, lastHour, []string{"nope"}, 50); !isValidation(err, "group_by") {
			t.Fatalf("unknown group key: %v", err)
		}

		j := NewJobs(d, w, clock, nil, nil)
		if err := j.Retention(ctx); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := d.R.QueryRowContext(ctx, d.Rebind("SELECT COUNT(*) FROM an_errors WHERE ts < ?"), nowMS-30*dayMS).Scan(&n); err != nil || n != 0 {
			t.Fatalf("old rows after retention: %d, err %v", n, err)
		}
		if err := d.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM an_errors").Scan(&n); err != nil || n != 4 {
			t.Fatalf("rows after retention: %d, err %v", n, err)
		}

		s, err := NewService(ctx, Options{DB: d})
		if err != nil {
			t.Fatal(err)
		}
		s.SetHosts(hosts.State{Hosts: []hosts.Host{{ID: "h1", Kind: hosts.KindProxy, Privacy: "off"}, {ID: "h2", Kind: hosts.KindProxy}}})
		if s.StoresRequests("h1") || !s.StoresRequests("h2") {
			t.Fatalf("StoresRequests h1 %v h2 %v", s.StoresRequests("h1"), s.StoresRequests("h2"))
		}
		off, err := NewService(ctx, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if off.StoresRequests("h2") || !errors.Is(off.StoreErrors(ctx, []ErrorRow{a}), ErrStorageOff) {
			t.Fatal("service without a database stores errors")
		}
	})
}

func isValidation(err error, field string) bool {
	var ve *hosts.ValidationError
	return errors.As(err, &ve) && ve.Field == field
}
