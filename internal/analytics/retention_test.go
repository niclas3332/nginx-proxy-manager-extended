package analytics

import (
	"context"
	"database/sql"
	"net/netip"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestAnonymize(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		nowMS := now.UnixMilli()
		const ip = "203.0.113.7"
		// every row came from an untrusted proxy: the client address it named (fwd_ip) follows the IP
		row := func(id string, host string, ts int64, ipText string, state int, anonAt int64) {
			fwd := "198.51.100.7"
			if state == 1 {
				fwd = "198.51.100.0/24"
			}
			w.Enqueue(Row{Request: Request{TS: ts, HostID: host, Domain: "example.com", Method: "GET", Path: "/", Status: 200,
				RequestID: id, IP: netip.MustParseAddr(ip)}, IP: ipText, IPState: state, IPAnonAt: anonAt, FwdIP: fwd, FwdKind: "cf"})
		}
		day := int64(dayMS)
		row("anon7", "", nowMS-8*day, ip, 0, nowMS-1)
		row("future", "gone", nowMS-time.Hour.Milliseconds(), ip, 0, nowMS-time.Hour.Milliseconds()+7*day)
		row("to-anonymous", "ha", nowMS-day, ip, 0, 0)
		row("to-noip", "hn", nowMS-day, ip, 0, 0)
		row("full-to-after", "hx", nowMS-10*day, ip, 0, 0)
		row("anonymous-to-full", "hf", nowMS-day, "203.0.113.0/24", 1, 0)
		syncWriter(t, w)

		snap := &Snapshot{Hosts: map[string]HostInfo{
			"ha": {Privacy: "anonymous"}, "hn": {Privacy: "no_ip"}, "hx": {Privacy: "anonymize_after"}, "hf": {Privacy: "full"},
		}}
		j := NewJobs(d, w, func() time.Time { return now }, nil, nil)
		if err := j.Anonymize(ctx, snap); err != nil {
			t.Fatal(err)
		}

		get := func(id string) (string, int, int64) {
			t.Helper()
			var ipText, fwd, kind string
			var state int
			var anonAt int64
			if err := d.R.QueryRowContext(ctx, d.Rebind("SELECT ip, ip_state, ip_anon_at, fwd_ip, fwd_kind FROM an_requests WHERE request_id = ?"), id).
				Scan(&ipText, &state, &anonAt, &fwd, &kind); err != nil {
				t.Fatal(id, err)
			}
			if want := map[int]string{0: "198.51.100.7", 1: "198.51.100.0/24", 2: ""}[state]; fwd != want || (fwd == "") != (kind == "") {
				t.Errorf("%s: state %d with fwd_ip %q kind %q, want %q", id, state, fwd, kind, want)
			}
			return ipText, state, anonAt
		}
		for _, c := range []struct {
			id    string
			ip    string
			state int
		}{
			{"anon7", "203.0.113.0/24", 1},
			{"future", ip, 0},
			{"to-anonymous", "203.0.113.0/24", 1},
			{"to-noip", "", 2},
			{"full-to-after", "203.0.113.0/24", 1},
			{"anonymous-to-full", "203.0.113.0/24", 1},
		} {
			if gotIP, gotState, _ := get(c.id); gotIP != c.ip || gotState != c.state {
				t.Errorf("%s: ip %q state %d, want %q %d", c.id, gotIP, gotState, c.ip, c.state)
			}
		}
		if _, _, anonAt := get("future"); anonAt != nowMS-time.Hour.Milliseconds()+7*day {
			t.Errorf("future: ip_anon_at changed to %d", anonAt)
		}

		// Same policy: no pass runs, so a full IP of the anonymous host stays.
		row("probe", "ha", nowMS, ip, 0, 0)
		syncWriter(t, w)
		if err := j.Anonymize(ctx, snap); err != nil {
			t.Fatal(err)
		}
		if gotIP, gotState, _ := get("probe"); gotIP != ip || gotState != 0 {
			t.Errorf("unchanged policy scanned: probe ip %q state %d", gotIP, gotState)
		}
		// A stricter level for the host is applied to its rows.
		snap = &Snapshot{Hosts: map[string]HostInfo{
			"ha": {Privacy: "no_ip"}, "hn": {Privacy: "no_ip"}, "hx": {Privacy: "anonymize_after"}, "hf": {Privacy: "full"},
		}}
		if err := j.Anonymize(ctx, snap); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"probe", "to-anonymous"} {
			if gotIP, gotState, _ := get(id); gotIP != "" || gotState != 2 {
				t.Errorf("stricter level: %s ip %q state %d", id, gotIP, gotState)
			}
		}
	})
}

func TestRetention(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		nowMS := now.UnixMilli()
		day := int64(dayMS)
		old := nowMS - 40*day
		row := func(ts int64, path string) Row {
			return Row{Request: Request{TS: ts, HostID: "h1", Domain: "example.com", Method: "GET", Path: path, Status: 200}}
		}
		for i := range 6000 {
			w.Enqueue(row(old+int64(i), "/old"))
		}
		syncWriter(t, w)
		j := NewJobs(d, w, func() time.Time { return now }, nil, nil)
		if err := j.Rollup(ctx); err != nil {
			t.Fatal(err)
		}
		if err := j.CloseDays(ctx); err != nil {
			t.Fatal(err)
		}
		w.Enqueue(row(old, "/late")) // after the rollup: id > rollup:last_id
		syncWriter(t, w)

		err := w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
			for _, r := range []struct {
				table  string
				bucket int64
			}{
				{"an_rollup_minute", nowMS - 8*day}, {"an_rollup_minute", nowMS - 6*day},
				{"an_rollup_hour", nowMS - 366*day}, {"an_rollup_day", nowMS - 1000*day},
			} {
				if _, err := tx.ExecContext(ctx, d.Rebind("INSERT INTO "+r.table+
					" (bucket, host_id, domain_id, country, status_class, bot, requests, bytes_out, bytes_in, time_sum_ms, upstream_errors)"+
					" VALUES (?, 'x', 1, '', 2, 0, 1, 0, 0, 0, 0)"), r.bucket); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}

		if err := j.Retention(ctx); err != nil {
			t.Fatal(err)
		}
		count := func(q string, args ...any) int {
			t.Helper()
			var n int
			if err := d.R.QueryRowContext(ctx, d.Rebind(q), args...).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		if n := count("SELECT COUNT(*) FROM an_requests"); n != 1 {
			t.Fatalf("%d raw rows left, want only the row after the watermark", n)
		}
		for _, c := range []struct {
			table  string
			bucket int64
			want   int
		}{
			{"an_rollup_minute", nowMS - 8*day, 0}, {"an_rollup_minute", nowMS - 6*day, 1},
			{"an_rollup_hour", nowMS - 366*day, 0}, {"an_rollup_day", nowMS - 1000*day, 1},
		} {
			if n := count("SELECT COUNT(*) FROM "+c.table+" WHERE bucket = ?", c.bucket); n != c.want {
				t.Errorf("%s bucket %d: %d rows, want %d", c.table, c.bucket, n, c.want)
			}
		}

		oldPathID := count("SELECT id FROM an_paths WHERE path = '/old'")
		if err := j.Prune(ctx); err != nil {
			t.Fatal(err)
		}
		if n := count("SELECT COUNT(*) FROM an_paths WHERE path = '/old'"); n != 0 {
			t.Fatal("path used only by deleted rows was not pruned")
		}
		if n := count("SELECT COUNT(*) FROM an_paths WHERE path = '/late'"); n != 1 {
			t.Fatal("path of a kept row was pruned")
		}
		w.Enqueue(row(nowMS, "/old"))
		syncWriter(t, w)
		if n := count("SELECT COUNT(*) FROM an_requests r JOIN an_paths p ON p.id = r.path_id WHERE p.path = '/old' AND p.id > ?", oldPathID); n != 1 {
			t.Fatal("new row with a pruned path has no fresh valid path ID")
		}
	})
}
