package analytics

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// Requests stored as remote become own when their address joins the own set (raw rows, rollups and the closed day's
// daily data, so the default answers hide them), and remote again when it leaves; check rows keep their class and the
// same set a second time changes nothing.
func TestRelabelOwn(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		d := openTestDB(t, driver, dsn)
		ctx := context.Background()
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time { return now }
		salts := NewSalts(w, clock)
		if err := salts.Rotate(ctx); err != nil {
			t.Fatal(err)
		}
		p := NewPipeline(w, nil, metrics.New(), salts, clock, nil)
		p.SetHosts(&Snapshot{Hosts: map[string]HostInfo{"h1": {Domains: []string{"example.com"}}}})
		const ua = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
		const mine, other = "203.0.113.5", "198.51.100.8"
		send := func(at time.Time, id, remote, agent string) {
			b, err := json.Marshal(Line{Msec: strconvMsec(at), HostID: "h1", Host: "example.com", Method: "GET", URI: "/" + id,
				Status: "200", BytesSent: "10", RequestLength: "1", RequestTime: "0.010", RemoteAddr: remote, UA: agent, RequestID: id})
			if err != nil {
				t.Fatal(err)
			}
			p.Handle(append([]byte("<190>Dec 16 12:00:00 npme: "), b...))
		}
		yesterday := now.Add(-20 * time.Hour)
		send(yesterday, "old", mine, ua)
		send(now.Add(-5*time.Minute), "new", mine, ua)
		send(now.Add(-5*time.Minute), "other", other, ua)
		send(now.Add(-5*time.Minute), "check", mine, "npme-uptime/1.2.0")
		syncWriter(t, w)
		j := NewJobs(d, w, clock, nil, nil)
		if err := j.Rollup(ctx); err != nil {
			t.Fatal(err)
		}
		if err := j.CloseDays(ctx); err != nil {
			t.Fatal(err)
		}

		q := NewQuery(d, clock, DefaultSettings)
		classes, _, err := TrafficFilter("", DefaultSettings())
		if err != nil {
			t.Fatal(err)
		}
		f := Filter{From: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC), To: now, Traffic: classes}
		shown := func(wantSummary int64, wantRaw ...string) {
			t.Helper()
			s, err := q.Summary(ctx, f, false)
			if err != nil {
				t.Fatal(err)
			}
			if s.Requests != wantSummary {
				t.Errorf("summary requests %d, want %d", s.Requests, wantSummary)
			}
			page, err := q.Requests(ctx, f, "", 100)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, r := range page.Items {
				got = append(got, r.IP)
			}
			if len(got) != len(wantRaw) {
				t.Errorf("raw rows %v, want %v", got, wantRaw)
			}
		}
		class := func(id string) int {
			t.Helper()
			var c int
			if err := d.R.QueryRowContext(ctx, d.Rebind("SELECT traffic FROM an_requests WHERE request_id = ?"), id).Scan(&c); err != nil {
				t.Fatal(err)
			}
			return c
		}
		dayOwn := func() int64 {
			t.Helper()
			var n int64
			if err := d.R.QueryRowContext(ctx, d.Rebind("SELECT COALESCE(SUM(requests), 0) FROM an_rollup_day WHERE traffic = ?"), TrafficOwn).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		shown(3, mine, mine, other) // the check row is hidden, the rest is remote

		// the address joins the own set: both rows of it are own now, also in the closed day's data
		p.SetOwn([]netip.Prefix{netip.MustParsePrefix(mine + "/32")})
		res, err := j.RelabelOwn(ctx, p.Own())
		if err != nil {
			t.Fatal(err)
		}
		if res.Rows != 2 || res.Days != 1 {
			t.Fatalf("result %+v, want 2 rows and 1 day", res)
		}
		if class("old") != TrafficOwn || class("new") != TrafficOwn || class("other") != TrafficRemote || class("check") != TrafficCheck {
			t.Fatalf("classes old %d new %d other %d check %d", class("old"), class("new"), class("other"), class("check"))
		}
		if n := dayOwn(); n != 2 {
			t.Fatalf("own requests in the day rollup: %d, want 2", n)
		}
		shown(1, other)

		// the same set again (a restart) changes nothing
		if res, err := j.RelabelOwn(ctx, p.Own()); err != nil || res.Rows != 0 {
			t.Fatalf("same set: %+v %v", res, err)
		}

		// the address leaves the own set: remote again
		p.SetOwn(nil)
		if res, err := j.RelabelOwn(ctx, p.Own()); err != nil || res.Rows != 2 {
			t.Fatalf("removed: %+v %v", res, err)
		}
		if n := dayOwn(); n != 0 {
			t.Fatalf("own requests in the day rollup after the removal: %d", n)
		}
		shown(3, mine, mine, other)
	})
}
