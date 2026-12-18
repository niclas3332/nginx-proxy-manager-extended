package uptime

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

var testNow = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

func TestRepo(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		r := NewRepo(s, func() time.Time { return testNow })
		db := s.DB

		if st, err := r.LoadSettings(ctx); err != nil || st != (Settings{true, true, 7}) {
			t.Fatalf("default settings: %+v %v", st, err)
		}
		if err := r.SaveSettings(ctx, Settings{false, true, 30}); err != nil {
			t.Fatal(err)
		}
		if st, err := r.LoadSettings(ctx); err != nil || st != (Settings{false, true, 30}) {
			t.Fatalf("saved settings: %+v %v", st, err)
		}

		// Round trip keeps every config field.
		m := &Monitor{
			Name: "site", Type: TypeHTTP, Enabled: true, HostID: "h1", Managed: "http",
			Interval: 45 * time.Second, Timeout: 5 * time.Second, FailureThreshold: 4, Severity: "critical",
			HTTP: &HTTPConfig{URL: "https://example.test/x", Method: "GET", ExpectedStatus: "200-299,418", Keyword: "ok", KeywordMode: "absent",
				HostHeader: "example.test", MaxResponseMS: 900, FollowRedirects: true, VerifyTLS: true},
		}
		if err := r.CreateMonitor(ctx, db, m); err != nil {
			t.Fatal(err)
		}
		got, err := r.GetMonitor(ctx, db, m.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(*got.HTTP, *m.HTTP) || got.Interval != 45*time.Second || got.Timeout != 5*time.Second || got.FailureThreshold != 4 ||
			got.Severity != "critical" || got.State != StatePending || got.LastMS != -1 || got.Managed != "http" || !got.CreatedAt.Equal(testNow) {
			t.Fatalf("round trip: %+v %+v", got, got.HTTP)
		}
		dup := &Monitor{Name: "other", Type: TypeHTTP, Enabled: true, HostID: "h1", Managed: "http", HTTP: &HTTPConfig{URL: "http://example.test/"}}
		if err := r.CreateMonitor(ctx, db, dup); !errors.Is(err, hosts.ErrConflict) {
			t.Fatalf("duplicate managed monitor: %v", err)
		}
		if _, err := r.GetMonitor(ctx, db, "missing"); !errors.Is(err, hosts.ErrNotFound) {
			t.Fatalf("missing monitor: %v", err)
		}

		// SaveState writes the state columns only.
		got.State, got.Failures, got.LastMS, got.LastError, got.StateSince = StateDown, 3, 120, "timeout", testNow
		got.Name = "ignored"
		if err := r.SaveState(ctx, db, got); err != nil {
			t.Fatal(err)
		}
		if again, _ := r.GetMonitor(ctx, db, m.ID); again.State != StateDown || again.Failures != 3 || again.LastError != "timeout" || again.Name != "site" {
			t.Fatalf("save state: %+v", again)
		}

		// Hourly upsert: checks add up, ms_max keeps the larger value.
		hour := time.Date(2026, 12, 1, 23, 0, 0, 0, time.UTC)
		if err := r.UpsertHourly(ctx, db, []HourlyDelta{{MonitorID: m.ID, Hour: hour, Checks: 1, MSSum: 120, MSCount: 1, MSMax: 120}}); err != nil {
			t.Fatal(err)
		}
		if err := r.UpsertHourly(ctx, db, []HourlyDelta{{MonitorID: m.ID, Hour: hour.Add(30 * time.Minute), Checks: 2, MSSum: 160, MSCount: 2, MSMax: 80}}); err != nil {
			t.Fatal(err)
		}
		hist, err := r.History(ctx, db, m.ID, hour.Add(-time.Hour), hour.Add(time.Hour), false, time.UTC)
		if err != nil || len(hist) != 1 || hist[0].Checks != 3 || hist[0].MaxMS != 120 || hist[0].AvgMS != 93 {
			t.Fatalf("hourly: %+v %v", hist, err)
		}
		berlin, err := time.LoadLocation("Europe/Berlin")
		if err != nil {
			t.Fatal(err)
		}
		daily, err := r.History(ctx, db, m.ID, hour.Add(-48*time.Hour), hour.Add(24*time.Hour), true, berlin)
		if err != nil || len(daily) != 1 || daily[0].Start.Format("2006-01-02") != "2026-12-02" || daily[0].Checks != 3 {
			t.Fatalf("daily in Europe/Berlin: %+v %v", daily, err)
		}

		// Uptime: 3 up and 1 down check is 75 percent; a monitor without checks is absent.
		other := &Monitor{Name: "quiet", Type: TypePing, Enabled: true, Ping: &PingConfig{Host: "192.0.2.5"}}
		if err := r.CreateMonitor(ctx, db, other); err != nil {
			t.Fatal(err)
		}
		cur := testNow.Truncate(time.Hour)
		if err := r.UpsertHourly(ctx, db, []HourlyDelta{{MonitorID: m.ID, Hour: cur, Checks: 4, Down: 1}}); err != nil {
			t.Fatal(err)
		}
		up, err := r.Uptime(ctx, db, []string{m.ID, other.ID}, cur.Add(-time.Hour))
		if err != nil || len(up) != 1 || up[m.ID] != 75 {
			t.Fatalf("uptime: %v %v", up, err)
		}
		l24, err := r.Last24(ctx, db, []string{m.ID}, testNow)
		if err != nil || l24[m.ID][23].Checks != 4 || l24[m.ID][23].Down != 1 || l24[m.ID][22].AvgMS != -1 {
			t.Fatalf("last24: %+v %v", l24[m.ID][22], err)
		}

		// Incidents: open, close, cursor paging.
		inc := &Incident{MonitorID: m.ID, StartedAt: testNow, Cause: "timeout"}
		if err := r.OpenIncident(ctx, db, inc); err != nil {
			t.Fatal(err)
		}
		if open, err := r.OpenIncidents(ctx, db); err != nil || len(open) != 1 || open[0].ID != inc.ID || !open[0].EndedAt.IsZero() {
			t.Fatalf("open incidents: %+v %v", open, err)
		}
		if err := r.MarkNotified(ctx, db, inc.ID); err != nil {
			t.Fatal(err)
		}
		if err := r.CloseIncident(ctx, db, inc.ID, testNow.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if open, err := r.ListIncidents(ctx, db, IncidentFilter{OpenOnly: true}); err != nil || len(open) != 0 {
			t.Fatalf("open only after close: %+v %v", open, err)
		}
		second := &Incident{MonitorID: m.ID, StartedAt: testNow.Add(time.Hour), EndedAt: testNow.Add(2 * time.Hour), Cause: "HTTP 502"}
		if err := r.OpenIncident(ctx, db, second); err != nil {
			t.Fatal(err)
		}
		page1, err := r.ListIncidents(ctx, db, IncidentFilter{MonitorIDs: []string{m.ID}, Limit: 1})
		if err != nil || len(page1) != 1 || page1[0].ID != second.ID {
			t.Fatalf("page 1: %+v %v", page1, err)
		}
		c := page1[0].Cursor()
		page2, err := r.ListIncidents(ctx, db, IncidentFilter{Limit: 1, Cursor: &c})
		if err != nil || len(page2) != 1 || page2[0].ID != inc.ID || !page2[0].Notified || !page2[0].EndedAt.Equal(testNow.Add(time.Minute)) {
			t.Fatalf("page 2: %+v %v", page2, err)
		}

		// Status page names and hosts are unique; monitor rows keep their order.
		page := &StatusPage{Name: "public", HostID: "h2", Title: "Status", HistoryDays: 90,
			Monitors: []StatusPageMonitor{{MonitorID: other.ID, Label: "B"}, {MonitorID: m.ID, Label: "A"}}}
		if err := r.CreateStatusPage(ctx, db, page); err != nil {
			t.Fatal(err)
		}
		if err := r.CreateStatusPage(ctx, db, &StatusPage{Name: "public", Title: "x", HistoryDays: 30}); !errors.Is(err, hosts.ErrNameTaken) {
			t.Fatalf("duplicate page name: %v", err)
		}
		if err := r.CreateStatusPage(ctx, db, &StatusPage{Name: "second", HostID: "h2", Title: "x", HistoryDays: 30}); !errors.Is(err, hosts.ErrConflict) {
			t.Fatalf("duplicate page host: %v", err)
		}
		byHost, err := r.StatusPageByHost(ctx, db, "h2")
		if err != nil || len(byHost.Monitors) != 2 || byHost.Monitors[0].Label != "B" {
			t.Fatalf("page by host: %+v %v", byHost, err)
		}

		// DeleteMonitor removes 6000 results (two chunks), hourly rows, incidents and the page membership.
		res := make([]Result, 6000)
		for i := range res {
			res[i] = Result{MonitorID: m.ID, Time: testNow.Add(-time.Duration(i+1) * time.Second), OK: true, State: StateUp, MS: 5}
		}
		if err := r.InsertResults(ctx, db, res); err != nil {
			t.Fatal(err)
		}
		if err := r.InsertResults(ctx, db, res[:10]); err != nil { // duplicates are ignored
			t.Fatal(err)
		}
		recent, err := r.Results(ctx, db, m.ID, testNow.Add(-time.Hour), testNow, 3)
		if err != nil || len(recent) != 3 || !recent[0].Time.After(recent[1].Time) {
			t.Fatalf("results: %+v %v", recent, err)
		}
		if err := r.DeleteMonitor(ctx, db, m.ID); err != nil {
			t.Fatal(err)
		}
		for _, table := range []string{"uptime_results", "uptime_hourly", "uptime_incidents"} {
			var n int
			if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE monitor_id = '"+m.ID+"'").Scan(&n); err != nil || n != 0 {
				t.Fatalf("%s left %d rows (%v)", table, n, err)
			}
		}
		if p, err := r.GetStatusPage(ctx, db, page.ID); err != nil || len(p.Monitors) != 1 || p.Monitors[0].MonitorID != other.ID {
			t.Fatalf("membership after delete: %+v %v", p, err)
		}
		if err := r.DeleteMonitor(ctx, db, m.ID); !errors.Is(err, hosts.ErrNotFound) {
			t.Fatalf("second delete: %v", err)
		}

		// Prune keeps results newer than the cutoff.
		old := []Result{
			{MonitorID: other.ID, Time: testNow.Add(-8 * 24 * time.Hour), OK: true, State: StateUp},
			{MonitorID: other.ID, Time: testNow.Add(-6 * 24 * time.Hour), OK: true, State: StateUp},
		}
		if err := r.InsertResults(ctx, db, old); err != nil {
			t.Fatal(err)
		}
		n, err := r.Prune(ctx, testNow.Add(-7*24*time.Hour), testNow.Add(-400*24*time.Hour))
		if err != nil || n != 1 {
			t.Fatalf("prune: %d %v", n, err)
		}
		left, err := r.Results(ctx, db, other.ID, testNow.Add(-30*24*time.Hour), testNow, 10)
		if err != nil || len(left) != 1 || !left[0].Time.Equal(old[1].Time) {
			t.Fatalf("after prune: %+v %v", left, err)
		}
	})
}
