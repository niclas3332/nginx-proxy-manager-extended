package fleet_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
)

// Review Focus 2: the controller is offline for hours and the serving instance restarts meanwhile; its status page
// still lists the remote monitor with its last state, bars and incident plus "data from <time>".
func TestStatusEntriesSurviveRestart(t *testing.T) {
	ctx := context.Background()
	path := "file:" + filepath.Join(t.TempDir(), "npme.db")
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	statusHost := hosts.Host{ID: "st1", Name: "Status", Kind: hosts.KindStatus, Enabled: true, Domains: []string{"status.example.test"}}
	start := func() (*store.Store, *uptime.Service, *fleet.StatusEntries) {
		t.Helper()
		s, err := store.Open(ctx, config.DriverSQLite, path)
		if err != nil {
			t.Fatal(err)
		}
		repo := fleetstore.NewRepo(s, nil)
		if _, err := repo.PrepareTables(ctx); err != nil {
			t.Fatal(err)
		}
		up := uptime.New(uptime.Options{Store: s, Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Hosts: func(context.Context) (hosts.State, error) { return hosts.State{Hosts: []hosts.Host{statusHost}}, nil }})
		x := fleet.NewStatusEntries(repo, func() time.Time { return now })
		up.SetPageExtras(x)
		return s, up, x
	}

	s, up, x := start()
	repo := fleetstore.NewRepo(s, nil)
	if err := repo.SetRole(ctx, fleet.RoleManaged); err != nil {
		t.Fatal(err)
	}
	if err := repo.EnsureTables(ctx); err != nil {
		t.Fatal(err)
	}
	actor := proxy.Actor{Principal: authz.Principal{Kind: authz.PrincipalSession}, IP: "192.0.2.1"}
	page, err := up.CreateStatusPage(ctx, actor, uptime.StatusPage{Name: "public", HostID: "st1", Title: "Status", HistoryDays: 30,
		Monitors: []uptime.StatusPageMonitor{{InstanceName: "ctl", MonitorName: "Shop", Label: "Web shop"}}}, false)
	if err != nil {
		t.Fatal(err)
	}

	rows, err := repo.StatusEntries(ctx, []string{page.ID})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows: %+v %v", rows, err)
	}
	set := rows[0]
	set.InstanceID, set.MonitorID = "controller", "m-shop"
	bad := set
	bad.Error = "Offline <b>"
	if _, err := x.UpdateFeed(ctx, rows[0], bad, nil, time.Time{}); !errors.Is(err, fleet.ErrStatusFeedInvalid) {
		t.Fatalf("invalid error code: %v", err)
	}
	u := 97.5
	started, ended := now.Add(-30*time.Hour), now.Add(-29*time.Hour)
	fetched := now.Add(-5 * time.Hour) // the controller went offline afterwards
	snap := &uptime.PublicSnapshot{State: "down", Uptime: &u,
		Days:      []uptime.PublicDay{{Date: "2026-12-19", Uptime: &u}, {Date: "2026-12-20"}},
		Incidents: []uptime.PublicIncidentTime{{StartedAt: started, EndedAt: &ended}}}
	if ok, err := x.UpdateFeed(ctx, rows[0], set, snap, fetched); err != nil || !ok {
		t.Fatalf("feed: %v %v", ok, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s, up, _ = start() // restart: new store, new services on the same database
	t.Cleanup(func() { _ = s.Close() })
	view, err := up.PublicView(ctx, page.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Monitors) != 1 {
		t.Fatalf("monitors after restart: %+v", view.Monitors)
	}
	m := view.Monitors[0]
	if m.Label != "Web shop" || m.State != "down" || m.Uptime == nil || *m.Uptime != 97.5 || len(m.Days) != 30 ||
		m.Days[28].Uptime == nil || m.Days[29].Date != "2026-12-20" || m.DataFrom == nil || !m.DataFrom.Equal(fetched) {
		t.Fatalf("remote monitor after restart: %+v", m)
	}
	if view.Overall != "down" || len(view.Incidents) != 1 || view.Incidents[0].Label != "Web shop" || !view.Incidents[0].StartedAt.Equal(started) {
		t.Fatalf("view: %+v", view)
	}

	h := up.StatusHandler()
	for path, want := range map[string]string{"/": "data from 10:00 UTC", "/status.json": `"data_from":"2026-12-20T10:00:00Z"`} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set(uptime.StatusHostHeader, "st1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(body, want) {
			t.Fatalf("GET %s: %d %s", path, rec.Code, body)
		}
		for _, leak := range []string{"ctl", "m-shop", "controller", "Shop\""} {
			if strings.Contains(body, leak) {
				t.Errorf("GET %s shows %q:\n%s", path, leak, body)
			}
		}
	}
	got, err := up.GetStatusPage(ctx, page.ID)
	if b, _ := json.Marshal(got.Monitors); err != nil || got.Monitors[0].Instance != "controller" || got.Monitors[0].FetchedAt.IsZero() {
		t.Fatalf("stored entry: %s %v", b, err)
	}
}

// A fetch time ahead of this instance's clock is stored as now; Cleanup removes entries of deleted pages and entries
// on a position a local row holds (as a backup restore can leave them), and keeps the rest.
func TestStatusEntriesClampAndCleanup(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	repo := fleetstore.NewRepo(s, nil)
	if err := repo.SetRole(ctx, fleet.RoleManaged); err != nil {
		t.Fatal(err)
	}
	if err := repo.EnsureTables(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	up := uptime.New(uptime.Options{Store: s, Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	x := fleet.NewStatusEntries(repo, func() time.Time { return now })
	up.SetPageExtras(x)
	mon := uptime.DefaultMonitor(uptime.TypeTCP)
	mon.Name, mon.TCP.Host, mon.TCP.Port = "a", "a.example.test", 443
	actor := proxy.Actor{Principal: authz.Principal{Kind: authz.PrincipalSession}, IP: "192.0.2.1"}
	created, err := up.CreateMonitor(ctx, actor, mon, false)
	if err != nil {
		t.Fatal(err)
	}
	page, err := up.CreateStatusPage(ctx, actor, uptime.StatusPage{Name: "public", Title: "Status", Monitors: []uptime.StatusPageMonitor{
		{InstanceName: "ctl", MonitorName: "Shop"}, {MonitorID: created.ID, Label: "A"}}}, false)
	if err != nil {
		t.Fatal(err)
	}
	rows, _ := repo.StatusEntries(ctx, nil)
	if ok, err := x.UpdateFeed(ctx, rows[0], rows[0], &uptime.PublicSnapshot{State: "up"}, now.Add(time.Hour)); err != nil || !ok {
		t.Fatalf("feed: %v %v", ok, err)
	}
	if rows, _ = repo.StatusEntries(ctx, nil); rows[0].FetchedAt != now.UnixMilli() {
		t.Fatalf("fetched_at %d, want %d (clamped)", rows[0].FetchedAt, now.UnixMilli())
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		page string
		pos  int
	}{{"gone", 0}, {page.ID, 1}} { // a deleted page; the position of local monitor A
		if _, err := tx.ExecContext(ctx, `INSERT INTO fleet_status_entries (page_id, position, instance_name, monitor_name, label) VALUES (?, ?, 'ctl', 'X', 'X')`,
			r.page, r.pos); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if n, err := x.Cleanup(ctx); err != nil || n != 2 {
		t.Fatalf("cleanup: %d %v", n, err)
	}
	if rows, _ = repo.StatusEntries(ctx, nil); len(rows) != 1 || rows[0].PageID != page.ID || rows[0].Position != 0 {
		t.Fatalf("left: %+v", rows)
	}
}
