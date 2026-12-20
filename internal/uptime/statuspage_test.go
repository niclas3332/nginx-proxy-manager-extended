package uptime

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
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
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

func TestStatusPage(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: now}
	statusHost := hosts.Host{ID: "st1", Name: "Status", Kind: hosts.KindStatus, Enabled: true, Domains: []string{"status.example.test"}}
	svc := New(Options{
		Store: st, Hosts: func(context.Context) (hosts.State, error) { return hosts.State{Hosts: []hosts.Host{statusHost}}, nil },
		Now: clock.now, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	a := DefaultMonitor(TypeHTTP)
	a.Name, a.HTTP.URL = "shop-internal", "http://10.0.0.5:8080/secret"
	b := DefaultMonitor(TypeTCP)
	b.Name, b.TCP.Host, b.TCP.Port = "api-internal", "api.example.test", 443
	for _, m := range []*Monitor{&a, &b} {
		if err := m.Normalize(); err != nil {
			t.Fatal(err)
		}
		if err := svc.repo.CreateMonitor(ctx, st.DB, m); err != nil {
			t.Fatal(err)
		}
	}
	a.State, a.StateSince, a.LastCheckAt, a.LastMS, a.LastError = StateDown, now.Add(-24*time.Hour), now, 12, "connection refused"
	b.State, b.StateSince, b.LastCheckAt, b.LastMS = StateUp, now.Add(-48*time.Hour), now, 7
	for _, m := range []Monitor{a, b} {
		if err := svc.repo.SaveState(ctx, st.DB, m); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.repo.OpenIncident(ctx, st.DB, &Incident{MonitorID: a.ID, StartedAt: now.Add(-24 * time.Hour), Cause: "connection refused"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.repo.UpsertHourly(ctx, st.DB, []HourlyDelta{
		{MonitorID: a.ID, Hour: now.Add(-2 * time.Hour), Checks: 10, Failed: 5, Down: 5},
		{MonitorID: b.ID, Hour: now.Add(-2 * time.Hour), Checks: 10},
	}); err != nil {
		t.Fatal(err)
	}
	actor := proxy.Actor{Principal: authz.Principal{Kind: authz.PrincipalSession}, IP: "192.0.2.1"}
	if _, err := svc.CreateStatusPage(ctx, actor, StatusPage{Name: "public", HostID: "st1", Title: "Status",
		Monitors: []StatusPageMonitor{{MonitorID: a.ID, Label: "Shop"}, {MonitorID: b.ID, Label: "API"}}}, false); err != nil {
		t.Fatal(err)
	}

	h := svc.StatusHandler()
	get := func(method, path, hostID string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		if hostID != "" {
			req.Header.Set(StatusHostHeader, hostID)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec := get(http.MethodGet, "/", "st1")
	body := rec.Body.String()
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("GET /: %d %q\n%s", rec.Code, rec.Header().Get("Content-Type"), body)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.HasPrefix(csp, "default-src 'none'") {
		t.Fatalf("CSP = %q", csp)
	}
	if i, j := strings.Index(body, "<style>"), strings.Index(body, "</style>"); i < 0 || j < i {
		t.Fatalf("no style block:\n%s", body)
	} else if sum := sha256.Sum256([]byte(body[i+len("<style>") : j])); !strings.Contains(csp, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") {
		t.Fatalf("CSP %q does not allow the served style block", csp)
	}
	for _, want := range []string{"Shop", "API", "degraded"} {
		if !strings.Contains(body, want) {
			t.Errorf("body does not contain %q:\n%s", want, body)
		}
	}
	for _, leak := range []string{"10.0.0.5", "secret", "connection refused", a.ID, b.ID, "8080", "shop-internal", "api-internal"} {
		if strings.Contains(body, leak) {
			t.Errorf("body contains %q:\n%s", leak, body)
		}
	}

	rec = get(http.MethodGet, "/status.json", "st1")
	var page PublicPage
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("GET /status.json: %d %v\n%s", rec.Code, err, rec.Body.String())
	}
	if len(page.Monitors) != 2 || page.Monitors[0].Label != "Shop" || page.Monitors[0].State != "down" || len(page.Monitors[0].Days) != 90 ||
		page.Monitors[1].Uptime == nil || *page.Monitors[1].Uptime != 100 {
		t.Fatalf("status.json monitors: %+v", page.Monitors)
	}
	if len(page.Incidents) != 1 || page.Incidents[0].Label != "Shop" || page.Incidents[0].EndedAt != nil {
		t.Fatalf("status.json incidents: %+v", page.Incidents)
	}

	for _, path := range []string{"/api/v1/hosts", "/mcp", "/assets/app.js", "/metrics"} {
		if rec := get(http.MethodGet, path, "st1"); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d, want 404", path, rec.Code)
		}
	}
	if rec := get(http.MethodPost, "/", "st1"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /: %d, want 405", rec.Code)
	}
	if rec := get(http.MethodGet, "/", "st-unknown"); rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "No status page here.") {
		t.Errorf("unknown host: %d %s", rec.Code, rec.Body.String())
	}

	// hide_paused leaves out a monitor paused at build time, with its incidents.
	hidden, err := svc.CreateStatusPage(ctx, actor, StatusPage{Name: "hidden", Title: "Status", HidePaused: true,
		Monitors: []StatusPageMonitor{{MonitorID: a.ID, Label: "Shop"}, {MonitorID: b.ID, Label: "API"}}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := svc.repo.GetStatusPage(ctx, st.DB, hidden.ID); err != nil || !got.HidePaused {
		t.Fatalf("stored hide_paused: %+v %v", got, err)
	}
	a.Enabled = false
	if err := svc.repo.UpdateMonitor(ctx, st.DB, &a); err != nil {
		t.Fatal(err)
	}
	view, err := svc.PublicView(ctx, hidden.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Monitors) != 1 || view.Monitors[0].Label != "API" || len(view.Incidents) != 0 || view.Overall != "operational" {
		t.Fatalf("hide_paused view: %+v", view)
	}
}

// memExtras keeps remote entries in memory (the fleet stores them in its tables).
type memExtras struct {
	on   bool
	rows map[string][]RemoteEntry
}

func (m *memExtras) Enabled(context.Context) bool { return m.on }
func (m *memExtras) Save(_ context.Context, _ *sql.Tx, id string, list []RemoteEntry) error {
	m.rows[id] = list
	return nil
}
func (m *memExtras) Delete(_ context.Context, _ *sql.Tx, id string) error {
	delete(m.rows, id)
	return nil
}
func (m *memExtras) Load(_ context.Context, ids []string) (map[string][]RemoteEntry, error) {
	out := map[string][]RemoteEntry{}
	for _, id := range ids {
		out[id] = m.rows[id]
	}
	return out, nil
}

// A page lists a remote entry before local monitor A: the public view shows it first with the stored snapshot's state,
// and data_from once the data is older than 180 s; an entry never fetched is unknown without data.
func TestStatusPageRemoteEntries(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: now}
	svc := New(Options{Store: st, Now: clock.now, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	a := DefaultMonitor(TypeTCP)
	a.Name, a.TCP.Host, a.TCP.Port = "a", "a.example.test", 443
	if err := a.Normalize(); err != nil {
		t.Fatal(err)
	}
	if err := svc.repo.CreateMonitor(ctx, st.DB, &a); err != nil {
		t.Fatal(err)
	}
	actor := proxy.Actor{Principal: authz.Principal{Kind: authz.PrincipalSession}, IP: "192.0.2.1"}
	in := StatusPage{Name: "public", Title: "Status", HistoryDays: 30, Monitors: []StatusPageMonitor{
		{InstanceName: "berlin", MonitorName: "Shop"},
		{MonitorID: a.ID, Label: "A"},
		{Instance: "controller", MonitorID: "m-ctl", Label: "Mail"},
	}}

	// without the fleet a remote entry is refused
	var ve *hosts.ValidationError
	if _, err := svc.CreateStatusPage(ctx, actor, in, false); !errors.As(err, &ve) || ve.Field != "monitors[0].instance" {
		t.Fatalf("remote entry outside a fleet: %v", err)
	}
	x := &memExtras{on: true, rows: map[string][]RemoteEntry{}}
	svc.SetPageExtras(x)
	p, err := svc.CreateStatusPage(ctx, actor, in, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := x.rows[p.ID]; len(got) != 2 || got[0].Position != 0 || got[0].Label != "Shop" || got[1].Position != 2 {
		t.Fatalf("stored remote entries: %+v", got)
	}

	up := 99.5
	day := func(date string, u *float64) PublicDay { return PublicDay{Date: date, Uptime: u} }
	started := now.Add(-2 * time.Hour)
	x.rows[p.ID][0].Snapshot = &PublicSnapshot{State: "down", Uptime: &up,
		Days:      []PublicDay{day("2026-12-16", &up), day("2026-12-17", nil)},
		Incidents: []PublicIncidentTime{{StartedAt: started}}}
	x.rows[p.ID][0].FetchedAt = now.Add(-181 * time.Second)

	view, err := svc.PublicView(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Monitors) != 3 {
		t.Fatalf("monitors: %+v", view.Monitors)
	}
	shop, mon, mail := view.Monitors[0], view.Monitors[1], view.Monitors[2]
	if shop.Label != "Shop" || shop.State != "down" || shop.DataFrom == nil || !shop.DataFrom.Equal(now.Add(-181*time.Second)) ||
		len(shop.Days) != 30 || shop.Days[29].Date != "2026-12-17" || shop.Days[28].Uptime == nil || shop.Days[0].Uptime != nil ||
		shop.Uptime == nil || *shop.Uptime != 99.5 {
		t.Fatalf("remote entry: %+v", shop)
	}
	if mon.Label != "A" || mon.DataFrom != nil {
		t.Fatalf("local entry: %+v", mon)
	}
	if mail.Label != "Mail" || mail.State != "unknown" || mail.DataFrom != nil || len(mail.Days) != 30 || mail.Uptime != nil {
		t.Fatalf("never fetched: %+v", mail)
	}
	if view.Overall != "down" || len(view.Incidents) != 1 || view.Incidents[0].Label != "Shop" {
		t.Fatalf("overall %q, incidents %+v", view.Overall, view.Incidents)
	}
	html, err := renderStatusHTML(view)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), "data from 11:56 UTC") || strings.Contains(string(html), "berlin") {
		t.Fatalf("html:\n%s", html)
	}

	// fresh data: no data_from
	x.rows[p.ID][0].FetchedAt = now.Add(-179 * time.Second)
	if view, _ = svc.PublicView(ctx, p.ID); view.Monitors[0].DataFrom != nil {
		t.Fatalf("fresh data has data_from: %+v", view.Monitors[0])
	}
	// list/get merge both by position; delete removes the remote rows
	got, err := svc.GetStatusPage(ctx, p.ID)
	if err != nil || len(got.Monitors) != 3 || got.Monitors[0].InstanceName != "berlin" || got.Monitors[1].MonitorID != a.ID ||
		got.Monitors[2].Instance != "controller" || got.Monitors[0].FetchedAt.IsZero() {
		t.Fatalf("get: %+v %v", got.Monitors, err)
	}
	if _, err := svc.DeleteStatusPage(ctx, actor, p.ID, false); err != nil || x.rows[p.ID] != nil {
		t.Fatalf("delete: %v %+v", err, x.rows)
	}
}

// The managed reconcile unbinds a page from a removed status host without renumbering its monitor rows: a page
// [remote, A, B] keeps that order.
func TestStatusHostRemovedKeepsOrder(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	list := []hosts.Host{{ID: "st1", Name: "Status", Kind: hosts.KindStatus, Enabled: true, Domains: []string{"status.example.test"}}}
	svc := New(Options{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Hosts: func(context.Context) (hosts.State, error) { return hosts.State{Hosts: list}, nil }})
	x := &memExtras{on: true, rows: map[string][]RemoteEntry{}}
	svc.SetPageExtras(x)
	var ids []string
	for _, n := range []string{"a", "b"} {
		m := DefaultMonitor(TypeTCP)
		m.Name, m.TCP.Host, m.TCP.Port = n, n+".example.test", 443
		if err := m.Normalize(); err != nil {
			t.Fatal(err)
		}
		if err := svc.repo.CreateMonitor(ctx, st.DB, &m); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, m.ID)
	}
	actor := proxy.Actor{Principal: authz.Principal{Kind: authz.PrincipalSession}, IP: "192.0.2.1"}
	p, err := svc.CreateStatusPage(ctx, actor, StatusPage{Name: "public", HostID: "st1", Title: "Status", Monitors: []StatusPageMonitor{
		{InstanceName: "berlin", MonitorName: "Shop"}, {MonitorID: ids[0], Label: "A"}, {MonitorID: ids[1], Label: "B"}}}, false)
	if err != nil {
		t.Fatal(err)
	}
	list = nil // the status host is deleted
	if err := svc.ReconcileNow(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := svc.GetStatusPage(ctx, p.ID)
	if err != nil || got.HostID != "" || len(got.Monitors) != 3 || got.Monitors[0].MonitorName != "Shop" ||
		got.Monitors[1].Label != "A" || got.Monitors[2].Label != "B" {
		t.Fatalf("after the host was removed: %+v %v", got, err)
	}
}
