package uptime

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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
