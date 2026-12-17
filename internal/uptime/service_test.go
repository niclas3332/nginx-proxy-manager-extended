package uptime

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// managedOf returns the managed monitor of hostID with the given check, or false.
func managedOf(t *testing.T, s *Service, hostID, managed string) (MonitorView, bool) {
	t.Helper()
	list, err := s.ListMonitors(context.Background(), MonitorFilter{HostID: hostID})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range list {
		if v.Managed == managed {
			return v, true
		}
	}
	return MonitorView{}, false
}

func fieldOf(err error) string {
	var ve *hosts.ValidationError
	if errors.As(err, &ve) {
		return ve.Field
	}
	return ""
}

func TestReconcile(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	clock := &fakeClock{t: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}

	h1 := hosts.Host{ID: "h1", Name: "Shop", Kind: hosts.KindProxy, Enabled: true, Domains: []string{"*.example.test", "shop.example.test"},
		Proxy: &hosts.ProxyConfig{Scheme: "http", Host: "app", Port: 8080}}
	s1 := hosts.Host{ID: "s1", Name: "DB", Kind: hosts.KindStream, Enabled: true, Stream: &hosts.StreamConfig{Port: 15432, Protocol: "tcp", Host: "db", ForwardPort: 5432}}
	r1 := hosts.Host{ID: "r1", Name: "Old", Kind: hosts.KindRedirect, Enabled: true, Domains: []string{"old.example.test"},
		Redirect: &hosts.RedirectConfig{Scheme: "auto", Domain: "shop.example.test", Code: 301}}
	u1 := hosts.Host{ID: "u1", Name: "DNS", Kind: hosts.KindStream, Enabled: true, Stream: &hosts.StreamConfig{Port: 5353, Protocol: "udp", Host: "dns", ForwardPort: 53}}
	w1 := hosts.Host{ID: "w1", Name: "Site", Kind: hosts.KindSite, Enabled: true, Domains: []string{"www.example.test"},
		Site: &hosts.SiteConfig{SiteID: "site1"}}
	a1 := hosts.Host{ID: "a1", Name: "App", Kind: hosts.KindApp, Enabled: true, Domains: []string{"app.example.test"},
		App: &hosts.AppConfig{AppID: "app1", Websockets: true}}
	cur := hosts.State{Hosts: []hosts.Host{h1, s1, r1, u1, w1, a1}}

	svc := New(Options{
		Store: st, Audit: audit.NewLogger(st, clock.now),
		Hosts: func(context.Context) (hosts.State, error) { return cur, nil },
		Now:   clock.now, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	svc.sched.probe = func(context.Context, Monitor) Outcome { return Outcome{OK: true, MS: 5} }
	actor := proxy.Actor{Principal: authz.Principal{Kind: authz.PrincipalSession}, IP: "192.0.2.1"}
	reconcile := func(hs ...hosts.Host) {
		t.Helper()
		cur = hosts.State{Hosts: hs}
		if err := svc.ReconcileNow(ctx); err != nil {
			t.Fatal(err)
		}
	}

	reconcile(h1, s1, r1, u1, w1, a1)
	all, err := svc.ListMonitors(ctx, MonitorFilter{})
	if err != nil || len(all) != 3 {
		t.Fatalf("monitors: %d %v", len(all), err)
	}
	if list, _ := svc.ListMonitors(ctx, MonitorFilter{HostID: "w1"}); len(list) != 0 {
		t.Fatalf("site host got %d managed monitors, want none", len(list))
	}
	if list, _ := svc.ListMonitors(ctx, MonitorFilter{HostID: "a1"}); len(list) != 0 {
		t.Fatalf("app host got %d managed monitors, want none", len(list))
	}
	web, ok := managedOf(t, svc, "h1", "http")
	if !ok || web.Name != "Shop" || web.Type != TypeHTTP || web.HTTP.URL != "http://app:8080/" || web.HTTP.HostHeader != "shop.example.test" ||
		web.HTTP.VerifyTLS || web.HTTP.FollowRedirects || web.HTTP.ExpectedStatus != "100-499" || web.State != StatePending {
		t.Fatalf("h1 http: %+v %+v", web.Monitor, web.HTTP)
	}
	if p, ok := managedOf(t, svc, "h1", "passive"); !ok || p.Name != "Shop (traffic)" || p.Type != TypePassive || p.PassiveWindow == nil {
		t.Fatalf("h1 passive: %+v", p)
	}
	if m, ok := managedOf(t, svc, "s1", "tcp"); !ok || m.TCP.Host != "db" || m.TCP.Port != 5432 || m.Name != "DB" {
		t.Fatalf("s1 tcp: %+v", m)
	}

	// Upstream change: same monitor, new URL.
	h1.Proxy = &hosts.ProxyConfig{Scheme: "https", Host: "app2", Port: 8443}
	reconcile(h1, s1, r1, u1)
	if m, _ := managedOf(t, svc, "h1", "http"); m.ID != web.ID || m.HTTP.URL != "https://app2:8443/" {
		t.Fatalf("after upstream change: %s %+v", m.ID, m.HTTP)
	}

	// Kind change to redirect: both monitors and their results are gone.
	if err := svc.repo.InsertResults(ctx, st.DB, []Result{{MonitorID: web.ID, Time: clock.now(), OK: true, State: StateUp, MS: 5}}); err != nil {
		t.Fatal(err)
	}
	h1r := h1
	h1r.Kind, h1r.Proxy, h1r.Redirect = hosts.KindRedirect, nil, &hosts.RedirectConfig{Scheme: "auto", Domain: "example.test", Code: 301}
	reconcile(h1r, s1, r1, u1)
	if list, _ := svc.ListMonitors(ctx, MonitorFilter{HostID: "h1"}); len(list) != 0 {
		t.Fatalf("h1 monitors after kind change: %d", len(list))
	}
	if res, err := svc.repo.Results(ctx, st.DB, web.ID, clock.now().Add(-time.Hour), clock.now().Add(time.Hour), 10); err != nil || len(res) != 0 {
		t.Fatalf("results after delete: %d %v", len(res), err)
	}

	// Default checks off: a new host gets only the passive check; on again: created.
	if _, err := svc.UpdateSettings(ctx, actor, Settings{DefaultChecks: false, DefaultPassive: true, ResultsDays: 7}, false); err != nil {
		t.Fatal(err)
	}
	h2 := hosts.Host{ID: "h2", Name: "Blog", Kind: hosts.KindProxy, Enabled: true, Domains: []string{"blog.example.test"},
		Proxy: &hosts.ProxyConfig{Scheme: "http", Host: "192.0.2.10", Port: 80}}
	reconcile(h1, s1, r1, u1, h2)
	if _, ok := managedOf(t, svc, "h2", "http"); ok {
		t.Fatal("h2 got an http check with default checks off")
	}
	if _, ok := managedOf(t, svc, "h2", "passive"); !ok {
		t.Fatal("h2 has no passive check")
	}
	if _, err := svc.UpdateSettings(ctx, actor, Settings{DefaultChecks: true, DefaultPassive: true, ResultsDays: 7}, false); err != nil {
		t.Fatal(err)
	}
	h2web, ok := managedOf(t, svc, "h2", "http")
	if !ok {
		t.Fatal("h2 http check not created after default checks on")
	}

	// Managed monitors: no delete, derived fields read-only, the rest editable.
	if _, err := svc.DeleteMonitor(ctx, actor, h2web.ID, false); !errors.Is(err, ErrManaged) {
		t.Fatalf("delete managed: %v", err)
	}
	in := h2web.Monitor.clone()
	in.HTTP.URL = "http://192.0.2.11/"
	if _, err := svc.UpdateMonitor(ctx, actor, h2web.ID, in, false); fieldOf(err) != "http.url" {
		t.Fatalf("update managed url: %v", err)
	}
	in = h2web.Monitor.clone()
	in.Interval = 120 * time.Second
	if v, err := svc.UpdateMonitor(ctx, actor, h2web.ID, in, false); err != nil || v.Interval != 120*time.Second {
		t.Fatalf("update managed interval: %v %v", v.Interval, err)
	}
	reconcile(h1, s1, r1, u1, h2)
	if m, _ := managedOf(t, svc, "h2", "http"); m.Interval != 120*time.Second {
		t.Fatalf("reconcile reset the interval: %v", m.Interval)
	}

	// Disabled host: its monitors are paused.
	h2.Enabled = false
	reconcile(h1, s1, r1, u1, h2)
	list, _ := svc.ListMonitors(ctx, MonitorFilter{HostID: "h2"})
	if len(list) != 2 {
		t.Fatalf("h2 monitors: %d", len(list))
	}
	for _, v := range list {
		if v.Paused != "host_disabled" || v.State != StatePaused {
			t.Fatalf("%s: paused %q state %s", v.Name, v.Paused, v.State)
		}
	}

	// Check now: 10 per minute.
	db, _ := managedOf(t, svc, "s1", "tcp")
	for i := range 11 {
		res, err := svc.CheckNow(ctx, actor, db.ID, false)
		if i < 10 && (err != nil || !res.OK || res.State != StateUp) {
			t.Fatalf("check %d: %+v %v", i+1, res, err)
		}
		if i == 10 && !errors.Is(err, ErrRateLimited) {
			t.Fatalf("check 11: %v", err)
		}
	}

	// Status pages: the host must be of kind status; a page whose host is gone becomes a draft.
	page := StatusPage{Name: "Public", HostID: "h2", Title: "Status", Monitors: []StatusPageMonitor{{MonitorID: db.ID}}}
	if _, err := svc.CreateStatusPage(ctx, actor, page, false); fieldOf(err) != "host_id" {
		t.Fatalf("page on a proxy host: %v", err)
	}
	st1 := hosts.Host{ID: "st1", Name: "Status", Kind: hosts.KindStatus, Enabled: true, Domains: []string{"status.example.test"}}
	reconcile(h1, s1, r1, u1, h2, st1)
	page.HostID = "st1"
	p, err := svc.CreateStatusPage(ctx, actor, page, false)
	if err != nil || p.HostID != "st1" || p.Monitors[0].Label != "DB" {
		t.Fatalf("create page: %+v %v", p, err)
	}
	reconcile(h1, s1, r1, u1, h2)
	if p, err := svc.GetStatusPage(ctx, p.ID); err != nil || p.HostID != "" {
		t.Fatalf("page after host delete: %q %v", p.HostID, err)
	}
}

// lockedBuffer is a log output that the test reads while the service writes to it.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// A reconcile of a hook state that fails is tried again with the same state and then applies.
func TestReconcileRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	st, err := store.Open(ctx, config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	logs := &lockedBuffer{}
	svc := New(Options{Store: st, Log: slog.New(slog.NewTextHandler(logs, nil))})
	svc.retryDelay = 20 * time.Millisecond

	// The reconcile fails while the monitor table is missing.
	if _, err := st.DB.ExecContext(ctx, "ALTER TABLE uptime_monitors RENAME TO uptime_monitors_off"); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { svc.reconcileLoop(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	h1 := hosts.Host{ID: "h1", Name: "Shop", Kind: hosts.KindProxy, Enabled: true, Domains: []string{"shop.example.test"},
		Proxy: &hosts.ProxyConfig{Scheme: "http", Host: "192.0.2.10", Port: 8080}}
	svc.SetHosts(hosts.State{Hosts: []hosts.Host{h1}})

	waitUntil(t, func() bool { return strings.Contains(logs.String(), "updating the default uptime checks failed") })
	if _, err := st.DB.ExecContext(ctx, "ALTER TABLE uptime_monitors_off RENAME TO uptime_monitors"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { _, ok := managedOf(t, svc, "h1", "http"); return ok })
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 5 s")
		}
	}
}
