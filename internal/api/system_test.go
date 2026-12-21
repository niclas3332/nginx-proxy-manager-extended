package api

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sysstats"
)

func TestSystemStatusAndHistory(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	read := tokenWith(t, f, authz.Grant{Scope: authz.ScopeMetricsRead, Kind: authz.KindAll, ID: "*"})
	other := tokenWith(t, f, authz.Grant{Scope: authz.ScopeLogsRead, Kind: authz.KindAll, ID: "*"})
	oneHost := tokenWith(t, f, authz.Grant{Scope: authz.ScopeMetricsRead, Kind: authz.KindHost, ID: "h1"})

	// without a sampler
	wantProblem(t, "no sampler", f.do("GET", "/api/v1/system/status", "", read, ""), 503, "system_unavailable")

	ctx := context.Background()
	db, err := analytics.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "analytics.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	wctx, cancel := context.WithCancel(ctx)
	w := analytics.NewWriter(db, metrics.New(), nil)
	done := make(chan struct{})
	go func() { w.Run(wctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	f.deps.System = sysstats.New(sysstats.Options{DataDir: t.TempDir(), ProcRoot: t.TempDir(), CgroupRoot: t.TempDir(),
		Queues: func() map[string]sysstats.QueueFill {
			return map[string]sysstats.QueueFill{"analytics": {Len: 2, Cap: 100}}
		}})
	f.deps.System.Sample(ctx)
	f.handler, _ = New(f.deps)

	rec := f.do("GET", "/api/v1/system/status", "", read, "")
	if rec.Code != 200 {
		t.Fatalf("status: %d %s", rec.Code, rec.Body)
	}
	m := decode(t, rec)
	for _, k := range []string{"version", "started_at", "uptime_seconds", "current", "sizes", "history_available", "nginx_status_available"} {
		if _, ok := m[k]; !ok {
			t.Errorf("status lacks %q: %v", k, m)
		}
	}
	cur := m["current"].(map[string]any)
	for _, k := range []string{"ts", "cpu_percent", "mem_working_set", "disk_used", "nginx_active", "open_fds", "queues", "dropped"} {
		if _, ok := cur[k]; !ok {
			t.Errorf("current lacks %q: %v", k, cur)
		}
	}
	if m["history_available"] != false || m["nginx_status_available"] != false || cur["nginx_active"].(float64) != -1 ||
		cur["queues"].(map[string]any)["analytics"].(map[string]any)["cap"].(float64) != 100 {
		t.Fatalf("status values: %v", m)
	}

	// history: 503 without analytics, then with a store
	wantProblem(t, "no analytics", f.do("GET", "/api/v1/system/history?range=1h", "", read, ""), 503, "analytics_unavailable")
	f.deps.SystemStore = sysstats.NewStore(db, w)
	f.handler, _ = New(f.deps)
	if err := f.deps.SystemStore.Write(ctx, sysstats.Sample{TS: time.Now().Add(-5 * time.Minute).UnixMilli(), CPUPercent: 12}); err != nil {
		t.Fatal(err)
	}
	if err := w.Exec(ctx, func(context.Context, *sql.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	rec = f.do("GET", "/api/v1/system/history?range=24h", "", read, "")
	if rec.Code != 200 {
		t.Fatalf("history: %d %s", rec.Code, rec.Body)
	}
	h := decode(t, rec)
	if h["range"] != "24h" || h["step_seconds"].(float64) != 300 || len(h["samples"].([]any)) != 1 {
		t.Fatalf("history: %v", h)
	}
	if rec := f.do("GET", "/api/v1/system/history?range=3d", "", read, ""); rec.Code != 422 {
		t.Fatalf("bad range: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("GET", "/api/v1/system/status", "", nil, cookie); rec.Code != 200 {
		t.Fatalf("session: %d %s", rec.Code, rec.Body)
	}

	// rights: metrics:read on all resources
	for name, hdr := range map[string]map[string]string{"other scope": other, "one host": oneHost} {
		for _, path := range []string{"/api/v1/system/status", "/api/v1/system/history"} {
			wantProblem(t, name+" "+path, f.do("GET", path, "", hdr, ""), 403, "missing_scope")
		}
	}
}
