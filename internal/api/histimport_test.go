package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/histimport"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
)

func TestAccesslogImportEndpoints(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	// The collector answers /api/hosts; /api/logs waits until the job gives up, so the job keeps running.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/hosts" {
			_, _ = w.Write([]byte(`{"status":"success","data":[{"http_host":"a.example.test","server_name":"a.example.test",` +
				`"request_count":1,"first_seen":"2026-03-01T10:00:00.000+01:00","last_seen":"2026-03-01T10:00:00.000+01:00"}]}`))
			return
		}
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)

	adb, err := analytics.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "analytics.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adb.Close() })
	an, err := analytics.NewService(ctx, analytics.Options{DB: adb, Config: f.deps.Store, Metrics: metrics.New()})
	if err != nil {
		t.Fatal(err)
	}
	actx, astop := context.WithCancel(ctx)
	aran := make(chan struct{})
	go func() { an.Run(actx); close(aran) }()
	t.Cleanup(func() { astop(); <-aran })
	<-an.Ready()
	repo := hosts.NewRepo(f.deps.Store, time.Now)
	f.deps.History = histimport.New(histimport.Options{Deps: an.History(), Audit: f.deps.Audit, Log: f.deps.Log,
		Hosts: func(ctx context.Context) (hosts.State, error) { return repo.LoadState(ctx, f.deps.Store.DB) }})
	hctx, hstop := context.WithCancel(ctx)
	hran := make(chan struct{})
	go func() { f.deps.History.Run(hctx); close(hran) }()
	t.Cleanup(func() { hstop(); <-hran })
	f.handler, _ = New(f.deps)

	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	reader := map[string]string{"Authorization": "Bearer " + f.token(t, authz.ScopeAnalyticsRead)}
	wantProblem(t, "token without settings:write", f.do("GET", "/api/v1/import/accesslog", "", reader, ""), 403, "missing_scope")
	wantProblem(t, "unreachable", f.do("POST", "/api/v1/import/accesslog", `{"url":"http://127.0.0.1:1"}`, csrf, cookie),
		422, "accesslog_unreachable")
	wantProblem(t, "run without session", f.do("POST", "/api/v1/import/accesslog/run", `{"session_id":"none","mappings":[]}`, csrf, cookie),
		404, "import_session_missing")

	rec := f.do("POST", "/api/v1/hosts", hostJSON("a", "a.example.test", ""), csrf, cookie)
	if rec.Code != 201 {
		t.Fatalf("create host: %d %s", rec.Code, rec.Body)
	}
	hostID := decode(t, rec)["host"].(map[string]any)["id"].(string)
	rec = f.do("POST", "/api/v1/import/accesslog", `{"url":"`+srv.URL+`"}`, csrf, cookie)
	if rec.Code != 201 {
		t.Fatalf("open: %d %s", rec.Code, rec.Body)
	}
	var opened struct {
		Session struct {
			ID    string `json:"id"`
			Hosts []struct {
				SuggestedHostID string `json:"suggested_host_id"`
			} `json:"hosts"`
		} `json:"session"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &opened); err != nil || len(opened.Session.Hosts) != 1 ||
		opened.Session.Hosts[0].SuggestedHostID != hostID {
		t.Fatalf("session: %s", rec.Body)
	}
	run := `{"session_id":"` + opened.Session.ID + `","mappings":[{"source_host":"a.example.test","host_id":"` + hostID + `"}]}`
	if rec := f.do("POST", "/api/v1/import/accesslog/run", run, csrf, cookie); rec.Code != 202 {
		t.Fatalf("run: %d %s", rec.Code, rec.Body)
	}
	wantProblem(t, "second run", f.do("POST", "/api/v1/import/accesslog/run", run, csrf, cookie), 409, "accesslog_import_running")
	if rec := f.do("DELETE", "/api/v1/import/accesslog", "", csrf, cookie); rec.Code != 204 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	for range 500 {
		rec := f.do("GET", "/api/v1/import/accesslog", "", nil, cookie)
		m := decode(t, rec)
		if job, _ := m["job"].(map[string]any); job["state"] == "cancelled" {
			if m["session"] != nil {
				t.Fatalf("session after delete: %s", rec.Body)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the job was not cancelled")
}
