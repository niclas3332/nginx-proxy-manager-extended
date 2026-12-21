package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
)

func TestAnalyticsSettingsAPI(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	svc, err := analytics.NewService(ctx, analytics.Options{Config: f.deps.Store, Audit: f.deps.Audit, Metrics: metrics.New()})
	if err != nil {
		t.Fatal(err)
	}
	f.deps.Analytics = svc
	f.handler, _ = New(f.deps)

	const path = "/api/v1/settings/analytics"
	bearer := map[string]string{"Authorization": "Bearer " + f.token(t, authz.ScopeAnalyticsRead)}
	rec := f.do("GET", path, "", bearer, "")
	if rec.Code != 200 {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec); got["privacy"] != "anonymize_after" || got["anonymize_days"] != 7.0 ||
		got["raw_retention_days"] != 30.0 || got["bots"] != "store" {
		t.Fatalf("defaults: %s", rec.Body)
	}

	const valid = `{"privacy":"anonymous","anonymize_days":7,"raw_retention_days":90,"bots":"drop"}`
	if rec := f.do("PUT", path, valid, bearer, ""); rec.Code != 403 {
		t.Fatalf("put with analytics:read: %d %s", rec.Code, rec.Body)
	}

	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	rec = f.do("PUT", path, `{"privacy":"anonymous","anonymize_days":7,"raw_retention_days":0,"bots":"drop"}`, csrf, cookie)
	if rec.Code != 422 || decode(t, rec)["code"] != "invalid_input" {
		t.Fatalf("raw_retention_days 0: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("PUT", path, valid, csrf, cookie); rec.Code != 200 {
		t.Fatalf("valid put: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("GET", path, "", bearer, "")
	if got := decode(t, rec); rec.Code != 200 || got["privacy"] != "anonymous" || got["anonymize_days"] != 7.0 ||
		got["raw_retention_days"] != 90.0 || got["bots"] != "drop" {
		t.Fatalf("get after put: %d %s", rec.Code, rec.Body)
	}

	rec = f.do("PUT", path+"?dry_run=true", `{"privacy":"full","anonymize_days":7,"raw_retention_days":90,"bots":"drop"}`, csrf, cookie)
	if got := decode(t, rec); rec.Code != 200 || got["dry_run"] != true || got["privacy"] != "full" {
		t.Fatalf("dry run: %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, f.do("GET", path, "", bearer, "")); got["privacy"] != "anonymous" {
		t.Fatalf("dry run saved: %v", got)
	}
	rec = f.do("PUT", path+"?dry_run=true", `{"privacy":"anonymous","anonymize_days":7,"raw_retention_days":0,"bots":"drop"}`, csrf, cookie)
	if rec.Code != 422 || decode(t, rec)["code"] != "invalid_input" {
		t.Fatalf("dry run raw_retention_days 0: %d %s", rec.Code, rec.Body)
	}

	entries, err := f.deps.Audit.List(ctx, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	updated := 0
	for _, e := range entries {
		if e.Action == "analytics_settings.updated" {
			updated++
		}
	}
	if updated != 1 {
		t.Fatalf("%d analytics_settings.updated audit entries, want 1", updated)
	}

	// Corrupt stored settings: the service starts with the global level off; a PUT repairs them.
	if err := f.deps.Store.KVSet(ctx, "analytics_settings", "{broken"); err != nil {
		t.Fatal(err)
	}
	adb, err := analytics.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "analytics.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adb.Close() })
	if svc, err = analytics.NewService(ctx, analytics.Options{DB: adb, Config: f.deps.Store, Audit: f.deps.Audit, Metrics: metrics.New()}); err != nil {
		t.Fatal(err)
	}
	// While the settings are invalid no row is stored, also not for a host with its own level.
	rctx, stop := context.WithCancel(ctx)
	ran := make(chan struct{})
	go func() { svc.Run(rctx); close(ran) }()
	<-svc.Ready()
	svc.SetHosts(hosts.State{Hosts: []hosts.Host{{ID: "h1", Kind: hosts.KindProxy, Domains: []string{"a.example.com"}, Privacy: "full"}}})
	for _, id := range []string{"h1", ""} {
		line, _ := json.Marshal(analytics.Line{Msec: strconv.FormatInt(time.Now().Unix(), 10), HostID: id, Host: "a.example.com", Method: "GET",
			URI: "/", Status: "200", RemoteAddr: "203.0.113.7", UA: "Mozilla/5.0"})
		svc.Pipeline().Handle(append([]byte("<190>Dec 16 12:00:00 npme: "), line...))
	}
	stop()
	<-ran // the writer stores every queued row before Run returns
	var rows int
	if err := adb.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM an_requests").Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("rows stored with invalid settings: %d, err %v", rows, err)
	}
	f.deps.Analytics = svc
	f.handler, _ = New(f.deps)
	if rec := f.do("GET", path, "", bearer, ""); rec.Code != 200 || decode(t, rec)["privacy"] != "off" || decode(t, rec)["stored_invalid"] != true {
		t.Fatalf("get with corrupt settings: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("PUT", path, valid, csrf, cookie); rec.Code != 200 {
		t.Fatalf("repairing put: %d %s", rec.Code, rec.Body)
	}
	if s, err := analytics.LoadSettings(ctx, f.deps.Store); err != nil || s.Privacy != "anonymous" {
		t.Fatalf("stored after repair: %+v, err %v", s, err)
	}
}

func TestAnalyticsAPIHostGrant(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	var ids []string
	for _, c := range []struct{ name, domain string }{{"a", "a.example.com"}, {"b", "b.example.com"}} {
		rec := f.do("POST", "/api/v1/hosts", hostJSON(c.name, c.domain, ""), csrf, cookie)
		if rec.Code != 201 {
			t.Fatalf("create: %d %s", rec.Code, rec.Body)
		}
		ids = append(ids, decode(t, rec)["host"].(map[string]any)["id"].(string))
	}

	db, err := analytics.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "analytics.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	w := analytics.NewWriter(db, metrics.New(), nil)
	wctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { w.Run(wctx); close(done) }()
	ts := time.Now().Add(-time.Hour).UnixMilli()
	for _, r := range []struct{ host, domain string }{{ids[0], "a.example.com"}, {ids[1], "b.example.com"}, {"", "_"}} {
		w.Enqueue(analytics.Row{Request: analytics.Request{TS: ts, HostID: r.host, Domain: r.domain, Method: "GET", Path: "/", Status: 200}})
	}
	if err := w.Exec(ctx, func(context.Context, *sql.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-done

	svc, err := analytics.NewService(ctx, analytics.Options{DB: db, Config: f.deps.Store, Metrics: metrics.New()})
	if err != nil {
		t.Fatal(err)
	}
	f.deps.Analytics = svc
	f.handler, _ = New(f.deps)

	domains := func(hdr map[string]string, cookie string) []string {
		t.Helper()
		rec := f.do("GET", "/api/v1/analytics/top/domains", "", hdr, cookie)
		if rec.Code != 200 {
			t.Fatalf("top domains: %d %s", rec.Code, rec.Body)
		}
		var keys []string
		for _, it := range decode(t, rec)["items"].([]any) {
			keys = append(keys, it.(map[string]any)["key"].(string))
		}
		slices.Sort(keys)
		return keys
	}
	bearer := tokenWith(t, f, authz.Grant{Scope: authz.ScopeAnalyticsRead, Kind: authz.KindHost, ID: ids[0]})
	if got := domains(bearer, ""); !slices.Equal(got, []string{"a.example.com"}) {
		t.Fatalf("token sees %v", got)
	}
	rec := f.do("GET", "/api/v1/analytics/top/domains?host="+ids[1], "", bearer, "")
	if rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("host B: %d %s", rec.Code, rec.Body)
	}
	if got := domains(nil, cookie); !slices.Equal(got, []string{"_", "a.example.com", "b.example.com"}) {
		t.Fatalf("session sees %v", got)
	}

	old := strconv.FormatInt(time.Now().Add(-60*24*time.Hour).UnixMilli(), 10)
	for _, c := range []struct{ query, code string }{
		{"asn=abc", "invalid_input"}, {"status=99", "invalid_input"}, {"path=/&from=" + old, "range_outside_raw_retention"},
		{"path=/a%00", "invalid_input"}, {"browser=%FF", "invalid_input"}, {"ip=192.0.2.5/24", "invalid_input"},
	} {
		rec := f.do("GET", "/api/v1/analytics/summary?"+c.query, "", nil, cookie)
		if rec.Code != 422 || decode(t, rec)["code"] != c.code {
			t.Fatalf("%s: %d %s", c.query, rec.Code, rec.Body)
		}
	}
}

func TestAnalyticsFilterConditionsAPI(t *testing.T) {
	f := newFixture(t)
	ts := time.Now().Add(-time.Hour).UnixMilli()
	analyticsHosts(t, f, func(ids []string) []analytics.Row {
		var rows []analytics.Row
		for i, path := range []string{"/a", "/b", "/b", "/c"} {
			rows = append(rows, analytics.Row{Request: analytics.Request{TS: ts + int64(i), HostID: ids[0], Domain: "a.example.com",
				Method: "GET", Path: path, Status: 200}, IPState: 2})
		}
		return rows
	})
	cookie := f.sessionCookie(t)
	requests := func(query string) float64 {
		t.Helper()
		rec := f.do("GET", "/api/v1/analytics/summary?"+query, "", nil, cookie)
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", query, rec.Code, rec.Body)
		}
		return decode(t, rec)["requests"].(float64)
	}
	if n := requests("filter=path:is:/a&filter=path:is:/b"); n != 0 {
		t.Fatalf("two conditions (AND): %v requests", n)
	}
	if n := requests("filter=path:is:/a,/b"); n != 3 {
		t.Fatalf("two values (OR): %v requests", n)
	}
	if n := requests("path=/b&filter=path:is:/a,/b"); n != 2 {
		t.Fatalf("old filter and condition: %v requests", n)
	}

	rec := f.do("GET", "/api/v1/analytics/values/paths?q=B", "", nil, cookie)
	body := decode(t, rec)
	if items, _ := body["items"].([]any); rec.Code != 200 || body["source"] != "raw" || len(items) != 1 ||
		items[0].(map[string]any)["key"] != "/b" || items[0].(map[string]any)["requests"] != 2.0 {
		t.Fatalf("values: %d %s", rec.Code, rec.Body)
	}

	old := strconv.FormatInt(time.Now().Add(-60*24*time.Hour).UnixMilli(), 10)
	for _, c := range []struct{ query, code, detail string }{
		{"filter=country:contains:DE", "invalid_input", "filter[0]: "},
		{"filter=path:is:/&filter=status:between:500,400", "invalid_input", "filter[1]: "},
		{"filter=path:is:/a%00", "invalid_input", ""}, // refused before the handler
		{"filter=" + strings.Repeat("x", 4097), "invalid_input", "filter[0]: "},
		{"filter=browser:not:Chrome&from=" + old, "range_outside_raw_retention", ""},
	} {
		rec := f.do("GET", "/api/v1/analytics/summary?"+c.query, "", nil, cookie)
		body := decode(t, rec)
		if detail, _ := body["detail"].(string); rec.Code != 422 || body["code"] != c.code || !strings.HasPrefix(detail, c.detail) {
			t.Fatalf("%s: %d %s", c.query, rec.Code, rec.Body)
		}
	}
	if rec := f.do("GET", "/api/v1/analytics/values/methods?from="+old, "", nil, cookie); rec.Code != 200 || decode(t, rec)["source"] != "none" {
		t.Fatalf("values before the raw retention: %d %s", rec.Code, rec.Body)
	}
}

// Own traffic is hidden by default (hidden: true); traffic=all shows it; after hide.own=false is saved the default
// queries include class own. A bad traffic value is 422; own_extra is stored in its canonical form.
func TestAnalyticsHideOwnTraffic(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	db, err := analytics.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "analytics.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	w := analytics.NewWriter(db, metrics.New(), nil)
	wctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { w.Run(wctx); close(done) }()
	ts := time.Now().Add(-10 * time.Minute).UnixMilli()
	for _, c := range []int{analytics.TrafficRemote, analytics.TrafficOwn, analytics.TrafficOwn} {
		w.Enqueue(analytics.Row{Request: analytics.Request{TS: ts, HostID: "h1", Domain: "a.example.com", Method: "GET", Path: "/", Status: 200,
			Traffic: c}, IPState: 2})
	}
	if err := w.Exec(ctx, func(context.Context, *sql.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := analytics.NewJobs(db, w, nil, nil, nil).Rollup(ctx); err != nil { // summary reads the rollups
		t.Fatal(err)
	}
	cancel()
	<-done
	svc, err := analytics.NewService(ctx, analytics.Options{DB: db, Config: f.deps.Store, Audit: f.deps.Audit, Metrics: metrics.New()})
	if err != nil {
		t.Fatal(err)
	}
	f.deps.Analytics = svc
	f.handler, _ = New(f.deps)
	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}

	summary := func(query string) (float64, any) {
		t.Helper()
		rec := f.do("GET", "/api/v1/analytics/summary"+query, "", nil, cookie)
		if rec.Code != 200 {
			t.Fatalf("summary%s: %d %s", query, rec.Code, rec.Body)
		}
		got := decode(t, rec)
		return got["requests"].(float64), got["hidden"]
	}
	if n, hidden := summary(""); n != 1 || hidden != true {
		t.Fatalf("default: %v requests, hidden %v", n, hidden)
	}
	if n, hidden := summary("?traffic=all"); n != 3 || hidden != nil {
		t.Fatalf("traffic=all: %v requests, hidden %v", n, hidden)
	}
	if n, _ := summary("?traffic=local"); n != 2 {
		t.Fatalf("traffic=local: %v requests", n)
	}
	if rec := f.do("GET", "/api/v1/analytics/summary?traffic=mine", "", nil, cookie); rec.Code != 422 || decode(t, rec)["code"] != "invalid_input" {
		t.Fatalf("traffic=mine: %d %s", rec.Code, rec.Body)
	}
	rec := f.do("GET", "/api/v1/analytics/requests?traffic=all", "", nil, cookie)
	if rec.Code != 200 {
		t.Fatalf("requests: %d %s", rec.Code, rec.Body)
	}
	kinds := []string{}
	for _, it := range decode(t, rec)["items"].([]any) {
		kinds = append(kinds, it.(map[string]any)["traffic"].(string))
	}
	slices.Sort(kinds)
	if !slices.Equal(kinds, []string{"own", "own", "remote"}) {
		t.Fatalf("request rows traffic %v", kinds)
	}

	const path = "/api/v1/settings/analytics"
	body := `{"privacy":"anonymize_after","anonymize_days":7,"raw_retention_days":30,"bots":"store",
		"hide":{"own":false,"special":true,"checks":true},"own_extra":["203.0.113.7","Home.Example.com"]}`
	if rec := f.do("PUT", path, body, csrf, cookie); rec.Code != 200 {
		t.Fatalf("put: %d %s", rec.Code, rec.Body)
	}
	got := decode(t, f.do("GET", path, "", nil, cookie))
	if hide := got["hide"].(map[string]any); hide["own"] != false || hide["special"] != true {
		t.Fatalf("hide %v", got["hide"])
	}
	if extra := got["own_extra"].([]any); len(extra) != 2 || extra[0] != "203.0.113.7/32" || extra[1] != "home.example.com" {
		t.Fatalf("own_extra %v", got["own_extra"])
	}
	if n, hidden := summary(""); n != 3 || hidden != true { // special and checks are still hidden
		t.Fatalf("default after hide.own=false: %v requests, hidden %v", n, hidden)
	}
	// a body without hide and own_extra keeps them
	if rec := f.do("PUT", path, `{"privacy":"anonymize_after","anonymize_days":7,"raw_retention_days":30,"bots":"store"}`, csrf, cookie); rec.Code != 200 {
		t.Fatalf("put without hide: %d %s", rec.Code, rec.Body)
	}
	if s := svc.Settings(); s.Hide.Own || len(s.OwnExtra) != 2 {
		t.Fatalf("kept %+v", s)
	}
	if rec := f.do("PUT", path, `{"privacy":"full","anonymize_days":7,"raw_retention_days":30,"bots":"store","own_extra":["10.0.0.1/8"]}`, csrf, cookie); rec.Code != 422 {
		t.Fatalf("own_extra with host bits: %d %s", rec.Code, rec.Body)
	}
}
