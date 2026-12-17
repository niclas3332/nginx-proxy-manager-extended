package api

import (
	"context"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

func TestErrorEndpoints(t *testing.T) {
	f := newFixture(t)
	ids, svc := analyticsHosts(t, f, nil)
	h1, h2 := ids[0], ids[1]
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { svc.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	now := time.Now()
	ts := now.Add(-10 * time.Minute).UnixMilli()
	rows := []analytics.ErrorRow{
		{TS: ts, HostID: h1, Source: "request", Domain: "a.example.com", Method: "GET", Path: "/api", Status: 502, Cause: "upstream_refused", Message: "connect() failed (111: Connection refused) while connecting to upstream"},
		{TS: ts + 1, HostID: h1, Source: "request", Domain: "a.example.com", Method: "GET", Path: "/api", Status: 502, Cause: "upstream_refused", Message: "connect() failed (111: Connection refused) while connecting to upstream"},
		{TS: ts + 2, HostID: h2, Source: "request", Domain: "b.example.com", Method: "GET", Path: "/slow", Status: 504, Cause: "upstream_timeout", Message: "upstream timed out (110: Connection timed out)"},
		{TS: ts + 3, Source: "system", Cause: "reload_failed", Message: "nginx reload failed"},
	}
	if err := f.deps.Analytics.StoreErrors(ctx, rows); err != nil {
		t.Fatal(err)
	}
	from := "from=" + fmt.Sprint(now.Add(-time.Hour).UnixMilli())
	all := tokenWith(t, f, authz.Grant{Scope: authz.ScopeLogsRead, Kind: authz.KindAll, ID: "*"})
	onlyH1 := tokenWith(t, f, authz.Grant{Scope: authz.ScopeLogsRead, Kind: authz.KindHost, ID: h1})
	get := func(path string, hdr map[string]string, want int) map[string]any {
		t.Helper()
		rec := f.do("GET", path, "", hdr, "")
		if rec.Code != want {
			t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body)
		}
		return decode(t, rec)
	}
	groups := func(m map[string]any) []any { return m["groups"].([]any) }

	g := groups(get("/api/v1/errors/groups?"+from, all, 200))
	if len(g) != 3 {
		t.Fatalf("groups %v", g)
	}
	if first := g[0].(map[string]any); first["count"] != 2.0 || first["cause_name"] != "Connection refused" || first["host_id"] != h1 {
		t.Fatalf("first group %v", first)
	}
	if g := groups(get("/api/v1/errors/groups?"+from, onlyH1, 200)); len(g) != 1 {
		t.Fatalf("groups of h1 token %v", g)
	}
	if m := get("/api/v1/errors/groups?host="+h2+"&"+from, onlyH1, 403); m["code"] != "missing_scope" {
		t.Fatalf("host outside grants %v", m)
	}
	g = groups(get("/api/v1/errors/groups?group_by=cause&"+from, all, 200))
	if len(g) != 3 || g[0].(map[string]any)["host_id"] != "" {
		t.Fatalf("group_by=cause %v", g)
	}
	get("/api/v1/errors/groups?cause=nope&"+from, all, 422)
	old := fmt.Sprint(now.Add(-40 * 24 * time.Hour).UnixMilli())
	if m := get("/api/v1/errors/groups?from="+old, all, 422); m["code"] != "range_outside_raw_retention" {
		t.Fatalf("old range %v", m)
	}

	page := get("/api/v1/errors?limit=1&"+from, all, 200)
	next, _ := page["next_cursor"].(string)
	if len(page["errors"].([]any)) != 1 || next == "" {
		t.Fatalf("first page %v", page)
	}
	page2 := get("/api/v1/errors?limit=1&cursor="+url.QueryEscape(next)+"&"+from, all, 200)
	if e := page2["errors"].([]any); len(e) != 1 || e[0].(map[string]any)["id"] == page["errors"].([]any)[0].(map[string]any)["id"] {
		t.Fatalf("second page %v", page2)
	}
	if m := get("/api/v1/errors/timeseries?"+from, all, 200); m["step"] != "minute" {
		t.Fatalf("timeseries %v", m)
	}
	if m := get("/api/v1/errors/incidents", all, 200); len(m["incidents"].([]any)) != 0 {
		t.Fatalf("incidents %v", m)
	}

	body := `{"spike_detection":true,"min_errors":20,"min_rate_percent":5,"factor":3,"window_minutes":5}`
	if rec := f.do("PUT", "/api/v1/settings/errors", body, all, ""); rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("PUT with logs:read: %d %s", rec.Code, rec.Body)
	}
	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	if rec := f.do("PUT", "/api/v1/settings/errors?dry_run=true", body, csrf, cookie); rec.Code != 200 {
		t.Fatalf("dry run: %d %s", rec.Code, rec.Body)
	} else if m := decode(t, rec); m["dry_run"] != true || m["min_errors"] != 20.0 {
		t.Fatalf("dry run answer %v", m)
	}
	s := get("/api/v1/settings/errors", all, 200)
	if s["min_errors"] != 10.0 || len(s["causes"].([]any)) != 16 {
		t.Fatalf("settings %v", s)
	}
	bad := `{"spike_detection":true,"min_errors":20,"min_rate_percent":5,"factor":1,"window_minutes":5}`
	if rec := f.do("PUT", "/api/v1/settings/errors", bad, csrf, cookie); rec.Code != 422 {
		t.Fatalf("factor 1: %d %s", rec.Code, rec.Body)
	}

	f2 := newFixture(t)
	tok := tokenWith(t, f2, authz.Grant{Scope: authz.ScopeLogsRead, Kind: authz.KindAll, ID: "*"})
	if rec := f2.do("GET", "/api/v1/errors/groups", "", tok, ""); rec.Code != 503 || decode(t, rec)["code"] != "analytics_unavailable" {
		t.Fatalf("without analytics: %d %s", rec.Code, rec.Body)
	}
	if rec := f2.do("GET", "/api/v1/errors/incidents", "", tok, ""); rec.Code != 200 {
		t.Fatalf("incidents without analytics: %d %s", rec.Code, rec.Body)
	}
}
