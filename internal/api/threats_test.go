package api

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

// TestCheckIPBlocks: the block state of many addresses at once (scanner, fleet copy, CrowdSec, ended blocks, ranges)
// and the matching blocked user agents.
func TestCheckIPBlocks(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	now := time.Now()
	day := 24 * time.Hour
	repo := scanner.NewRepo(f.deps.Store, time.Now)
	insert := func(target, reason string, created, expires, released time.Time) string {
		t.Helper()
		a, p, err := scanner.ParseTarget(target)
		if err != nil {
			t.Fatal(err)
		}
		b := scanner.Block{IP: a, Net: p, Reason: reason, CreatedAt: created, CreatedBy: "auto", ExpiresAt: expires, ReleasedAt: released}
		if p.IsValid() {
			b.IP = p.Addr()
		}
		if !released.IsZero() {
			b.ReleasedBy = "admin"
		}
		if err := repo.Insert(ctx, f.deps.Store.DB, &b); err != nil {
			t.Fatal(err)
		}
		return b.ID
	}
	rule := insert("203.0.113.1", "rule:attack_paths", now.Add(-time.Hour), now.Add(time.Hour), time.Time{})
	fleetID := insert("203.0.113.2", "fleet:manual", now.Add(-time.Hour), time.Time{}, time.Time{})
	ended := insert("203.0.113.3", "manual", now.Add(-11*day), time.Time{}, now.Add(-10*day))
	insert("203.0.113.4", "manual", now.Add(-41*day), time.Time{}, now.Add(-40*day))
	insert("198.51.100.0/24", "manual", now.Add(-time.Hour), time.Time{}, time.Time{})
	if err := f.deps.Scanner.Load(ctx); err != nil {
		t.Fatal(err)
	}

	// a CrowdSec ban of 203.0.113.5
	const key = "fake-bouncer-key-for-tests-0020"
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("X-Api-Key") != key:
			w.WriteHeader(403)
		case r.URL.Path == "/v1/decisions/stream" && r.URL.Query().Get("startup") == "true":
			io.WriteString(w, `{"new":[{"id":42,"origin":"CAPI","scenario":"crowdsecurity/http-probing","scope":"Ip","type":"ban","value":"203.0.113.5","duration":"4h"}],"deleted":null}`)
		case r.URL.Path == "/v1/decisions/stream":
			io.WriteString(w, `{}`)
		default:
			io.WriteString(w, "null")
		}
	}))
	defer lapi.Close()
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go f.deps.CrowdSec.Run(rctx)
	if rec := f.do("PUT", "/api/v1/settings/crowdsec", fmt.Sprintf(`{"enabled":true,"lapi_url":%q,"key":%q}`, lapi.URL, key), csrf, cookie); rec.Code != 200 {
		t.Fatalf("crowdsec settings: %d %s", rec.Code, rec.Body)
	}
	for i := 0; len(f.deps.CrowdSec.ActiveFor([]netip.Addr{netip.MustParseAddr("203.0.113.5")})) == 0; i++ {
		if i == 200 {
			t.Fatal("the decision was not applied")
		}
		time.Sleep(20 * time.Millisecond)
	}

	body := `{"ips":["203.0.113.1","203.0.113.2","203.0.113.3","203.0.113.4","198.51.100.77","203.0.113.5","nope"],` +
		`"user_agents":["zgrab/0.x","Mozilla/5.0"]}`
	rec := f.do("POST", "/api/v1/scanner/check", body, csrf, cookie)
	if rec.Code != 200 {
		t.Fatalf("check: %d %s", rec.Code, rec.Body)
	}
	m := decode(t, rec)
	type src struct{ kind, reason, id string }
	want := []struct {
		state string
		src   []src
	}{
		{"blocked", []src{{"scanner", "rule:attack_paths", rule}}},
		{"blocked", []src{{"fleet", "fleet:manual", fleetID}}},
		{"was_blocked", []src{{"scanner", "manual", ended}}},
		{"none", nil},
		{"blocked", []src{{"scanner", "manual", ""}}},
		{"blocked", []src{{"crowdsec", "crowdsecurity/http-probing", "42"}}},
		{"invalid", nil},
	}
	ips := m["ips"].([]any)
	if len(ips) != len(want) {
		t.Fatalf("ips %v", ips)
	}
	for i, w := range want {
		e := ips[i].(map[string]any)
		srcs := e["sources"].([]any)
		if e["state"] != w.state || len(srcs) != len(w.src) {
			t.Fatalf("ip %d: %v", i, e)
		}
		for j, s := range w.src {
			x := srcs[j].(map[string]any)
			if x["kind"] != s.kind || x["reason"] != s.reason || (s.id != "" && x["id"] != s.id) {
				t.Fatalf("ip %d source %d: %v", i, j, x)
			}
		}
	}
	if x := ips[2].(map[string]any)["sources"].([]any)[0].(map[string]any); x["ended_at"] != float64(now.Add(-10*day).UnixMilli()) {
		t.Fatalf("ended block %v", x)
	}
	uas := m["user_agents"].([]any)
	if len(uas) != 1 || uas[0].(map[string]any)["ua"] != "zgrab/0.x" || uas[0].(map[string]any)["pattern"] != "zgrab" {
		t.Fatalf("user agents %v", uas)
	}

	many := make([]string, 501)
	for i := range many {
		many[i] = fmt.Sprintf(`"203.0.%d.%d"`, i/256, i%256)
	}
	if rec := f.do("POST", "/api/v1/scanner/check", `{"ips":[`+strings.Join(many, ",")+`]}`, csrf, cookie); rec.Code != 422 {
		t.Fatalf("501 addresses: %d %s", rec.Code, rec.Body)
	}
	analyticsOnly := tokenWith(t, f, authz.Grant{Scope: authz.ScopeAnalyticsRead, Kind: authz.KindAll, ID: "*"})
	if rec := f.do("POST", "/api/v1/scanner/check", `{"ips":["203.0.113.1"]}`, analyticsOnly, ""); rec.Code != 403 {
		t.Fatalf("without logs:read: %d %s", rec.Code, rec.Body)
	}

	// post-fleet-live without a controller: the local entry only
	rec = f.do("POST", "/api/v1/fleet/live/check-ip-blocks", `{"ips":["203.0.113.1"]}`, csrf, cookie)
	if rec.Code != 200 {
		t.Fatalf("post-fleet-live: %d %s", rec.Code, rec.Body)
	}
	inst := decode(t, rec)["instances"].([]any)
	if len(inst) != 1 || inst[0].(map[string]any)["id"] != "local" ||
		inst[0].(map[string]any)["body"].(map[string]any)["ips"].([]any)[0].(map[string]any)["state"] != "blocked" {
		t.Fatalf("post-fleet-live answer %s", rec.Body)
	}
	if rec := f.do("POST", "/api/v1/fleet/live/list-audit", `{}`, csrf, cookie); rec.Code != 404 {
		t.Fatalf("GET operation through post-fleet-live: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("GET", "/api/v1/fleet/live/check-ip-blocks", "", nil, cookie); rec.Code != 404 {
		t.Fatalf("POST operation through get-fleet-live: %d %s", rec.Code, rec.Body)
	}
}

// TestThreatsEndpoints: the shape of get-threats, list-threat-addresses and get-threat-address, the scopes and 503
// without analytics.
func TestThreatsEndpoints(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cookie := f.sessionCookie(t)
	if rec := f.do("GET", "/api/v1/threats", "", nil, cookie); rec.Code != 503 || decode(t, rec)["code"] != "analytics_unavailable" {
		t.Fatalf("without analytics: %d %s", rec.Code, rec.Body)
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
	now := time.Now()
	add := func(ip string, status, block, rule int) {
		w.Enqueue(analytics.Row{Request: analytics.Request{TS: now.Add(-time.Hour).UnixMilli(), HostID: "h1", Domain: "a.example",
			Method: "GET", Path: "/.env", Status: status, IP: netip.MustParseAddr(ip), BlockClass: block, Rule: rule}, IP: ip})
	}
	add("203.0.113.1", 404, 0, analytics.RuleAttackPaths)
	add("203.0.113.1", 444, analytics.BlockScanner, 0)
	add("203.0.113.9", 200, 0, 0)
	if err := w.Exec(ctx, func(context.Context, *sql.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := analytics.NewJobs(db, w, time.Now, nil, nil).Rollup(ctx); err != nil {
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

	get := func(path string, want int) map[string]any {
		t.Helper()
		rec := f.do("GET", path, "", nil, cookie)
		if rec.Code != want {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
		return decode(t, rec)
	}
	m := get("/api/v1/threats?range=24h", 200)
	kpis := m["kpis"].(map[string]any)
	if m["step"] != "hour" || m["requests"] != float64(3) || kpis["rejected"] != float64(1) || kpis["rejected_addresses"] != float64(1) ||
		kpis["detected_addresses"] != float64(1) || kpis["detection_rate"] != 0.5 || m["raw"] != true || m["funnel"] == nil ||
		len(m["buckets"].([]any)) < 24 {
		t.Fatalf("threats %v", m)
	}
	rej := m["rejections"].([]any)
	if len(rej) != 1 || rej[0].(map[string]any)["class"] != "scanner" || rej[0].(map[string]any)["total"] != float64(1) {
		t.Fatalf("rejections %v", rej)
	}
	top := m["top"].(map[string]any)
	if len(top["paths"].([]any)) != 1 || len(top["rules"].([]any)) != 1 || top["hosts"].([]any)[0].(map[string]any)["host_id"] != "h1" {
		t.Fatalf("top %v", top)
	}
	get("/api/v1/threats?range=1y", 422)
	get("/api/v1/threats?filter=blocked:is:nope", 422)

	items := get("/api/v1/threats/addresses?range=7d&limit=10", 200)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["ip"] != "203.0.113.1" || items[0].(map[string]any)["rejected"] != float64(1) {
		t.Fatalf("addresses %v", items)
	}
	p := get("/api/v1/threats/addresses/203.0.113.1?range=24h", 200)
	if p["ip"] != "203.0.113.1" || p["requests"] != float64(2) || p["note"] != nil || len(p["timeline"].([]any)) < 24 {
		t.Fatalf("profile %v", p)
	}
	if m := get("/api/v1/threats/addresses/not-an-ip", 422); m["code"] != "invalid_input" {
		t.Fatalf("bad address %v", m)
	}
	// get-fleet-live passes the address of get-threat-address as the query parameter ip
	live := get("/api/v1/fleet/live/get-threat-address?ip=203.0.113.1&range=24h", 200)["instances"].([]any)
	if len(live) != 1 || live[0].(map[string]any)["body"].(map[string]any)["ip"] != "203.0.113.1" {
		t.Fatalf("live profile %v", live)
	}
	get("/api/v1/fleet/live/get-threat-address", 422)

	analyticsOnly := tokenWith(t, f, authz.Grant{Scope: authz.ScopeAnalyticsRead, Kind: authz.KindAll, ID: "*"})
	for _, path := range []string{"/api/v1/threats", "/api/v1/threats/addresses", "/api/v1/threats/addresses/203.0.113.1"} {
		if rec := f.do("GET", path, "", analyticsOnly, ""); rec.Code != 403 {
			t.Fatalf("%s without logs:read: %d %s", path, rec.Code, rec.Body)
		}
	}
	logsOnly := tokenWith(t, f, authz.Grant{Scope: authz.ScopeLogsRead, Kind: authz.KindAll, ID: "*"})
	if rec := f.do("GET", "/api/v1/threats", "", logsOnly, ""); rec.Code != 403 {
		t.Fatalf("without analytics:read: %d %s", rec.Code, rec.Body)
	}
	both := tokenWith(t, f, authz.Grant{Scope: authz.ScopeLogsRead, Kind: authz.KindAll, ID: "*"},
		authz.Grant{Scope: authz.ScopeAnalyticsRead, Kind: authz.KindAll, ID: "*"})
	if rec := f.do("GET", "/api/v1/threats", "", both, ""); rec.Code != 200 {
		t.Fatalf("with both scopes: %d %s", rec.Code, rec.Body)
	}
}
