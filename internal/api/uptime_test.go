package api

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
)

func TestUptimeEndpoints(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	csrf := map[string]string{"X-NPME-Request": "1"}
	call := func(method, path, body string, want int) map[string]any {
		t.Helper()
		rec := f.do(method, path, body, csrf, cookie)
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
		return decode(t, rec)
	}
	expect := func(method, path, body string, hdr map[string]string, cookie string, want int, code string) {
		t.Helper()
		rec := f.do(method, path, body, hdr, cookie)
		if rec.Code != want || decode(t, rec)["code"] != code {
			t.Fatalf("%s %s: %d %s, want %d %s", method, path, rec.Code, rec.Body, want, code)
		}
	}
	monitors := func(hdr map[string]string) []map[string]any {
		t.Helper()
		rec := f.do("GET", "/api/v1/uptime/monitors", "", hdr, "")
		if rec.Code != 200 {
			t.Fatalf("list monitors: %d %s", rec.Code, rec.Body)
		}
		var out []map[string]any
		for _, m := range decode(t, rec)["monitors"].([]any) {
			out = append(out, m.(map[string]any))
		}
		return out
	}

	var hostIDs []string
	for _, n := range []string{"h1", "h2"} {
		m := call("POST", "/api/v1/hosts", hostJSON(n, n+".example.test", ""), 201)
		hostIDs = append(hostIDs, m["host"].(map[string]any)["id"].(string))
	}
	if err := f.deps.Uptime.ReconcileNow(context.Background()); err != nil {
		t.Fatal(err)
	}

	readTok := tokenWith(t, f, authz.Grant{Scope: authz.ScopeUptimeRead, Kind: authz.KindAll, ID: "*"})
	all := monitors(readTok)
	if len(all) != 4 {
		t.Fatalf("uptime:read sees %d monitors, want 4", len(all))
	}
	expect("POST", "/api/v1/uptime/monitors", `{"name":"x","type":"tcp","tcp":{"host":"192.0.2.1","port":80}}`, readTok, "", 403, "missing_scope")

	h1Tok := tokenWith(t, f, authz.Grant{Scope: authz.ScopeUptimeRead, Kind: authz.KindHost, ID: hostIDs[0]})
	if own := monitors(h1Tok); len(own) != 2 || own[0]["host_id"] != hostIDs[0] || own[1]["host_id"] != hostIDs[0] {
		t.Fatalf("host-limited token sees %v", own)
	}
	var managedH1 map[string]any
	for _, m := range all {
		if m["host_id"] == hostIDs[1] {
			expect("GET", "/api/v1/uptime/monitors/"+m["id"].(string), "", h1Tok, "", 403, "missing_scope")
		}
		if m["host_id"] == hostIDs[0] && m["managed"] == "http" {
			managedH1 = m
		}
	}
	if managedH1 == nil {
		t.Fatal("no default http check for h1")
	}

	shop := call("POST", "/api/v1/uptime/monitors", `{"name":"Shop health","type":"http","http":{"url":"https://shop.example.test/health"}}`, 201)["monitor"].(map[string]any)
	if shop["state"] != "pending" {
		t.Fatalf("new monitor state %v", shop["state"])
	}
	if h := shop["http"].(map[string]any); h["verify_tls"] != true || h["follow_redirects"] != true {
		t.Fatalf("omitted booleans did not default to true: %v", h)
	}
	shopID := shop["id"].(string)
	call("POST", "/api/v1/uptime/monitors?dry_run=true", `{"name":"Dry","type":"tcp","tcp":{"host":"192.0.2.1","port":80}}`, 200)
	if n := len(monitors(readTok)); n != 5 {
		t.Fatalf("after dry run: %d monitors, want 5", n)
	}

	mid := managedH1["id"].(string)
	expect("DELETE", "/api/v1/uptime/monitors/"+mid, "", csrf, cookie, 409, "managed_monitor")
	in := map[string]any{}
	for _, k := range []string{"name", "type", "enabled", "host_id", "interval_seconds", "timeout_seconds", "failure_threshold", "severity", "http"} {
		in[k] = managedH1[k]
	}
	in["http"].(map[string]any)["url"] = "http://other.example.test/"
	body, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	expect("PUT", "/api/v1/uptime/monitors/"+mid, string(body), csrf, cookie, 422, "invalid_input")

	writeTok := tokenWith(t, f, authz.Grant{Scope: authz.ScopeUptimeWrite, Kind: authz.KindAll, ID: "*"})
	expect("DELETE", "/api/v1/uptime/monitors/"+shopID, "", writeTok, "", 403, "missing_scope")

	set := call("GET", "/api/v1/settings/uptime", "", 200)
	if _, ok := set["icmp_available"]; set["results_days"] != 7.0 || !ok {
		t.Fatalf("settings %v", set)
	}
	call("PUT", "/api/v1/settings/uptime", `{"default_checks":true,"default_passive":true,"results_days":0}`, 422)

	page := `{"name":"Public","host_id":"%s","title":"Our status","monitors":[{"monitor_id":"` + shopID + `"}]}`
	call("POST", "/api/v1/status-pages", strings.Replace(page, "%s", hostIDs[0], 1), 422)
	st := call("POST", "/api/v1/hosts", `{"name":"Status","kind":"status","domains":["status.example.test"],"network":{"mode":"everyone"}}`, 201)
	statusHost := st["host"].(map[string]any)["id"].(string)
	pageID := call("POST", "/api/v1/status-pages", strings.Replace(page, "%s", statusHost, 1), 201)["status_page"].(map[string]any)["id"].(string)
	rec := f.do("GET", "/api/v1/status-pages/"+pageID, "", csrf, cookie)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "shop.example.test/health") {
		t.Fatalf("get status page: %d %s", rec.Code, rec.Body)
	}
	pub := decode(t, rec)["public"].(map[string]any)
	if l := pub["monitors"].([]any)[0].(map[string]any)["label"]; l != "Shop health" {
		t.Fatalf("public label %v", l)
	}

	from := url.QueryEscape(time.Now().Add(-30 * 24 * time.Hour).UTC().Format(time.RFC3339))
	expect("GET", "/api/v1/uptime/monitors/"+shopID+"/results?from="+from, "", csrf, cookie, 422, "range_outside_raw_retention")
	call("PUT", "/api/v1/settings/uptime", `{"default_checks":true,"default_passive":true,"results_days":1}`, 200)
	call("GET", "/api/v1/uptime/monitors/"+shopID+"/results", "", 200) // default range with a 1-day retention

	m := call("POST", "/api/v1/uptime/monitors/"+shopID+"/check?dry_run=true", "", 200)
	if _, ok := m["result"]; ok || m["dry_run"] != true {
		t.Fatalf("check dry run: %v", m)
	}
	tcpID := call("POST", "/api/v1/uptime/monitors", `{"name":"Refused","type":"tcp","tcp":{"host":"127.0.0.1","port":1}}`, 201)["monitor"].(map[string]any)["id"].(string)
	for i := range 10 {
		if m := call("POST", "/api/v1/uptime/monitors/"+tcpID+"/check", "", 200); m["result"] == nil {
			t.Fatalf("check %d: no result: %v", i+1, m)
		}
	}
	expect("POST", "/api/v1/uptime/monitors/"+tcpID+"/check", "", csrf, cookie, 429, "rate_limited")

	rec = f.do("GET", "/api/v1/uptime/overview", "", h1Tok, "")
	if rec.Code != 200 {
		t.Fatalf("overview: %d %s", rec.Code, rec.Body)
	}
	o := decode(t, rec)
	if n := o["up"].(float64) + o["down"].(float64) + o["pending"].(float64) + o["unknown"].(float64) + o["paused"].(float64); n != 2 {
		t.Fatalf("host-limited overview counts %v monitors: %v", n, o)
	}
}

// TestUptimeCheckFrom: checks from other instances only on a fleet controller and only for http, tcp, ping and cert
// monitors; instance names resolve to IDs; the answer lists the locations.
func TestUptimeCheckFrom(t *testing.T) {
	f := newFixture(t)
	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	do := func(method, path, body string, want int) map[string]any {
		t.Helper()
		rec := f.do(method, path, body, csrf, cookie)
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
		return decode(t, rec)
	}
	const sel = `"check_from":{"mode":"selected","instances":["local"]},"down_rule":"any"`
	httpMon := `{"name":"multi","type":"http","http":{"url":"https://shop.example.test/"},` + sel + `}`
	if m := do("POST", "/api/v1/uptime/monitors", httpMon, 422); m["code"] != "invalid_input" ||
		m["hint"] != "Checks from other instances need the fleet controller role." {
		t.Fatalf("not a controller: %v", m)
	}
	if err := fleetstore.NewRepo(f.deps.Store, nil).SetRole(context.Background(), fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	host := do("POST", "/api/v1/hosts", hostJSON("h1", "h1.example.test", ""), 201)["host"].(map[string]any)["id"].(string)
	passive := `{"name":"p","type":"passive","host_id":"` + host + `",` + sel + `}`
	if m := do("POST", "/api/v1/uptime/monitors", passive, 422); m["code"] != "invalid_input" || !strings.Contains(m["detail"].(string), "only http, tcp, ping and cert") {
		t.Fatalf("passive monitor: %v", m)
	}
	unknown := `{"name":"u","type":"tcp","tcp":{"host":"192.0.2.1","port":80},"check_from":{"mode":"selected","instances":["nope"]}}`
	if m := do("POST", "/api/v1/uptime/monitors", unknown, 422); m["code"] != "invalid_input" {
		t.Fatalf("unknown instance: %v", m)
	}
	mon := do("POST", "/api/v1/uptime/monitors", httpMon, 201)["monitor"].(map[string]any)
	cf := mon["check_from"].(map[string]any)
	locs := mon["locations"].([]any)
	if cf["mode"] != "selected" || len(cf["instances"].([]any)) != 1 || cf["instance_names"].([]any)[0] != "local" ||
		mon["down_rule"] != "any" || len(locs) != 1 || locs[0].(map[string]any)["id"] != "local" || locs[0].(map[string]any)["state"] != "pending" {
		t.Fatalf("monitor: %v", mon)
	}
	got := do("GET", "/api/v1/uptime/monitors/"+mon["id"].(string), "", 200)["monitor"].(map[string]any)
	if len(got["locations"].([]any)) != 1 {
		t.Fatalf("get: %v", got)
	}
}

// TestUptimeCheckFromAfterRoleOff: after the controller role ended a stored check_from is answered as local, a save
// that sends it back unchanged stores local, and a new multi-location check_from is still refused (final review
// Minor 3).
func TestUptimeCheckFromAfterRoleOff(t *testing.T) {
	f := newFixture(t)
	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	do := func(method, path, body string, want int) map[string]any {
		t.Helper()
		rec := f.do(method, path, body, csrf, cookie)
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
		return decode(t, rec)
	}
	repo := fleetstore.NewRepo(f.deps.Store, nil)
	if err := repo.SetRole(context.Background(), fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	const all = `{"name":"multi","type":"http","http":{"url":"https://shop.example.test/"},"check_from":{"mode":"all"},"down_rule":"majority"}`
	id := do("POST", "/api/v1/uptime/monitors", all, 201)["monitor"].(map[string]any)["id"].(string)
	if err := repo.SetRole(context.Background(), fleet.RoleOff); err != nil {
		t.Fatal(err)
	}
	got := do("GET", "/api/v1/uptime/monitors/"+id, "", 200)["monitor"].(map[string]any)
	if got["check_from"].(map[string]any)["mode"] != "local" || got["down_rule"] != "all" {
		t.Fatalf("answer outside a controller: %v %v", got["check_from"], got["down_rule"])
	}
	saved := do("PUT", "/api/v1/uptime/monitors/"+id, all, 200)["monitor"].(map[string]any)
	if saved["check_from"].(map[string]any)["mode"] != "local" {
		t.Fatalf("save keeping check_from: %v", saved["check_from"])
	}
	if err := repo.SetRole(context.Background(), fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	if got := do("GET", "/api/v1/uptime/monitors/"+id, "", 200)["monitor"].(map[string]any); got["check_from"].(map[string]any)["mode"] != "local" {
		t.Fatalf("the save did not store local: %v", got["check_from"])
	}
	if err := repo.SetRole(context.Background(), fleet.RoleOff); err != nil {
		t.Fatal(err)
	}
	sel := `{"name":"multi","type":"http","http":{"url":"https://shop.example.test/"},"check_from":{"mode":"selected","instances":["local"]}}`
	if m := do("PUT", "/api/v1/uptime/monitors/"+id, sel, 422); m["code"] != "invalid_input" {
		t.Fatalf("new check_from outside a controller: %v", m)
	}
}
