package api

import (
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/configdoc"
)

// Saved filters: analytics:read lists but cannot create; settings:write creates; fleet: true outside a controller is
// 409 fleet_wrong_role; a duplicate name is 409 segment_exists; a bad condition names filters[i].
func TestAnalyticsSegmentsAPI(t *testing.T) {
	f := newFixture(t)
	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	do := func(method, path, body string, hdr map[string]string, cookie string, want int) map[string]any {
		t.Helper()
		rec := f.do(method, path, body, hdr, cookie)
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
		return decode(t, rec)
	}
	const path = "/api/v1/analytics/segments"
	body := `{"name":"Retro plugin","filters":["domain:is:Retro.Example","browser:is:Java"],"pinned":true,` +
		`"alert":{"enabled":true,"metric":"share_403","op":"above","threshold":20}}`
	if m := do("POST", path+"?dry_run=true", body, csrf, cookie, 201); m["dry_run"] != true {
		t.Fatalf("dry run %v", m)
	}
	if m := do("GET", path, "", nil, cookie, 200); len(m["segments"].([]any)) != 0 {
		t.Fatalf("dry run saved: %v", m)
	}
	seg := do("POST", path, body, csrf, cookie, 201)["segment"].(map[string]any)
	alert := seg["alert"].(map[string]any)
	if seg["id"] == "" || seg["range"] != "7d" || seg["filters"].([]any)[0] != "domain:is:retro.example" || seg["fleet"] != false ||
		alert["window_minutes"] != 60.0 || alert["min_requests"] != 20.0 {
		t.Fatalf("created %v", seg)
	}
	id := seg["id"].(string)

	reader := tokenWith(t, f, authz.Grant{Scope: authz.ScopeAnalyticsRead, Kind: authz.KindAll, ID: "*"})
	if m := do("GET", path, "", reader, "", 200); len(m["segments"].([]any)) != 1 {
		t.Fatalf("reader list %v", m)
	}
	if m := do("POST", path, `{"name":"x"}`, reader, "", 403); m["code"] != "missing_scope" {
		t.Fatalf("reader create %v", m)
	}
	do("DELETE", path+"/"+id, "", reader, "", 403)
	hostReader := tokenWith(t, f, authz.Grant{Scope: authz.ScopeAnalyticsRead, Kind: authz.KindHost, ID: "h1"})
	do("GET", path, "", hostReader, "", 403)

	if m := do("POST", path, `{"name":"retro PLUGIN"}`, csrf, cookie, 409); m["code"] != "segment_exists" {
		t.Fatalf("duplicate %v", m)
	}
	if m := do("POST", path, `{"name":"f","fleet":true}`, csrf, cookie, 409); m["code"] != "fleet_wrong_role" {
		t.Fatalf("fleet on an instance %v", m)
	}
	if m := do("POST", path, `{"name":"b","filters":["path:is:/","colour:is:red"]}`, csrf, cookie, 422); !strings.HasPrefix(m["detail"].(string), "filters[1]: ") {
		t.Fatalf("bad filter %v", m)
	}

	up := do("PUT", path+"/"+id, `{"name":"Retro","range":"30d"}`, csrf, cookie, 200)["segment"].(map[string]any)
	if up["range"] != "30d" || up["alert"] != nil || up["pinned"] != false {
		t.Fatalf("updated (replaced) %v", up)
	}
	do("PUT", path+"/nope", `{"name":"x"}`, csrf, cookie, 404)
	do("DELETE", path+"/"+id, "", csrf, cookie, 200)
	if m := do("GET", path, "", nil, cookie, 200); len(m["segments"].([]any)) != 0 {
		t.Fatalf("after delete %v", m)
	}
	audit := do("GET", "/api/v1/audit?limit=50", "", nil, cookie, 200)
	var actions []string
	for _, e := range audit["entries"].([]any) {
		actions = append(actions, e.(map[string]any)["action"].(string))
	}
	for _, a := range []string{"analytics_segment.created", "analytics_segment.updated", "analytics_segment.deleted"} {
		if !strings.Contains(strings.Join(actions, " "), a) {
			t.Fatalf("audit %v lacks %s", actions, a)
		}
	}
}

// get-analytics-split: status classes, 403/404 and the previous range.
func TestAnalyticsSplitAPI(t *testing.T) {
	f := newFixture(t)
	ts := time.Now().Add(-time.Hour).UnixMilli()
	analyticsHosts(t, f, func(ids []string) []analytics.Row {
		var rows []analytics.Row
		for i, st := range []int{200, 403, 404, 500} {
			rows = append(rows, analytics.Row{Request: analytics.Request{TS: ts + int64(i), HostID: ids[0], Domain: "a.example.com",
				Method: "GET", Path: "/x", Status: st}, IPState: 2})
		}
		return rows
	})
	rec := f.do("GET", "/api/v1/analytics/split?filter=path:is:/x&compare=true", "", nil, f.sessionCookie(t))
	if rec.Code != 200 {
		t.Fatalf("split: %d %s", rec.Code, rec.Body)
	}
	m := decode(t, rec)
	st, _ := m["status"].(map[string]any)
	if st == nil {
		t.Fatalf("split %s", rec.Body)
	}
	if m["requests"] != 4.0 || m["source"] != "raw" || st["s4xx"] != 2.0 || st["s403"] != 1.0 || st["s404"] != 1.0 || st["s5xx"] != 1.0 ||
		m["previous"] == nil || len(m["points"].([]any)) == 0 {
		t.Fatalf("split %v", m)
	}
}

// The YAML document carries the local saved filters with the host by name and imports them unchanged a second time.
func TestSegmentsConfigRoundTrip(t *testing.T) {
	src := newFixture(t)
	cookie := src.sessionCookie(t)
	shop := opsPost(t, src, cookie, "/api/v1/hosts", hostJSON("shop", "shop.example.test", ""), "host")
	opsPost(t, src, cookie, "/api/v1/analytics/segments",
		`{"name":"Shop 403","host":"`+shop+`","filters":["status:is:403"],"alert":{"enabled":true,"metric":"requests","op":"above","threshold":5}}`, "segment")
	rec := src.do("GET", "/api/v1/config/export", "", nil, cookie)
	if rec.Code != 200 {
		t.Fatalf("export: %d %s", rec.Code, rec.Body)
	}
	text := decode(t, rec)["yaml"].(string)
	doc, err := configdoc.Parse([]byte(text))
	if err != nil || len(doc.Segments) != 1 || doc.Segments[0].Host == nil || *doc.Segments[0].Host != "shop" {
		t.Fatalf("export (%v):\n%s", err, text)
	}

	dst := newFixture(t)
	dcookie := dst.sessionCookie(t)
	dShop := opsPost(t, dst, dcookie, "/api/v1/hosts", hostJSON("shop", "shop.example.test", ""), "host")
	for i, want := range []string{"new", "unchanged"} {
		code, res := configImport(t, dst, dcookie, text, false)
		if code != 200 || planStatus(res, "analytics_segment", "Shop 403") != want {
			t.Fatalf("import %d: %d %v", i, code, res)
		}
	}
	list := opsList(t, dst, dcookie, "/api/v1/analytics/segments", "segments")
	if len(list) != 1 || list[0]["host"] != dShop || list[0]["alert"].(map[string]any)["threshold"] != 5.0 {
		t.Fatalf("imported %v", list)
	}
}
