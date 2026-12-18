package api

import (
	"slices"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/configdoc"
)

// opsPost creates an object with the session cookie and returns its ID (answer field key).
func opsPost(t *testing.T, f *fixture, cookie, path, body, key string) string {
	t.Helper()
	rec := f.do("POST", path, body, csrfHdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("POST %s: %d %s", path, rec.Code, rec.Body)
	}
	return decode(t, rec)[key].(map[string]any)["id"].(string)
}

// opsList returns the list field of a GET answer.
func opsList(t *testing.T, f *fixture, cookie, path, field string) []map[string]any {
	t.Helper()
	rec := f.do("GET", path, "", nil, cookie)
	if rec.Code != 200 {
		t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body)
	}
	var out []map[string]any
	for _, x := range decode(t, rec)[field].([]any) {
		out = append(out, x.(map[string]any))
	}
	return out
}

// planCodes returns the message codes of the plan item kind/name.
func planCodes(res map[string]any, kind, name string) []string {
	var codes []string
	items, _ := res["items"].([]any)
	for _, x := range items {
		it := x.(map[string]any)
		if it["kind"] != kind || it["name"] != name {
			continue
		}
		msgs, _ := it["messages"].([]any)
		for _, m := range msgs {
			codes = append(codes, m.(map[string]any)["code"].(string))
		}
	}
	return codes
}

const opsNtfyTopic = "fake-topic-0123456789"

func TestOpsRoundTrip(t *testing.T) {
	hostsOf := func(f *fixture, cookie string) (shop, status string) {
		shop = opsPost(t, f, cookie, "/api/v1/hosts", hostJSON("shop", "shop.example.test", ""), "host")
		status = opsPost(t, f, cookie, "/api/v1/hosts",
			`{"name":"status","kind":"status","domains":["status.example.test"],"network":{"mode":"everyone"}}`, "host")
		return shop, status
	}
	src := newFixture(t)
	cookie := src.sessionCookie(t)
	shopID, statusID := hostsOf(src, cookie)
	ch := opsPost(t, src, cookie, "/api/v1/notifications/channels",
		`{"name":"Phone","type":"ntfy","config":{"server_url":"https://ntfy.example.test"},"secrets":{"topic":"`+opsNtfyTopic+`"}}`, "channel")
	opsPost(t, src, cookie, "/api/v1/notifications/rules",
		`{"name":"Shop down","event_types":["uptime.monitor_down"],"host_ids":["`+shopID+`"],"channel_ids":["`+ch+`"]}`, "rule")
	mon := opsPost(t, src, cookie, "/api/v1/uptime/monitors",
		`{"name":"Shop health","type":"http","host_id":"`+shopID+`","http":{"url":"https://shop.example.test/health"}}`, "monitor")
	opsPost(t, src, cookie, "/api/v1/status-pages",
		`{"name":"Public","host_id":"`+statusID+`","title":"Our status","monitors":[{"monitor_id":"`+mon+`","label":"Shop"}]}`, "status_page")

	rec := src.do("GET", "/api/v1/config/export", "", nil, cookie)
	if rec.Code != 200 {
		t.Fatalf("export: %d %s", rec.Code, rec.Body)
	}
	text := decode(t, rec)["yaml"].(string)
	doc, err := configdoc.Parse([]byte(text))
	if err != nil {
		t.Fatalf("parse the export: %v\n%s", err, text)
	}
	n, u := doc.Notifications, doc.Uptime
	if n == nil || u == nil || len(n.Channels) != 1 || len(n.Rules) != 1 || len(u.Monitors) != 1 || len(u.StatusPages) != 1 ||
		!slices.Equal(n.Rules[0].Channels, []string{"Phone"}) || !slices.Equal(n.Rules[0].Hosts, []string{"shop"}) ||
		u.Monitors[0].Host != "shop" || u.StatusPages[0].Host != "status" ||
		u.StatusPages[0].Monitors[0] != (configdoc.StatusPageMonitor{Monitor: "Shop health", Label: "Shop"}) {
		t.Fatalf("export:\n%s", text)
	}
	if strings.Contains(text, opsNtfyTopic) {
		t.Fatalf("the export holds the channel secret:\n%s", text)
	}

	// an empty instance with the same hosts; the channel secret is typed into the document
	dst := newFixture(t)
	dcookie := dst.sessionCookie(t)
	dShop, dStatus := hostsOf(dst, dcookie)
	doc.Notifications.Channels[0].Body["secrets"] = map[string]any{"topic": opsNtfyTopic}
	withSecret, err := configdoc.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	code, res := configImport(t, dst, dcookie, string(withSecret), false)
	if code != 200 {
		t.Fatalf("import: %d %v", code, res)
	}
	for _, k := range [][2]string{{"notification_channel", "Phone"}, {"notification_rule", "Shop down"},
		{"uptime_monitor", "Shop health"}, {"status_page", "Public"}} {
		if s := planStatus(res, k[0], k[1]); s != "new" {
			t.Errorf("%s %q: %q", k[0], k[1], s)
		}
	}
	channels := opsList(t, dst, dcookie, "/api/v1/notifications/channels", "channels")
	rules := opsList(t, dst, dcookie, "/api/v1/notifications/rules", "rules")
	monitors := opsList(t, dst, dcookie, "/api/v1/uptime/monitors", "monitors")
	pages := opsList(t, dst, dcookie, "/api/v1/status-pages", "status_pages")
	if len(channels) != 1 || len(rules) != 1 || len(monitors) != 1 || len(pages) != 1 {
		t.Fatalf("imported: %v %v %v %v", channels, rules, monitors, pages)
	}
	if sf := channels[0]["secret_fields"].([]any); len(sf) != 1 || sf[0] != "topic" {
		t.Errorf("channel secrets: %v", channels[0])
	}
	if hs, cs := rules[0]["host_ids"].([]any), rules[0]["channel_ids"].([]any); len(hs) != 1 || hs[0] != dShop ||
		len(cs) != 1 || cs[0] != channels[0]["id"] {
		t.Errorf("rule references: %v", rules[0])
	}
	if monitors[0]["host_id"] != dShop {
		t.Errorf("monitor host: %v", monitors[0])
	}
	pm := pages[0]["monitors"].([]any)[0].(map[string]any)
	if pages[0]["host_id"] != dStatus || pm["monitor_id"] != monitors[0]["id"] || pm["label"] != "Shop" {
		t.Errorf("status page references: %v", pages[0])
	}

	// the export (without the secret) imports unchanged
	code, res = configImport(t, dst, dcookie, text, false)
	if code != 200 {
		t.Fatalf("second import: %d %v", code, res)
	}
	for _, k := range [][2]string{{"notification_channel", "Phone"}, {"notification_rule", "Shop down"},
		{"uptime_monitor", "Shop health"}, {"status_page", "Public"}} {
		if s := planStatus(res, k[0], k[1]); s != "unchanged" {
			t.Errorf("second import, %s %q: %q %v", k[0], k[1], s, planCodes(res, k[0], k[1]))
		}
	}
}

func TestExportV2NoSecretsChannels(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	const hookURL, header = "https://hooks.example.test/fake-hook-secret-0123", "fake-header-secret-4567"
	opsPost(t, f, cookie, "/api/v1/notifications/channels",
		`{"name":"Phone","type":"ntfy","config":{"server_url":"https://ntfy.example.test"},"secrets":{"topic":"`+opsNtfyTopic+`"}}`, "channel")
	opsPost(t, f, cookie, "/api/v1/notifications/channels",
		`{"name":"Hook","type":"webhook","config":{"format":"json","header_name":"X-Token"},"secrets":{"url":"`+hookURL+`","header_value":"`+header+`"}}`, "channel")
	rec := f.do("GET", "/api/v1/config/export?secrets=true", "", nil, cookie)
	if rec.Code != 200 {
		t.Fatalf("export: %d %s", rec.Code, rec.Body)
	}
	text := decode(t, rec)["yaml"].(string)
	doc, err := configdoc.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Notifications == nil || len(doc.Notifications.Channels) != 2 {
		t.Fatalf("channels missing:\n%s", text)
	}
	for _, s := range []string{opsNtfyTopic, hookURL, header, " secrets:"} {
		if strings.Contains(text, s) {
			t.Errorf("export with secrets=true holds %q:\n%s", s, text)
		}
	}
}

func TestNewChannelWithoutSecretsBlocked(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	id := opsPost(t, f, cookie, "/api/v1/notifications/channels",
		`{"name":"Phone","type":"ntfy","config":{"server_url":"https://ntfy.example.test"},"secrets":{"topic":"`+opsNtfyTopic+`"}}`, "channel")
	const head = "apiVersion: npme/v2\nkind: Config\nnotifications:\n  channels:\n"
	doc := head +
		"    - {name: Pager, type: ntfy, config: {server_url: https://ntfy.example.test}}\n" +
		"    - {name: Phone, type: ntfy, config: {server_url: https://other.example.test}}\n"
	code, res := configImport(t, f, cookie, doc, true)
	if code != 200 || planStatus(res, "notification_channel", "Pager") != "blocked" ||
		!slices.Contains(planCodes(res, "notification_channel", "Pager"), "invalid_input") ||
		planStatus(res, "notification_channel", "Phone") != "blocked" ||
		!slices.Contains(planCodes(res, "notification_channel", "Phone"), "invalid_input") {
		t.Fatalf("dry run: %d %v", code, res)
	}
	if code, res = configImport(t, f, cookie, doc, false); code != 422 || res["code"] != "config_import_blocked" {
		t.Fatalf("import: %d %v", code, res)
	}

	// same type and server: the stored secrets stay
	keep := head + "    - {name: Phone, type: ntfy, enabled: false, config: {server_url: https://ntfy.example.test}}\n"
	if code, res = configImport(t, f, cookie, keep, false); code != 200 || planStatus(res, "notification_channel", "Phone") != "update" {
		t.Fatalf("import without secrets, same server: %d %v", code, res)
	}
	c := decode(t, f.do("GET", "/api/v1/notifications/channels/"+id, "", nil, cookie))["channel"].(map[string]any)
	if sf := c["secret_fields"].([]any); c["enabled"] != false || len(sf) != 1 || sf[0] != "topic" {
		t.Fatalf("channel after the import: %v", c)
	}
}

func TestImportNeedsSectionScope(t *testing.T) {
	f := newFixture(t)
	tok := tokenWith(t, f,
		authz.Grant{Scope: authz.ScopeSettingsWrite, Kind: authz.KindAll, ID: "*"},
		authz.Grant{Scope: authz.ScopeUptimeWrite, Kind: authz.KindAll, ID: "*"})
	body := `{"yaml":"apiVersion: npme/v2\nkind: Config\nnotifications:\n  channels:\n    - {name: Pager, type: webpush}\n"}`
	rec := f.do("POST", "/api/v1/config/import?dry_run=true", body, tok, "")
	if p := decode(t, rec); rec.Code != 403 || p["code"] != "missing_scope" || !strings.Contains(p["detail"].(string), "notifications:write") {
		t.Fatalf("import without notifications:write: %d %s", rec.Code, rec.Body)
	}
}
