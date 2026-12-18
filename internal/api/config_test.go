package api

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/configdoc"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sso"
)

func TestConfigEndpoints(t *testing.T) {
	f := newFixture(t)
	f.applier.render = true
	cookie := f.sessionCookie(t)
	id := func(path, body, key string) string {
		t.Helper()
		rec := f.do("POST", path, body, csrfHdr, cookie)
		if rec.Code != 201 {
			t.Fatalf("POST %s: %d %s", path, rec.Code, rec.Body)
		}
		return decode(t, rec)[key].(map[string]any)["id"].(string)
	}
	listID := id("/api/v1/access-lists", `{"name":"staff","satisfy":"all","users":[{"username":"alice","password":"fake-secret-value-123"}]}`, "access_list")
	certID := id("/api/v1/certificates", `{"name":"shop-cert","source":"acme","domains":["shop.example.com"],"challenge":"http"}`, "certificate")
	hostID := id("/api/v1/hosts", hostJSON("shop", "shop.example.com", `,"access_list_id":"`+listID+`","certificate_id":"`+certID+`"`), "host")

	// export: config:export only, no secrets
	tok := tokenWith(t, f, authz.Grant{Scope: authz.ScopeConfigExport, Kind: authz.KindAll, ID: "*"})
	rec := f.do("GET", "/api/v1/config/export", "", tok, "")
	if rec.Code != 200 {
		t.Fatalf("export: %d %s %s", rec.Code, rec.Body, f.logs)
	}
	m := decode(t, rec)
	doc, _ := m["yaml"].(string)
	if !strings.Contains(doc, "shop.example.com") || strings.Contains(doc, "$2a$") || strings.Contains(doc, "fake-secret-value-123") {
		t.Fatalf("export without secrets: %s", doc)
	}
	if c := m["counts"].(map[string]any); c["hosts"] != float64(1) || c["access_lists"] != float64(1) || c["certificates"] != float64(1) {
		t.Errorf("counts %v", c)
	}
	rec = f.do("GET", "/api/v1/config/export?secrets=true", "", tok, "")
	if p := decode(t, rec); rec.Code != 403 || p["code"] != "missing_scope" || !strings.Contains(p["detail"].(string), "config:export-secrets") {
		t.Fatalf("secrets without config:export-secrets: %d %s", rec.Code, rec.Body)
	}

	rec = f.do("GET", "/api/v1/config/export", "", nil, cookie)
	if rec.Code != 200 {
		t.Fatalf("session export: %d %s", rec.Code, rec.Body)
	}
	doc = decode(t, rec)["yaml"].(string)
	if rec := f.do("DELETE", "/api/v1/hosts/"+hostID, "", csrfHdr, cookie); rec.Code != 200 {
		t.Fatalf("delete host: %d %s", rec.Code, rec.Body)
	}

	type item struct {
		Kind, Name, Status string
	}
	type importResult struct {
		DryRun bool   `json:"dry_run"`
		Items  []item `json:"items"`
		Diff   string `json:"diff"`
	}
	body := func(doc string) string {
		b, _ := json.Marshal(map[string]string{"yaml": doc})
		return string(b)
	}
	imp := func(doc string, dryRun bool) (int, importResult, string) {
		t.Helper()
		path := "/api/v1/config/import"
		if dryRun {
			path += "?dry_run=true"
		}
		rec := f.do("POST", path, body(doc), csrfHdr, cookie)
		var res importResult
		if rec.Code == 200 {
			if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
				t.Fatal(err)
			}
		}
		return rec.Code, res, rec.Body.String()
	}
	hostCount := func() int {
		t.Helper()
		return len(decode(t, f.do("GET", "/api/v1/hosts", "", nil, cookie))["hosts"].([]any))
	}

	code, res, raw := imp(doc, true)
	if code != 200 || !res.DryRun {
		t.Fatalf("dry run: %d %s", code, raw)
	}
	found := false
	for _, it := range res.Items {
		if it.Kind == "host" && it.Name == "shop" && it.Status == "new" {
			found = true
		}
	}
	if !found || !strings.Contains(res.Diff, "server_name shop.example.com") {
		t.Fatalf("dry run items %v diff %q", res.Items, res.Diff)
	}
	if n := hostCount(); n != 0 {
		t.Fatalf("dry run stored %d hosts", n)
	}

	if code, _, raw := imp(doc, false); code != 200 {
		t.Fatalf("import: %d %s", code, raw)
	}
	hs := decode(t, f.do("GET", "/api/v1/hosts", "", nil, cookie))["hosts"].([]any)
	if len(hs) != 1 || hs[0].(map[string]any)["access_list_id"] != listID || hs[0].(map[string]any)["certificate_id"] != certID {
		t.Fatalf("hosts after import: %v", hs)
	}
	imported := false
	for _, e := range decode(t, f.do("GET", "/api/v1/audit?limit=100", "", nil, cookie))["entries"].([]any) {
		imported = imported || e.(map[string]any)["action"] == "config.imported"
	}
	if !imported {
		t.Error("no config.imported audit entry")
	}

	reloads := f.applier.activated
	code, res, raw = imp(doc, false)
	if code != 200 || res.Diff != "" || f.applier.activated != reloads {
		t.Fatalf("same import again: %d diff %q reloads %d → %d: %s", code, res.Diff, reloads, f.applier.activated, raw)
	}
	for _, it := range res.Items {
		if it.Status != "unchanged" {
			t.Errorf("same import again: %+v", it)
		}
	}

	blocked := doc + "  - name: other\n    kind: dead\n    domains: [other.example.com]\n    access_list: missing\n    network:\n      mode: everyone\n"
	if !strings.Contains(doc, "\nhosts:\n") {
		t.Fatalf("export has no hosts section at the end: %s", doc)
	}
	rec = f.do("POST", "/api/v1/config/import", body(blocked), csrfHdr, cookie)
	if p := decode(t, rec); rec.Code != 422 || p["code"] != "config_import_blocked" || !strings.Contains(p["detail"].(string), "other") {
		t.Fatalf("blocked import: %d %s", rec.Code, rec.Body)
	}

	rec = f.do("POST", "/api/v1/config/import", body("apiVersion: npme/v1\nkind: Config\nhosts: [\n"), csrfHdr, cookie)
	if p := decode(t, rec); rec.Code != 422 || p["code"] != "config_invalid" || !strings.Contains(p["detail"].(string), "line") {
		t.Fatalf("malformed YAML: %d %s", rec.Code, rec.Body)
	}

	rec = f.do("POST", "/api/v1/config/import", body(strings.Repeat("a", 5<<20+1)), csrfHdr, cookie)
	if rec.Code != 413 || decode(t, rec)["code"] != "body_too_large" {
		t.Fatalf("5 MiB body: %d %.300s", rec.Code, rec.Body)
	}
}

// configImport posts a document to import-config with the session cookie.
func configImport(t *testing.T, f *fixture, cookie, doc string, dryRun bool) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"yaml": doc})
	path := "/api/v1/config/import"
	if dryRun {
		path += "?dry_run=true"
	}
	rec := f.do("POST", path, string(b), csrfHdr, cookie)
	return rec.Code, decode(t, rec)
}

// planStatus returns the status of the plan item kind/name ("" when missing).
func planStatus(res map[string]any, kind, name string) string {
	items, _ := res["items"].([]any)
	for _, x := range items {
		it := x.(map[string]any)
		if it["kind"] == kind && it["name"] == name {
			return it["status"].(string)
		}
	}
	return ""
}

func TestSettingsRoundTrip(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	db, err := analytics.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "analytics.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	svc, err := analytics.NewService(ctx, analytics.Options{DB: db, Config: f.deps.Store, Metrics: metrics.New(), Audit: f.deps.Audit})
	if err != nil {
		t.Fatal(err)
	}
	f.deps.Analytics = svc
	f.handler, _ = New(f.deps)
	cookie := f.sessionCookie(t)

	rec := f.do("GET", "/api/v1/config/export", "", nil, cookie)
	if rec.Code != 200 {
		t.Fatalf("export: %d %s", rec.Code, rec.Body)
	}
	text := decode(t, rec)["yaml"].(string)
	doc, err := configdoc.Parse([]byte(text))
	if err != nil {
		t.Fatalf("parse the export: %v\n%s", err, text)
	}
	if doc.APIVersion != "npme/v2" || doc.Settings["analytics"]["raw_retention_days"] == nil || strings.Contains(text, "admin-port") ||
		strings.Contains(text, "admin_port") {
		t.Fatalf("export settings: %s", text)
	}
	retention := svc.Settings().RawRetentionDays

	change := "apiVersion: npme/v2\nkind: Config\nsettings:\n  analytics:\n    raw_retention_days: " + fmt.Sprint(retention+15) + "\n"
	code, res := configImport(t, f, cookie, change, true)
	if code != 200 || planStatus(res, "setting", "analytics") != "update" || svc.Settings().RawRetentionDays != retention {
		t.Fatalf("dry run: %d %v, stored %d", code, res, svc.Settings().RawRetentionDays)
	}
	code, res = configImport(t, f, cookie, change, false)
	if code != 200 || svc.Settings().RawRetentionDays != retention+15 {
		t.Fatalf("import: %d %v, stored %d", code, res, svc.Settings().RawRetentionDays)
	}
	actions := map[string]bool{}
	for _, e := range decode(t, f.do("GET", "/api/v1/audit?limit=100", "", nil, cookie))["entries"].([]any) {
		actions[e.(map[string]any)["action"].(string)] = true
	}
	if !actions["analytics_settings.updated"] || !actions["config.imported"] {
		t.Fatalf("audit actions %v", actions)
	}
	if code, res = configImport(t, f, cookie, change, false); code != 200 || planStatus(res, "setting", "analytics") != "unchanged" {
		t.Fatalf("same import again: %d %v", code, res)
	}
	// the whole export imports unchanged
	if code, res = configImport(t, f, cookie, text, true); code != 200 || res["counts"].(map[string]any)["update"] != float64(1) {
		t.Fatalf("whole export after the change: %d %v", code, res)
	}

	bad := "apiVersion: npme/v2\nkind: Config\nsettings:\n  analytics:\n    made_up: 1\n  admin-port:\n    mode: loopback\n"
	if code, res = configImport(t, f, cookie, bad, true); code != 200 || planStatus(res, "setting", "analytics") != "blocked" ||
		planStatus(res, "setting", "admin-port") != "blocked" {
		t.Fatalf("unknown field and admin-port, dry run: %d %v", code, res)
	}
	if code, res = configImport(t, f, cookie, bad, false); code != 422 || res["code"] != "config_import_blocked" {
		t.Fatalf("unknown field and admin-port: %d %v", code, res)
	}
}

func TestExportV2NoSecrets(t *testing.T) {
	f := newFixture(t)
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	f.deps.SSO = sso.New(sso.Options{Store: f.deps.Store, Box: box, Now: f.deps.Now, Log: f.deps.Log})
	f.handler, _ = New(f.deps)
	cookie := f.sessionCookie(t)
	const bouncerKey, clientSecret = "fake-bouncer-key-0123456789", "fake-client-secret-0123456789"
	for _, c := range []struct{ path, body string }{
		{"/api/v1/settings/crowdsec", `{"enabled":false,"lapi_url":"http://crowdsec.example.test:8080","key":"` + bouncerKey + `"}`},
		{"/api/v1/settings/oidc", `{"enabled":false,"issuer":"https://auth.example.test","client_id":"npme","client_secret":"` + clientSecret + `"}`},
	} {
		if rec := f.do("PUT", c.path, c.body, csrfHdr, cookie); rec.Code != 200 {
			t.Fatalf("PUT %s: %d %s", c.path, rec.Code, rec.Body)
		}
	}
	rec := f.do("GET", "/api/v1/config/export?secrets=true", "", nil, cookie)
	if rec.Code != 200 {
		t.Fatalf("export: %d %s", rec.Code, rec.Body)
	}
	text := decode(t, rec)["yaml"].(string)
	doc, err := configdoc.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Settings["crowdsec"] == nil || doc.Settings["oidc"]["client_id"] != "npme" {
		t.Fatalf("settings missing: %s", text)
	}
	for _, s := range []string{bouncerKey, clientSecret, "key:", "client_secret:"} {
		if strings.Contains(text, s) {
			t.Errorf("export with secrets=true holds %q:\n%s", s, text)
		}
	}
}
