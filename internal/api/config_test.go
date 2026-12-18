package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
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
		t.Fatalf("export: %d %s", rec.Code, rec.Body)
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
