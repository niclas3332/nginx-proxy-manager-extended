package api

import (
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

func TestScannerEndpoints(t *testing.T) {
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
	count := func() int {
		t.Helper()
		return len(do("GET", "/api/v1/scanner/blocks", "", 200)["blocks"].([]any))
	}

	logs := tokenWith(t, f, authz.Grant{Scope: authz.ScopeLogsRead, Kind: authz.KindAll, ID: "*"})
	if rec := f.do("POST", "/api/v1/scanner/blocks", `{"ip":"203.0.113.9"}`, logs, ""); rec.Code != 403 {
		t.Fatalf("block without scanner:write: %d %s", rec.Code, rec.Body)
	}
	m := do("POST", "/api/v1/scanner/blocks", `{"ip":"203.0.113.9","duration_minutes":60}`, 201)
	block := m["block"].(map[string]any)
	if block["active"] != true {
		t.Fatalf("block %v", m)
	}
	if n := count(); n != 1 {
		t.Fatalf("blocks %d", n)
	}
	if m := do("POST", "/api/v1/scanner/blocks", `{"ip":"127.0.0.1"}`, 422); m["code"] != "ip_not_blockable" {
		t.Fatalf("loopback %v", m)
	}
	if m := do("POST", "/api/v1/scanner/blocks", `{"ip":"not-an-ip"}`, 422); m["code"] != "invalid_input" {
		t.Fatalf("not an ip %v", m)
	}
	if m := do("POST", "/api/v1/scanner/blocks?dry_run=true", `{"ip":"203.0.113.10"}`, 201); m["dry_run"] != true {
		t.Fatalf("dry run %v", m)
	}
	if n := count(); n != 1 {
		t.Fatalf("blocks after dry run %d", n)
	}
	do("DELETE", "/api/v1/scanner/blocks/"+block["id"].(string), "", 200)
	do("DELETE", "/api/v1/scanner/blocks/"+block["id"].(string), "", 404)

	s := do("GET", "/api/v1/settings/scanner", "", 200)
	if len(s["builtin"].([]any)) != 39 {
		t.Fatalf("builtin %v", s["builtin"])
	}
	body := `{"enabled":true,"threshold":5,"window_minutes":10,"block_minutes":1440,"escalate":true,"not_found_threshold":0,` +
		`"never_block_private":true,"allow_cidrs":[],"builtin_patterns":true,"custom_patterns":["abc"]}`
	if m := do("PUT", "/api/v1/settings/scanner", body, 422); !strings.Contains(m["detail"].(string), "custom_patterns[0]") {
		t.Fatalf("bad pattern %v", m)
	}
	body = strings.Replace(body, `"threshold":5`, `"threshold":7`, 1)
	body = strings.Replace(body, `"custom_patterns":["abc"]`, `"custom_patterns":["/Backup.zip"]`, 1)
	if m := do("PUT", "/api/v1/settings/scanner?dry_run=true", body, 200); m["dry_run"] != true || m["threshold"] != 7.0 ||
		m["custom_patterns"].([]any)[0] != "/backup.zip" {
		t.Fatalf("dry run answer %v", m)
	}
	if m := do("GET", "/api/v1/scanner/status", "", 200); m["enabled"] != true {
		t.Fatalf("status %v", m)
	}
}
