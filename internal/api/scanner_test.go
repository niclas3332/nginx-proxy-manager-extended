package api

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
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

func TestAllowListOps(t *testing.T) {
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

	scannerOnly := tokenWith(t, f, authz.Grant{Scope: authz.ScopeScannerWrite, Kind: authz.KindAll, ID: "*"})
	if rec := f.do("POST", "/api/v1/scanner/allow-list", `{"cidr":"203.0.113.9"}`, scannerOnly, ""); rec.Code != 403 {
		t.Fatalf("add without settings:write: %d %s", rec.Code, rec.Body)
	}
	m := do("POST", "/api/v1/scanner/allow-list", `{"cidr":"203.0.113.9"}`, 200)
	if m["added"] != true || m["entry"].(map[string]any)["cidr"] != "203.0.113.9/32" {
		t.Fatalf("add %v", m)
	}
	if _, ok := m["crowdsec"]; ok {
		t.Fatalf("crowdsec field while CrowdSec is off: %v", m)
	}
	if m := do("POST", "/api/v1/scanner/allow-list", `{"cidr":"203.0.113.9/32"}`, 200); m["added"] != false {
		t.Fatalf("second add %v", m)
	}
	if m := do("GET", "/api/v1/scanner/allow-list", "", 200); len(m["entries"].([]any)) != 1 || m["max"] != 100.0 {
		t.Fatalf("list %v", m)
	}
	do("DELETE", "/api/v1/scanner/allow-list?cidr=198.51.100.0/24", "", 404)
	do("DELETE", "/api/v1/scanner/allow-list?cidr=203.0.113.9", "", 200)
	do("DELETE", "/api/v1/scanner/suspects/203.0.113.77", "", 404)
}

func TestScannerRulesOps(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	do := func(method, path, body string, want int) map[string]any {
		t.Helper()
		rec := f.do(method, path, body, csrf, cookie)
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
		return decode(t, rec)
	}
	m := do("GET", "/api/v1/scanner/rules", "", 200)
	if rules := m["rules"].([]any); len(rules) != 9 || m["source"] != "local" { // F6 Task 18: + request_rate, rate_limit; Task 7: + honeypot
		t.Fatalf("rules %v", m)
	}
	if m := do("PUT", "/api/v1/scanner/rules/overrides", `{"off":["default_server"]}`, 409); m["code"] != "fleet_not_managed" {
		t.Fatalf("overrides without a copy %v", m)
	}

	if _, err := f.deps.Store.DB.ExecContext(ctx,
		`INSERT INTO certificates (id, name, source, domains_json, challenge, dns_credential_id, email, staging, key_type, status, cert_pem, key_sealed, not_before, not_after, last_error, failures, next_attempt_at, created_at, updated_at)
		 VALUES ('cert-1', 'c', 'acme', '["npme.example.com"]', 'http', '', '', 0, 'ec256', 'valid', 'CERT', '', 0, 4102444800000, '', 0, 0, 0, 0)`); err != nil {
		t.Fatal(err)
	}
	admin := `{"name":"admin","kind":"admin","domains":["npme.example.com"],"certificate_id":"cert-1","network":{"mode":"local"}}`
	id := do("POST", "/api/v1/hosts", admin, 201)["host"].(map[string]any)["id"].(string)
	if m := do("PUT", "/api/v1/hosts/"+id+"/crowdsec-appsec", `{"enabled":true}`, 422); m["code"] != "invalid_input" {
		t.Fatalf("AppSec on the admin host %v", m)
	}
	reader := tokenWith(t, f, authz.Grant{Scope: authz.ScopeHostsRead, Kind: authz.KindAll, ID: "*"})
	if rec := f.do("PUT", "/api/v1/hosts/"+id+"/crowdsec-appsec", `{"enabled":true}`, reader, ""); rec.Code != 403 {
		t.Fatalf("AppSec without hosts:write: %d %s", rec.Code, rec.Body)
	}
}

// TestScannerSettingsTooManyRates: a settings change that would need a 17th distinct request rate with the current
// hosts answers 422 invalid_input with a hint, also as a dry run.
func TestScannerSettingsTooManyRates(t *testing.T) {
	f := newFixture(t)
	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	var st hosts.State
	for i := 1; i <= 16; i++ {
		st.Hosts = append(st.Hosts, hosts.Host{ID: fmt.Sprintf("h%d", i), Kind: hosts.KindProxy, Enabled: true,
			Limits: hosts.HostLimits{Rate: hosts.LimitSetting{Mode: hosts.LimitOwn, Value: i}}})
	}
	f.deps.Scanner.SetHosts(st)
	body := `{"enabled":true,"threshold":5,"window_minutes":10,"block_minutes":1440,"escalate":true,"not_found_threshold":0,` +
		`"never_block_private":true,"allow_cidrs":[],"builtin_patterns":true,"custom_patterns":[],` +
		`"request_rate":{"enabled":true,"rate":50,"burst":1000,"upstream_concurrency":0,"conn_per_address":0,` +
		`"total":{"enabled":false,"rate":200,"burst":2000}}}`
	for _, path := range []string{"/api/v1/settings/scanner?dry_run=true", "/api/v1/settings/scanner"} {
		rec := f.do("PUT", path, body, csrf, cookie)
		m := decode(t, rec)
		if rec.Code != 422 || m["code"] != "invalid_input" || !strings.Contains(m["detail"].(string), "Too many different request rates") ||
			!strings.Contains(m["hint"].(string), "already in use") {
			t.Fatalf("PUT %s: %d %v", path, rec.Code, m)
		}
	}
	if rec := f.do("PUT", "/api/v1/settings/scanner?dry_run=true", strings.Replace(body, `"rate":50`, `"rate":16`, 1), csrf, cookie); rec.Code != 200 {
		t.Fatalf("a rate in use: %d %s", rec.Code, rec.Body)
	}
}
