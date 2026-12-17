package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/adminnet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

func TestAdminPortSetting(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cookie := f.sessionCookie(t)
	const path = "/api/v1/settings/admin-port"

	bearer := tokenWith(t, f, authz.Grant{Scope: authz.ScopeHostsRead, Kind: authz.KindAll, ID: "*"})
	if rec := f.do("GET", path, "", bearer, ""); rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("token GET: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("GET", path, "", nil, cookie); rec.Code != 200 || decode(t, rec)["access"] != "network" {
		t.Fatalf("session GET: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("PUT", path, `{"access":"loopback"}`, csrfHdr, cookie); rec.Code != 409 || decode(t, rec)["code"] != "admin_host_required" {
		t.Fatalf("loopback without admin host: %d %s", rec.Code, rec.Body)
	}

	if _, err := f.deps.Store.DB.ExecContext(ctx,
		`INSERT INTO certificates (id, name, source, domains_json, challenge, dns_credential_id, email, staging, key_type, status, cert_pem, key_sealed, not_before, not_after, last_error, failures, next_attempt_at, created_at, updated_at)
		 VALUES ('cert-1', 'c', 'acme', '["npme.example.com"]', 'http', '', '', 0, 'ec256', 'valid', 'CERT', '', 0, 4102444800000, '', 0, 0, 0, 0)`); err != nil {
		t.Fatal(err)
	}
	admin := `{"name":"admin","kind":"admin","domains":["npme.example.com"],"certificate_id":"cert-1","network":{"mode":"local"}}`
	if rec := f.do("POST", "/api/v1/hosts", admin, csrfHdr, cookie); rec.Code != 201 {
		t.Fatalf("create admin host: %d %s", rec.Code, rec.Body)
	}
	// On the admin port from the LAN, the switch would lock this browser out.
	if rec := f.do("PUT", path, `{"access":"loopback"}`, csrfHdr, cookie); rec.Code != 409 || decode(t, rec)["code"] != "admin_host_required" {
		t.Fatalf("loopback from the LAN on the admin port: %d %s", rec.Code, rec.Body)
	}
	req := httptest.NewRequest("PUT", path, strings.NewReader(`{"access":"loopback"}`))
	req = req.WithContext(WithAdminRequest(ctx, "npme.example.com", "https://npme.example.com"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-NPME-Request", "1")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != 200 || decode(t, rec)["access"] != "loopback" {
		t.Fatalf("loopback through the admin host: %d %s", rec.Code, rec.Body)
	}
	if a, err := adminnet.LoadAccess(ctx, f.deps.Store); err != nil || a != adminnet.AccessLoopback {
		t.Fatalf("stored access %q, %v", a, err)
	}
	entries, err := f.deps.Audit.List(ctx, 1, nil)
	if err != nil || len(entries) != 1 || entries[0].Action != "settings.admin_port_updated" || entries[0].Details["access"] != "loopback" {
		t.Fatalf("audit: %+v %v", entries, err)
	}
	if rec := f.do("PUT", path, `{"access":"network"}`, csrfHdr, cookie); rec.Code != 200 || decode(t, rec)["access"] != "network" {
		t.Fatalf("network: %d %s", rec.Code, rec.Body)
	}
}

func TestAdminHostChangesKeepAccessWhilePortIsLoopback(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cookie := f.sessionCookie(t)
	if _, err := f.deps.Store.DB.ExecContext(ctx,
		`INSERT INTO certificates (id, name, source, domains_json, challenge, dns_credential_id, email, staging, key_type, status, cert_pem, key_sealed, not_before, not_after, last_error, failures, next_attempt_at, created_at, updated_at)
		 VALUES ('cert-1', 'c', 'acme', '["npme.example.com"]', 'http', '', '', 0, 'ec256', 'valid', 'CERT', '', 0, 4102444800000, '', 0, 0, 0, 0)`); err != nil {
		t.Fatal(err)
	}
	admin := `{"name":"admin","kind":"admin","domains":["npme.example.com"],"certificate_id":"cert-1","network":{"mode":"local"}}`
	rec := f.do("POST", "/api/v1/hosts", admin, csrfHdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("create admin host: %d %s", rec.Code, rec.Body)
	}
	id, _ := decode(t, rec)["host"].(map[string]any)["id"].(string)
	if err := adminnet.SaveAccess(ctx, f.deps.Store, adminnet.AccessLoopback); err != nil {
		t.Fatal(err)
	}
	token := tokenWith(t, f,
		authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindAll, ID: "*"},
		authz.Grant{Scope: authz.ScopeHostsDelete, Kind: authz.KindAll, ID: "*"},
		authz.Grant{Scope: authz.ScopeSettingsWrite, Kind: authz.KindAll, ID: "*"},
		authz.Grant{Scope: authz.ScopeHostsSnippets, Kind: authz.KindAll, ID: "*"}) // with snippets: no redacted diff render
	noCert := `{"name":"admin","kind":"admin","domains":["npme.example.com"],"certificate_id":"cert-missing","network":{"mode":"local"}}`
	asProxy := `{"name":"admin","kind":"proxy","domains":["npme.example.com"],"proxy":{"scheme":"http","forward_host":"app","forward_port":80},"network":{"mode":"everyone"}}`
	for _, c := range []struct {
		name, method, path, body string
		hdr                      map[string]string
		cookie                   string
	}{
		{"disable", "POST", "/api/v1/hosts/" + id + "/disable", "", csrfHdr, cookie},
		{"disable by token, dry run", "POST", "/api/v1/hosts/" + id + "/disable?dry_run=true", "", token, ""},
		{"delete by token", "DELETE", "/api/v1/hosts/" + id, "", token, ""},
		{"delete, dry run", "DELETE", "/api/v1/hosts/" + id + "?dry_run=true", "", csrfHdr, cookie},
		{"update to a disabled host", "PUT", "/api/v1/hosts/" + id, strings.Replace(admin, `"name":"admin"`, `"name":"admin","enabled":false`, 1), csrfHdr, cookie},
		{"update to a missing certificate", "PUT", "/api/v1/hosts/" + id, noCert, token, ""},
		{"update to a proxy host", "PUT", "/api/v1/hosts/" + id, asProxy, csrfHdr, cookie},
	} {
		if rec := f.do(c.method, c.path, c.body, c.hdr, c.cookie); rec.Code != 409 || decode(t, rec)["code"] != "admin_host_required" {
			t.Fatalf("%s: %d %s", c.name, rec.Code, rec.Body)
		}
	}
	renamed := strings.Replace(admin, `"name":"admin"`, `"name":"admin panel"`, 1)
	if rec := f.do("PUT", "/api/v1/hosts/"+id, renamed, token, ""); rec.Code != 200 {
		t.Fatalf("rename keeps the admin host working: %d %s", rec.Code, rec.Body)
	}
	if err := adminnet.SaveAccess(ctx, f.deps.Store, adminnet.AccessNetwork); err != nil {
		t.Fatal(err)
	}
	if rec := f.do("POST", "/api/v1/hosts/"+id+"/disable", "", csrfHdr, cookie); rec.Code != 200 {
		t.Fatalf("disable with port 8081 on network: %d %s", rec.Code, rec.Body)
	}
}
