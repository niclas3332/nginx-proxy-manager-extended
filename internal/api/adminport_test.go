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
