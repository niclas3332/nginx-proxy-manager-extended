package api

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

func TestDNSCredentialValuesNeverReturned(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	const secret = "super-secret-cloudflare-token"

	rec := f.do("POST", "/api/v1/dns-credentials",
		`{"name":"cf","provider":"cloudflare","values":{"CF_DNS_API_TOKEN":"`+secret+`"}}`, csrfHdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	c := decode(t, rec)["dns_credential"].(map[string]any)
	id := c["id"].(string)
	if !reflect.DeepEqual(c["fields"], []any{"CF_DNS_API_TOKEN"}) {
		t.Fatalf("fields: %v", c["fields"])
	}
	for name, body := range map[string]string{
		"create": rec.Body.String(),
		"get":    f.do("GET", "/api/v1/dns-credentials/"+id, "", nil, cookie).Body.String(),
		"list":   f.do("GET", "/api/v1/dns-credentials", "", nil, cookie).Body.String(),
	} {
		if strings.Contains(body, secret) || !strings.Contains(body, "CF_DNS_API_TOKEN") {
			t.Fatalf("%s leaks or misses data: %s", name, body)
		}
	}

	// Values replace, they are not merged: an endpoint alone cannot reuse the stored token (rejected because
	// no credential value is left). Without values the stored ones stay.
	rec = f.do("PUT", "/api/v1/dns-credentials/"+id, `{"name":"cf","provider":"cloudflare","values":{"CLOUDFLARE_BASE_URL":"https://evil.example.com"}}`, csrfHdr, cookie)
	if rec.Code != 422 {
		t.Fatalf("update with only the endpoint: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("PUT", "/api/v1/dns-credentials/"+id, `{"name":"renamed","provider":"cloudflare"}`, csrfHdr, cookie)
	if rec.Code != 200 || !reflect.DeepEqual(decode(t, rec)["dns_credential"].(map[string]any)["fields"], []any{"CF_DNS_API_TOKEN"}) {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}

	entries, err := f.deps.Audit.List(context.Background(), 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.Action == "dns_credential.created" {
			found = true
		}
		details, _ := json.Marshal(e.Details)
		if strings.Contains(strings.Join([]string{e.Action, e.TargetID, string(details)}, " "), secret) {
			t.Fatalf("audit entry leaks the value: %+v", e)
		}
	}
	if !found {
		t.Fatal("no dns_credential.created audit entry")
	}
}

func TestCertificateScopes(t *testing.T) {
	f := newFixture(t)
	bearer := tokenWith(t, f, authz.Grant{Scope: authz.ScopeCertsRead, Kind: authz.KindAll, ID: "*"})
	rec := f.do("POST", "/api/v1/certificates", `{"name":"a","source":"acme","domains":["a.example.com"],"challenge":"http"}`, bearer, "")
	if rec.Code != 403 {
		t.Fatalf("POST: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("GET", "/api/v1/certificates", "", bearer, ""); rec.Code != 200 {
		t.Fatalf("GET: %d %s", rec.Code, rec.Body)
	}
}

func TestHostCertificateMismatchWarning(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	rec := f.do("POST", "/api/v1/certificates", `{"name":"wild","source":"acme","domains":["*.example.com"],"challenge":"dns","dns_credential_id":"`+
		createCredential(t, f, cookie)+`"}`, csrfHdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("certificate: %d %s", rec.Code, rec.Body)
	}
	certID := decode(t, rec)["certificate"].(map[string]any)["id"].(string)

	rec = f.do("POST", "/api/v1/hosts", hostJSON("web", "example.com", `,"certificate_id":"`+certID+`"`), csrfHdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("host: %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec)
	w, _ := body["warnings"].([]any)
	if len(w) != 1 || w[0].(map[string]any)["code"] != "certificate_mismatch" || !strings.Contains(w[0].(map[string]any)["message"].(string), "example.com") {
		t.Fatalf("warnings: %v", body["warnings"])
	}
	id := body["host"].(map[string]any)["id"].(string)
	rec = f.do("PUT", "/api/v1/hosts/"+id, hostJSON("web", "a.example.com", `,"privacy":"","certificate_id":"`+certID+`"`), csrfHdr, cookie)
	if rec.Code != 200 || decode(t, rec)["warnings"] != nil {
		t.Fatalf("covered: %d %s", rec.Code, rec.Body)
	}
}

func createCredential(t *testing.T, f *fixture, cookie string) string {
	t.Helper()
	rec := f.do("POST", "/api/v1/dns-credentials", `{"name":"cf","provider":"cloudflare","values":{"CF_DNS_API_TOKEN":"token-value-1234"}}`, csrfHdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("credential: %d %s", rec.Code, rec.Body)
	}
	c := decode(t, rec)["dns_credential"].(map[string]any)
	if c["check"].(map[string]any)["state"] != "untested" {
		t.Fatalf("check: %v", c["check"])
	}
	return c["id"].(string)
}

// A second DNS credential with a taken name is a 409 name_taken, never a 500.
func TestDNSCredentialNameTaken(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	body := `{"name":"cf","provider":"cloudflare","values":{"CF_DNS_API_TOKEN":"token-one"}}`
	if rec := f.do("POST", "/api/v1/dns-credentials", body, csrfHdr, cookie); rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	rec := f.do("POST", "/api/v1/dns-credentials", body, csrfHdr, cookie)
	if rec.Code != 409 || decode(t, rec)["code"] != "name_taken" {
		t.Fatalf("second create: %d %s", rec.Code, rec.Body)
	}
}
