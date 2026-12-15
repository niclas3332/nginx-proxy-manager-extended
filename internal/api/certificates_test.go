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
