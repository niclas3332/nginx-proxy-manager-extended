package api

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// TestUseDNSCredentialOnInstance: the dry run only reports the share, a real call widens the share choice and waits
// for the copy (here it never arrives: 504 fleet_share_timeout), a credential of another provider is refused.
func TestUseDNSCredentialOnInstance(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newFixture(t)
	instID, _ := startStoppableInstance(ctx, t, f, http.NotFoundHandler())
	cookie := f.sessionCookie(t)
	cred := createCredential(t, f, cookie)
	path := "/api/v1/fleet/dns-credentials/" + cred + "/use-on/" + instID

	rec := f.do("POST", path+"?dry_run=true", "", csrfHdr, cookie)
	if m := decode(t, rec); rec.Code != 200 || m["shared"] != true || m["linked"] != false {
		t.Fatalf("dry run: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("GET", "/api/v1/fleet/shares/dns_credential/"+cred, "", nil, cookie)
	if m := decode(t, rec)["share"].(map[string]any); m["mode"] != "none" {
		t.Fatalf("dry run changed the share: %v", m)
	}

	old := dnsUseCopyTimeout
	dnsUseCopyTimeout = 2 * time.Second
	t.Cleanup(func() { dnsUseCopyTimeout = old })
	rec = f.do("POST", path, "", csrfHdr, cookie)
	if rec.Code != http.StatusGatewayTimeout || decode(t, rec)["code"] != "fleet_share_timeout" {
		t.Fatalf("no copy: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("GET", "/api/v1/fleet/shares/dns_credential/"+cred, "", nil, cookie)
	if m := decode(t, rec)["share"].(map[string]any); m["mode"] != "selected" || m["instances"].([]any)[0] != instID {
		t.Fatalf("share not widened: %v", m)
	}

	rec = f.do("POST", "/api/v1/dns-credentials", `{"name":"other","provider":"digitalocean","values":{"DO_AUTH_TOKEN":"token-value-5678"}}`, csrfHdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("credential: %d %s", rec.Code, rec.Body)
	}
	other := decode(t, rec)["dns_credential"].(map[string]any)["id"].(string)
	if rec := f.do("POST", "/api/v1/fleet/dns-credentials/"+other+"/use-on/"+instID, "", csrfHdr, cookie); rec.Code != 422 {
		t.Fatalf("other provider: %d %s", rec.Code, rec.Body)
	}
}
