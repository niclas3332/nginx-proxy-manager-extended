package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
)

func TestFleetShares(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cookie := f.sessionCookie(t)
	credID := createCredential(t, f, cookie)
	sharePath := "/api/v1/fleet/shares/dns_credential/" + credID

	// not a controller yet
	if rec := f.do("PUT", sharePath, `{"mode":"all"}`, csrfHdr, cookie); rec.Code != 409 || decode(t, rec)["code"] != "fleet_wrong_role" {
		t.Fatalf("without role: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("PUT", "/api/v1/fleet/role", `{"role":"controller"}`, csrfHdr, cookie); rec.Code != 200 {
		t.Fatalf("set controller: %d %s", rec.Code, rec.Body)
	}
	repo := fleetstore.NewRepo(f.deps.Store, nil)
	inst := fleetstore.Instance{ID: "i1", Name: "one", URL: "https://one.example.com/api/fleet/connect", HostKey: "SHA256:x", Priority: 1}
	if err := repo.CreateInstance(ctx, &inst); err != nil {
		t.Fatal(err)
	}

	// an HTTP-01 certificate cannot be shared
	rec := f.do("POST", "/api/v1/certificates", `{"name":"web","source":"acme","domains":["a.example.com"],"challenge":"http"}`, csrfHdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("certificate: %d %s", rec.Code, rec.Body)
	}
	certID := decode(t, rec)["certificate"].(map[string]any)["id"].(string)
	rec = f.do("PUT", "/api/v1/fleet/shares/certificate/"+certID, `{"mode":"all"}`, csrfHdr, cookie)
	if m := decode(t, rec); rec.Code != 422 || m["code"] != "invalid_input" || !strings.Contains(m["hint"].(string), "DNS-01") {
		t.Fatalf("http-01: %d %s", rec.Code, rec.Body)
	}

	for _, body := range []string{`{"mode":"selected","instances":["nope"]}`, `{"mode":"all","instances":["i1"]}`} {
		if rec := f.do("PUT", sharePath, body, csrfHdr, cookie); rec.Code != 422 || decode(t, rec)["code"] != "invalid_input" {
			t.Fatalf("%s: %d %s", body, rec.Code, rec.Body)
		}
	}

	// settings:write alone is not enough: the kind's write scope is needed too
	tok := tokenWith(t, f, authz.Grant{Scope: authz.ScopeSettingsWrite, Kind: authz.KindAll, ID: "*"},
		authz.Grant{Scope: authz.ScopeCertsRead, Kind: authz.KindAll, ID: "*"})
	if rec := f.do("PUT", "/api/v1/fleet/shares/certificate/"+certID, `{"mode":"none"}`, tok, ""); rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("without certs:write: %d %s", rec.Code, rec.Body)
	}

	rec = f.do("PUT", sharePath, `{"mode":"selected","instances":["i1","i1"]}`, csrfHdr, cookie)
	if rec.Code != 200 {
		t.Fatalf("share: %d %s", rec.Code, rec.Body)
	}
	share := decode(t, rec)["share"].(map[string]any)
	if share["mode"] != "selected" || len(share["instances"].([]any)) != 1 {
		t.Fatalf("share: %v", share)
	}
	st := share["status"].([]any)[0].(map[string]any)
	if st["instance_id"] != "i1" || st["status"] != "offline" {
		t.Fatalf("status: %v", st)
	}
	entries, err := f.deps.Audit.Find(ctx, audit.ListOptions{ActionPrefix: "fleet.share_updated"})
	if err != nil || len(entries) != 1 || entries[0].Details["mode"] != "selected" || entries[0].Details["name"] != "cf" {
		t.Fatalf("audit: %+v %v", entries, err)
	}

	rec = f.do("GET", "/api/v1/fleet/shares", "", nil, cookie)
	if rec.Code != 200 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	kinds := map[string]string{}
	for _, s := range decode(t, rec)["shares"].([]any) {
		m := s.(map[string]any)
		kinds[m["kind"].(string)+"/"+m["id"].(string)] = m["mode"].(string)
		if m["kind"] == "certificate" && m["shareable"] != false {
			t.Fatalf("http-01 certificate shareable: %v", m)
		}
	}
	if kinds["dns_credential/"+credID] != "selected" || kinds["certificate/"+certID] != "none" {
		t.Fatalf("list: %v", kinds)
	}

	// deleting the object removes its share row
	if rec := f.do("DELETE", "/api/v1/dns-credentials/"+credID, "", csrfHdr, cookie); rec.Code != 200 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if _, ok, _ := repo.GetShare(ctx, fleet.KindDNSCredential, credID); ok {
		t.Fatal("share row kept after the delete")
	}

	// a copy in use on an instance is 409 in_use naming instance and host
	p := fleetError(ctx, f.deps, &fleet.ShareInUseError{Instance: "one", Host: "a.example.com"})
	var prob *Problem
	if !errors.As(p, &prob) || prob.Status != http.StatusConflict || prob.Code != "in_use" || prob.Detail != `Used by host "a.example.com" on instance "one".` {
		t.Fatalf("in use: %v", p)
	}
}
