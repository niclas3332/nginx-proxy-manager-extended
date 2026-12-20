package configdoc

import (
	"testing"
)

// An import never changes a copy shared by the fleet controller: an update is blocked fleet_managed, an unchanged copy
// is not blocked, and a host may still use the copy.
func TestPlanFleetManaged(t *testing.T) {
	src := fixture(t)
	cur := src.current()
	cur.CredentialValues = func(string) (map[string]string, error) {
		return map[string]string{"CF_DNS_API_TOKEN": secretValue}, nil
	}
	cur.Managed = func(kind, id string) bool {
		return kind == KindAccessList && id == idListStaff || kind == KindDNSCredential && id == idCred
	}

	plan, _, err := BuildPlan(export(t, src, ExportOptions{Secrets: true}), cur)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Blocked {
		t.Fatalf("unchanged copies are blocked: %+v", plan.Items)
	}

	d := Doc{APIVersion: APIVersion, Kind: KindConfig,
		AccessLists: []AccessList{{Name: "staff", Satisfy: "all", Users: []AccessUser{{Username: "alice"}}}},
		DNSCredentials: []DNSCredential{{Name: "cloudflare-main", Provider: "cloudflare",
			Values: map[string]string{"CF_DNS_API_TOKEN": "another-token"}}},
		Hosts: []Host{{Name: "new", Kind: "proxy", Domains: []string{"new.example.com"},
			Proxy:   &ProxyConfig{Scheme: "http", ForwardHost: "app", ForwardPort: 80},
			Network: NetworkPolicy{Mode: "everyone"}, AccessList: "staff"}},
	}
	plan, ch, err := BuildPlan(d, cur)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Item{}
	for _, it := range plan.Items {
		got[it.Kind+"/"+it.Name] = it
	}
	for _, key := range []string{"access_list/staff", "dns_credential/cloudflare-main"} {
		it := got[key]
		if it.Status != StatusBlocked || len(it.Messages) != 1 || it.Messages[0].Code != "fleet_managed" {
			t.Errorf("%s: %+v", key, it)
		}
	}
	if len(ch.Batch.Update.AccessLists) != 0 || len(ch.UpdateCredentials) != 0 {
		t.Errorf("changes update a copy: %+v %+v", ch.Batch.Update.AccessLists, ch.UpdateCredentials)
	}
	if it := got["host/new"]; it.Status != StatusNew || len(ch.Batch.Hosts) != 1 || ch.Batch.Hosts[0].AccessListID != idListStaff {
		t.Errorf("host on the copy: %+v %+v", it, ch.Batch.Hosts)
	}
}
