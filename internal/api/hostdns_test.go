package api

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/dnsmgmt"
)

// memDNS is one in-memory zone example.com.
type memDNS struct {
	mu   sync.Mutex
	recs []dnsmgmt.Record
	n    int
}

func (m *memDNS) ListZones(context.Context) ([]dnsmgmt.Zone, error) {
	return []dnsmgmt.Zone{{ID: "z1", Name: "example.com", Status: "active"}}, nil
}

func (m *memDNS) ListRecords(context.Context, string) ([]dnsmgmt.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]dnsmgmt.Record(nil), m.recs...), nil
}

func (m *memDNS) CreateRecord(_ context.Context, _ string, r dnsmgmt.Record) (dnsmgmt.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.n++
	r.ID = fmt.Sprintf("new%d", m.n)
	m.recs = append(m.recs, r)
	return r, nil
}

func (m *memDNS) UpdateRecord(_ context.Context, _ string, r dnsmgmt.Record, _ bool) (dnsmgmt.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.recs {
		if m.recs[i].ID == r.ID {
			m.recs[i] = r
			return r, nil
		}
	}
	return dnsmgmt.Record{}, dnsmgmt.ErrRecordNotFound
}

func (m *memDNS) DeleteRecord(_ context.Context, _, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.recs {
		if m.recs[i].ID == id {
			m.recs = append(m.recs[:i], m.recs[i+1:]...)
			return nil
		}
	}
	return dnsmgmt.ErrRecordNotFound
}

func (m *memDNS) SetProxied(context.Context, string, string, bool) (dnsmgmt.Record, error) {
	return dnsmgmt.Record{}, dnsmgmt.ErrUnsupported
}

func (m *memDNS) SetComment(_ context.Context, _, id, c string) (dnsmgmt.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.recs {
		if m.recs[i].ID == id {
			m.recs[i].Comment = c
			return m.recs[i], nil
		}
	}
	return dnsmgmt.Record{}, dnsmgmt.ErrRecordNotFound
}

func (m *memDNS) byName(name string) []dnsmgmt.Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []dnsmgmt.Record
	for _, r := range m.recs {
		if r.Name == name {
			out = append(out, r)
		}
	}
	return out
}

// TestHostSaveDNS: create-host with dns.manage creates the host's record (never touching another record), update without
// dns changes nothing, and delete-host with delete_dns_records removes only the host's records.
func TestHostSaveDNS(t *testing.T) {
	f := newFixture(t)
	mem := &memDNS{recs: []dnsmgmt.Record{
		{ID: "user", Type: "A", Name: "shop.example.com", Content: "198.51.100.7", TTL: 1, Comment: "by hand"},
		{ID: "tun", Type: "CNAME", Name: "tun.example.com", Content: "abc.cfargotunnel.com", TTL: 1},
	}}
	d := f.deps
	d.DNS = dnsmgmt.New(dnsmgmt.Options{Store: d.Store, Creds: d.Certs, Audit: d.Audit, Now: d.Now, Log: d.Log,
		NewProvider: func(string, map[string]string) (dnsmgmt.Provider, error) { return mem, nil }})
	h, _ := New(d)
	g := *f
	g.handler = h
	cookie := g.sessionCookie(t)
	cred := createCredential(t, &g, cookie)
	if rec := g.do("PUT", "/api/v1/dns-credentials/"+cred+"/dns-management", `{"enabled":true}`, csrfHdr, cookie); rec.Code != 200 {
		t.Fatalf("link: %d %s", rec.Code, rec.Body)
	}

	body := func(dns string) string {
		return `{"name":"web","kind":"proxy","domains":["www.example.com","shop.example.com","tun.example.com"],` +
			`"proxy":{"scheme":"http","forward_host":"app","forward_port":8080},"network":{"mode":"everyone"}` + dns + `}`
	}
	dns := `,"dns":{"manage":true,"address":"192.0.2.10"}`

	// dry run: plan only
	rec := g.do("POST", "/api/v1/hosts?dry_run=true", body(dns), csrfHdr, cookie)
	if rec.Code != 200 || len(mem.byName("www.example.com")) != 0 {
		t.Fatalf("dry run: %d %s", rec.Code, rec.Body)
	}
	plan := map[string]string{}
	for _, c := range decode(t, rec)["dns"].([]any) {
		m := c.(map[string]any)
		plan[m["domain"].(string)] = m["action"].(string) + ":" + fmt.Sprint(m["reason"])
	}
	if plan["www.example.com"] != "create:<nil>" || plan["shop.example.com"] != "skip:foreign" || plan["tun.example.com"] != "skip:tunnel" {
		t.Fatalf("plan = %v", plan)
	}

	// without certs:write the dns field is refused before anything is saved
	hostsOnly := tokenWith(t, f, authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindHost, ID: "*"})
	if rec := g.do("POST", "/api/v1/hosts", body(dns), hostsOnly, ""); rec.Code != 403 {
		t.Fatalf("no certs:write: %d %s", rec.Code, rec.Body)
	}

	rec = g.do("POST", "/api/v1/hosts", body(dns), csrfHdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec)["host"].(map[string]any)["id"].(string)
	www := mem.byName("www.example.com")
	inst, err := d.Store.InstallationID(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(www) != 1 || www[0].Content != "192.0.2.10" || www[0].Comment != "npme:"+inst+":"+id {
		t.Fatalf("www record = %+v", www)
	}
	if shop := mem.byName("shop.example.com"); len(shop) != 1 || shop[0].Content != "198.51.100.7" {
		t.Fatalf("foreign record changed: %+v", shop)
	}

	// an update without dns leaves DNS alone (old clients)
	if rec := g.do("PUT", "/api/v1/hosts/"+id, body(`,"privacy":""`), csrfHdr, cookie); rec.Code != 200 || decode(t, rec)["dns"] != nil {
		t.Fatalf("update without dns: %d %s", rec.Code, rec.Body)
	}

	// replace takes the foreign record over, proxied for that domain only
	upd := `,"privacy":"","dns":{"manage":true,"address":"192.0.2.10","domains":[{"domain":"shop.example.com","replace":true,"proxied":true}]}`
	if rec := g.do("PUT", "/api/v1/hosts/"+id, body(upd), csrfHdr, cookie); rec.Code != 200 {
		t.Fatalf("update: %d %s", rec.Code, rec.Body)
	}
	if shop := mem.byName("shop.example.com"); len(shop) != 1 || shop[0].Content != "192.0.2.10" || !shop[0].Proxied || !strings.HasSuffix(shop[0].Comment, id) {
		t.Fatalf("replaced record = %+v", shop)
	}

	mem.mu.Lock()
	mem.recs = append(mem.recs, dnsmgmt.Record{ID: "other", Type: "A", Name: "api.example.com", Content: "198.51.100.8", TTL: 1, Comment: "npme:local:another-host"})
	mem.mu.Unlock()
	rec = g.do("DELETE", "/api/v1/hosts/"+id+"?delete_dns_records=true", "", csrfHdr, cookie)
	if rec.Code != 200 || len(decode(t, rec)["dns"].([]any)) != 2 {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if len(mem.byName("www.example.com")) != 0 || len(mem.byName("shop.example.com")) != 0 ||
		len(mem.byName("tun.example.com")) != 1 || len(mem.byName("api.example.com")) != 1 {
		t.Fatalf("after delete: %+v", mem.recs)
	}
}

// TestHostSaveAdoptsLegacyMarker: with the server's wiring (HostIDs from the proxy host list) a host save takes over
// the host's legacy npme:local: record (only the comment changes) and leaves the legacy record of an unknown host.
func TestHostSaveAdoptsLegacyMarker(t *testing.T) {
	f := newFixture(t)
	mem := &memDNS{}
	d := f.deps
	d.DNS = dnsmgmt.New(dnsmgmt.Options{Store: d.Store, Creds: d.Certs, Audit: d.Audit, Now: d.Now, Log: d.Log,
		HostIDs:     dnsmgmt.HostIDsFrom(d.Proxy),
		NewProvider: func(string, map[string]string) (dnsmgmt.Provider, error) { return mem, nil }})
	h, _ := New(d)
	g := *f
	g.handler = h
	cookie := g.sessionCookie(t)
	cred := createCredential(t, &g, cookie)
	if rec := g.do("PUT", "/api/v1/dns-credentials/"+cred+"/dns-management", `{"enabled":true}`, csrfHdr, cookie); rec.Code != 200 {
		t.Fatalf("link: %d %s", rec.Code, rec.Body)
	}
	rec := g.do("POST", "/api/v1/hosts", dnsHostBody(`"www.example.com","api.example.com"`, ""), csrfHdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec)["host"].(map[string]any)["id"].(string)
	mem.mu.Lock()
	mem.recs = append(mem.recs,
		dnsmgmt.Record{ID: "legacy", Type: "A", Name: "www.example.com", Content: "192.0.2.10", TTL: 1, Comment: "npme:local:" + id},
		dnsmgmt.Record{ID: "stranger", Type: "A", Name: "api.example.com", Content: "192.0.2.10", TTL: 1, Comment: "npme:local:0190e8e0-0000-7000-8000-000000000000"})
	mem.mu.Unlock()

	rec = g.do("PUT", "/api/v1/hosts/"+id, dnsHostBody(`"www.example.com","api.example.com"`, `,"privacy":"","dns":{"manage":true,"address":"192.0.2.10"}`), csrfHdr, cookie)
	if rec.Code != 200 {
		t.Fatalf("update: %d %s", rec.Code, rec.Body)
	}
	actions := map[string]string{}
	for _, c := range decode(t, rec)["dns"].([]any) {
		m := c.(map[string]any)
		actions[m["domain"].(string)] = fmt.Sprint(m["action"], ":", m["reason"])
	}
	if actions["www.example.com"] != "update:<nil>" || actions["api.example.com"] != "skip:foreign" {
		t.Fatalf("actions = %v", actions)
	}
	inst, _ := d.Store.InstallationID(context.Background())
	if www := mem.byName("www.example.com"); len(www) != 1 || www[0].ID != "legacy" || www[0].Comment != "npme:"+inst+":"+id {
		t.Fatalf("www = %+v", www)
	}
	if api := mem.byName("api.example.com"); len(api) != 1 || api[0].Comment != "npme:local:0190e8e0-0000-7000-8000-000000000000" {
		t.Fatalf("api = %+v", api)
	}
}
