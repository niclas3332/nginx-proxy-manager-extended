package api

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/dnscheck"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/dnsmgmt"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
)

func dnsHostBody(domains, extra string) string {
	return `{"name":"web","kind":"proxy","domains":[` + domains + `],` +
		`"proxy":{"scheme":"http","forward_host":"app","forward_port":8080},"network":{"mode":"everyone"}` + extra + `}`
}

func warningCodes(t *testing.T, m map[string]any) string {
	t.Helper()
	var codes []string
	ws, _ := m["warnings"].([]any)
	for _, w := range ws {
		codes = append(codes, w.(map[string]any)["code"].(string))
	}
	return strings.Join(codes, ",")
}

// Security review I1, I4, M8: record deletes (prune, replace) need certs:delete, sync-host-dns needs hosts:write on an
// existing host, a host save without dns.address outside a fleet is refused, and a delete without delete_dns_records
// warns about the records left.
func TestHostDNSRights(t *testing.T) {
	f := newFixture(t)
	mem := &memDNS{recs: []dnsmgmt.Record{
		{ID: "user", Type: "A", Name: "shop.example.com", Content: "198.51.100.7", TTL: 1, Comment: "by hand"},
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

	// I4: no dns.address and no trusted address of this instance → 422, nothing saved
	if rec := g.do("POST", "/api/v1/hosts", dnsHostBody(`"www.example.com"`, `,"dns":{"manage":true}`), csrfHdr, cookie); rec.Code != 422 ||
		!strings.Contains(rec.Body.String(), "dns.address") {
		t.Fatalf("no address: %d %s", rec.Code, rec.Body)
	}
	rec := g.do("POST", "/api/v1/hosts", dnsHostBody(`"www.example.com","api.example.com"`, `,"dns":{"manage":true,"address":"192.0.2.10"}`), csrfHdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec)["host"].(map[string]any)["id"].(string)

	certsWriteAll := authz.Grant{Scope: authz.ScopeCertsWrite, Kind: authz.KindAll, ID: "*"}
	thisHost := tokenWith(t, f, certsWriteAll, authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindHost, ID: id})
	otherHost := tokenWith(t, f, certsWriteAll, authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindHost, ID: "another"})
	allHosts := tokenWith(t, f, certsWriteAll, authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindAll, ID: "*"})
	sync := func(auth map[string]string, body string) int {
		t.Helper()
		return g.do("POST", "/api/v1/dns/host-sync", body, auth, "").Code
	}
	keep := `{"host_id":"` + id + `","records":[{"domain":"www.example.com","content":"192.0.2.10"}]}`
	for name, c := range map[string]struct {
		auth map[string]string
		body string
		want int
	}{
		"prune without certs:delete":     {thisHost, `{"host_id":"` + id + `","records":[],"prune":true}`, 403},
		"replace without certs:delete":   {thisHost, `{"host_id":"` + id + `","records":[{"domain":"shop.example.com","content":"192.0.2.10","replace":true}]}`, 403},
		"no hosts:write on the host":     {otherHost, keep, 403},
		"unknown host":                   {allHosts, `{"host_id":"0190e8e0-0000-7000-8000-000000000000","records":[{"domain":"www.example.com","content":"192.0.2.10"}]}`, 404},
		"own host, no delete":            {thisHost, keep, 200},
		"plan without host id needs all": {thisHost, `{"records":[{"domain":"new.example.com"}]}`, 403},
	} {
		if got := sync(c.auth, c.body); got != c.want {
			t.Errorf("%s: status %d, want %d", name, got, c.want)
		}
	}
	if r := mem.byName("shop.example.com"); len(r) != 1 || r[0].Comment != "by hand" {
		t.Fatalf("foreign record changed: %+v", r)
	}

	// a host save by a caller without certs:delete keeps the records of removed domains (action keep + warning)
	saver := tokenWith(t, f, certsWriteAll, authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindAll, ID: "*"})
	rec = g.do("PUT", "/api/v1/hosts/"+id, dnsHostBody(`"www.example.com"`, `,"privacy":"","dns":{"manage":true,"address":"192.0.2.10"}`), saver, "")
	if rec.Code != 200 {
		t.Fatalf("update: %d %s", rec.Code, rec.Body)
	}
	m := decode(t, rec)
	if !strings.Contains(warningCodes(t, m), "dns_records_kept") || len(mem.byName("api.example.com")) != 1 {
		t.Fatalf("removed domain: warnings %s, records %+v", warningCodes(t, m), mem.byName("api.example.com"))
	}
	actions := map[string]string{}
	for _, c := range m["dns"].([]any) {
		cm := c.(map[string]any)
		actions[cm["domain"].(string)] = fmt.Sprint(cm["action"], ":", cm["reason"])
	}
	if actions["api.example.com"] != "keep:delete_not_allowed" {
		t.Fatalf("actions = %v", actions)
	}
	// replace in the host's dns field needs certs:delete too
	rec = g.do("PUT", "/api/v1/hosts/"+id, dnsHostBody(`"www.example.com","shop.example.com"`,
		`,"privacy":"","dns":{"manage":true,"address":"192.0.2.10","domains":[{"domain":"shop.example.com","replace":true}]}`), saver, "")
	if rec.Code != 403 {
		t.Fatalf("replace without certs:delete: %d %s", rec.Code, rec.Body)
	}

	// M8: delete without delete_dns_records warns about the records left
	rec = g.do("DELETE", "/api/v1/hosts/"+id, "", csrfHdr, cookie)
	if rec.Code != 200 || !strings.Contains(warningCodes(t, decode(t, rec)), "dns_records_left") {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
}

// Security review I4: on a controller an address counts only when more than half of the reporting instances agree.
func TestMajorityAddr(t *testing.T) {
	for _, c := range []struct {
		in   []fleet.ControllerAddress
		want string
	}{
		{[]fleet.ControllerAddress{{Addr: "198.51.100.1", Instances: 2}, {Addr: "192.0.2.5", Instances: 1}}, "198.51.100.1"},
		{[]fleet.ControllerAddress{{Addr: "192.0.2.5", Instances: 1}, {Addr: "198.51.100.1", Instances: 1}}, ""},
		{[]fleet.ControllerAddress{{Addr: "192.0.2.5", Instances: 1}, {Addr: "198.51.100.1", Instances: 1}, {Addr: "198.51.100.2", Instances: 1}}, ""},
		{[]fleet.ControllerAddress{{Addr: "10.0.0.1", Instances: 3}}, ""},
		{nil, ""},
	} {
		if got := majorityAddr(c.in); got != c.want {
			t.Errorf("majorityAddr(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

// Security review I2, I3, M3: check-host-dns checks only domains of readable hosts (any domain with hosts:write on all),
// hides private answers, reads Cloudflare only with certs:read, and is limited to 30 checks per minute per caller.
func TestCheckHostDNSRights(t *testing.T) {
	old := dnsCheckResolver
	dnsCheckResolver = apiFakeResolver{"www.example.com": "192.0.2.10", "nas.example.com": "10.0.0.5", "other.example.com": "198.51.100.7"}
	t.Cleanup(func() { dnsCheckResolver = old })
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	if rec := f.do("POST", "/api/v1/hosts", dnsHostBody(`"www.example.com","nas.example.com"`, ""), csrfHdr, cookie); rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if err := f.deps.Store.KVSet(context.Background(), dnsCheckKey, `{"cloudflare_credential_ids":["x"]}`); err != nil {
		t.Fatal(err)
	}
	readAll := authz.Grant{Scope: authz.ScopeHostsRead, Kind: authz.KindAll, ID: "*"}
	reader := tokenWith(t, f, readAll)
	writer := tokenWith(t, f, readAll, authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindAll, ID: "*"})
	certReader := tokenWith(t, f, readAll, authz.Grant{Scope: authz.ScopeCertsRead, Kind: authz.KindAll, ID: "*"})
	check := func(auth map[string]string) (int, map[string]any) {
		t.Helper()
		rec := f.do("GET", "/api/v1/hosts/dns-check?domains=www.example.com,nas.example.com,other.example.com", "", auth, "")
		if rec.Code != 200 {
			return rec.Code, nil
		}
		return rec.Code, decode(t, rec)
	}
	_, m := check(reader)
	res := m["results"].([]any)
	got := func(i int) (string, string) {
		r := res[i].(map[string]any)
		return r["verdict"].(string), fmt.Sprint(r["records"])
	}
	if v, recs := got(0); v != "resolves" || recs != "[192.0.2.10]" {
		t.Errorf("own host: %s %s", v, recs)
	}
	if v, recs := got(1); v != "private" || recs != "[]" {
		t.Errorf("private answer for a reader: %s %s", v, recs)
	}
	if v, _ := got(2); v != "not_allowed" {
		t.Errorf("foreign domain for a reader: %s", v)
	}
	if m["cloudflare_links"].(float64) != 0 {
		t.Errorf("cloudflare_links without certs:read = %v", m["cloudflare_links"])
	}
	_, m = check(writer)
	res = m["results"].([]any)
	if v, recs := got(1); v != "resolves" || recs != "[10.0.0.5]" {
		t.Errorf("private answer for a writer: %s %s", v, recs)
	}
	if v, _ := got(2); v != "resolves" {
		t.Errorf("any domain for a writer: %s", v)
	}
	if _, m = check(certReader); m["cloudflare_links"].(float64) != 1 {
		t.Errorf("cloudflare_links with certs:read = %v", m["cloudflare_links"])
	}

	// M3: the linked credentials need certs:read
	if rec := f.do("GET", "/api/v1/settings/dns-check", "", reader, ""); rec.Code != 403 {
		t.Errorf("dns-check settings with hosts:read: %d", rec.Code)
	}
	if rec := f.do("GET", "/api/v1/settings/dns-check", "", certReader, ""); rec.Code != 200 {
		t.Errorf("dns-check settings with certs:read: %d", rec.Code)
	}

	// I3: 30 checks per minute per caller
	limited := tokenWith(t, f, readAll)
	for i := range 31 {
		code, _ := check(limited)
		if i < 30 && code != 200 || i == 30 && code != 429 {
			t.Fatalf("check %d: status %d", i+1, code)
		}
	}
}

// Re-review I4: a single report never decides the controller's address, also when it is the only one.
func TestMajorityAddrNeedsTwoReports(t *testing.T) {
	if got := majorityAddr([]fleet.ControllerAddress{{Addr: "198.51.100.1", Instances: 1}}); got != "" {
		t.Errorf("one report = %q, want none", got)
	}
	if got := majorityAddr([]fleet.ControllerAddress{{Addr: "198.51.100.1", Instances: 2}}); got != "198.51.100.1" {
		t.Errorf("two reports = %q", got)
	}
}

// Re-review I3: when the instance's Cloudflare budget is used up, the check answers from DNS with the note cloudflare_budget.
func TestCheckHostDNSBudgetNote(t *testing.T) {
	oldR, oldB := dnsCheckResolver, dnsCheckBudget
	dnsCheckResolver = apiFakeResolver{"www.example.com": "192.0.2.10"}
	dnsCheckBudget = dnscheck.NewBudget(0, dnscheck.BudgetWindow, nil)
	t.Cleanup(func() { dnsCheckResolver, dnsCheckBudget = oldR, oldB })
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	cred := createCredential(t, f, cookie)
	if err := f.deps.Store.KVSet(context.Background(), dnsCheckKey, `{"cloudflare_credential_ids":["`+cred+`"]}`); err != nil {
		t.Fatal(err)
	}
	auth := tokenWith(t, f, authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindAll, ID: "*"},
		authz.Grant{Scope: authz.ScopeHostsRead, Kind: authz.KindAll, ID: "*"}, authz.Grant{Scope: authz.ScopeCertsRead, Kind: authz.KindAll, ID: "*"})
	rec := f.do("GET", "/api/v1/hosts/dns-check?domains=www.example.com", "", auth, "")
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	m := decode(t, rec)
	if fmt.Sprint(m["notes"]) != "[cloudflare_budget]" || m["results"].([]any)[0].(map[string]any)["verdict"] != "resolves" {
		t.Fatalf("answer = %v", m)
	}
}

// Re-review M6: a sync-host-dns with 25 record changes succeeds (one operation); 51 are refused with 422.
func TestSyncHostDNSManyChanges(t *testing.T) {
	f := newFixture(t)
	mem := &memDNS{}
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
	rec := g.do("POST", "/api/v1/hosts", dnsHostBody(`"www.example.com"`, ""), csrfHdr, cookie)
	id := decode(t, rec)["host"].(map[string]any)["id"].(string)
	body := func(n int) string {
		var recs []string
		for i := range n {
			recs = append(recs, fmt.Sprintf(`{"domain":"n%d.example.com","content":"192.0.2.10"}`, i))
		}
		return `{"host_id":"` + id + `","records":[` + strings.Join(recs, ",") + `]}`
	}
	if rec := g.do("POST", "/api/v1/dns/host-sync", body(51), csrfHdr, cookie); rec.Code != 422 || !strings.Contains(rec.Body.String(), "at most 50") {
		t.Fatalf("51 changes: %d %s", rec.Code, rec.Body)
	}
	if rec := g.do("POST", "/api/v1/dns/host-sync", body(25), csrfHdr, cookie); rec.Code != 200 || len(mem.byName("n24.example.com")) != 1 {
		t.Fatalf("25 changes: %d %s", rec.Code, rec.Body)
	}
}
