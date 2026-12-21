package api

import (
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/dnsmgmt"
)

// TestLocalHostDNS: a host only private networks may reach is checked against the LAN addresses of the instance (the
// lan_addresses setting when set, else its interfaces) and its managed records point to the LAN address, never proxied.
func TestLocalHostDNS(t *testing.T) {
	oldR, oldI := dnsCheckResolver, lanInterfaces
	dnsCheckResolver = apiFakeResolver{"npme.local.example.com": "192.168.1.9", "pub.local.example.com": "203.0.113.10",
		"nas.local.example.com": "192.168.1.20"}
	lanInterfaces = func() []string { return nil } // a container on a Docker bridge: no LAN address of its own
	t.Cleanup(func() { dnsCheckResolver, lanInterfaces = oldR, oldI })

	f := newFixture(t)
	mem := &memDNS{}
	d := f.deps
	d.DNS = dnsmgmt.New(dnsmgmt.Options{Store: d.Store, Creds: d.Certs, Audit: d.Audit, Now: d.Now, Log: d.Log,
		NewProvider: func(string, map[string]string) (dnsmgmt.Provider, error) { return mem, nil }})
	h, _ := New(d)
	g := *f
	g.handler = h
	cookie := g.sessionCookie(t)
	writer := tokenWith(t, &g, authz.Grant{Scope: authz.ScopeHostsRead, Kind: authz.KindAll, ID: "*"},
		authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindAll, ID: "*"})
	reader := tokenWith(t, &g, authz.Grant{Scope: authz.ScopeHostsRead, Kind: authz.KindAll, ID: "*"})
	admin := map[string]string{"Authorization": "Bearer " + g.token(t, authz.ScopeSettingsWrite)}

	verdicts := func(query string) (map[string]any, []map[string]any) {
		t.Helper()
		rec := g.do("GET", "/api/v1/hosts/dns-check?domains=npme.local.example.com,pub.local.example.com,nas.local.example.com"+query, "", writer, "")
		if rec.Code != 200 {
			t.Fatalf("check %s: %d %s", query, rec.Code, rec.Body)
		}
		m := decode(t, rec)
		var out []map[string]any
		for _, r := range m["results"].([]any) {
			out = append(out, r.(map[string]any))
		}
		return m, out
	}
	expectVerdicts := func(name string, res []map[string]any, expect string, want ...string) {
		t.Helper()
		for i, w := range want {
			if res[i]["verdict"] != w || res[i]["expect"] != expect {
				t.Errorf("%s: %v expect %v verdict %v, want %s %s", name, res[i]["domain"], res[i]["expect"], res[i]["verdict"], expect, w)
			}
		}
	}

	// no LAN address known: a private answer gets no red verdict, a public one is not local
	m, res := verdicts("&network=local")
	expectVerdicts("no LAN", res, "lan", "resolves", "not_local", "resolves")
	if m["lan_known"] != false {
		t.Errorf("lan_known = %v", m["lan_known"])
	}
	// a public host keeps the old verdicts (no public address known outside a fleet: resolves)
	_, res = verdicts("")
	expectVerdicts("public", res, "public", "resolves", "resolves", "resolves")

	// the setting
	if rec := g.do("PUT", "/api/v1/settings/lan-addresses", `{"lan_addresses":["127.0.0.1"]}`, admin, ""); rec.Code != 422 {
		t.Fatalf("loopback: %d %s", rec.Code, rec.Body)
	}
	if rec := g.do("PUT", "/api/v1/settings/lan-addresses", `{"lan_addresses":["192.168.1.9"]}`, writer, ""); rec.Code != 403 {
		t.Fatalf("without settings:write: %d %s", rec.Code, rec.Body)
	}
	if rec := g.do("PUT", "/api/v1/settings/lan-addresses", `{"lan_addresses":["192.168.1.9"]}`, admin, ""); rec.Code != 200 {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}
	if rec := g.do("GET", "/api/v1/settings/lan-addresses", "", writer, ""); rec.Code != 200 || decode(t, rec)["lan_addresses"].([]any)[0] != "192.168.1.9" {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	if rec := g.do("GET", "/api/v1/settings/lan-addresses", "", reader, ""); rec.Code != 403 {
		t.Fatalf("get with hosts:read only: %d %s", rec.Code, rec.Body)
	}

	m, res = verdicts("&network=local")
	expectVerdicts("LAN", res, "lan", "points_here", "not_local", "lan_other")
	if l := m["lan_addresses"].([]any); len(l) != 1 || l[0] != "192.168.1.9" {
		t.Errorf("lan_addresses = %v", l)
	}
	_, res = verdicts("&network=custom&cidrs=192.168.1.0/24,fd00::/8")
	expectVerdicts("custom private", res, "lan", "points_here")
	_, res = verdicts("&network=custom&cidrs=192.168.1.0/24,0.0.0.0/0")
	expectVerdicts("custom public", res, "public", "resolves")
	if rec := g.do("GET", "/api/v1/hosts/dns-check?domains=a.example.com&network=local&cidrs=10.0.0.0/8", "", writer, ""); rec.Code != 422 {
		t.Errorf("cidrs without custom: %d", rec.Code)
	}

	// the LAN addresses are listed only for callers with hosts:write on all hosts
	rec := g.do("GET", "/api/v1/system/public-addresses", "", writer, "")
	if m := decode(t, rec); len(m["lan_addresses"].([]any)) != 1 || m["lan_known"] != true {
		t.Fatalf("public-addresses (writer): %v", m)
	}
	rec = g.do("GET", "/api/v1/system/public-addresses", "", reader, "")
	if m := decode(t, rec); len(m["lan_addresses"].([]any)) != 0 || m["lan_known"] != true {
		t.Fatalf("public-addresses (reader): %v", m)
	}

	// a local-only host: dns.manage without an address points to the LAN address and is never proxied
	cred := createCredential(t, &g, cookie)
	if rec := g.do("PUT", "/api/v1/dns-credentials/"+cred+"/dns-management", `{"enabled":true}`, csrfHdr, cookie); rec.Code != 200 {
		t.Fatalf("link: %d %s", rec.Code, rec.Body)
	}
	host := func(name, domain, network string) string {
		return `{"name":"` + name + `","kind":"proxy","domains":["` + domain + `"],"proxy":{"scheme":"http","forward_host":"app","forward_port":8080},` +
			`"network":{"mode":"` + network + `"},"dns":{"manage":true,"proxied":true}}`
	}
	rec = g.do("POST", "/api/v1/hosts", host("npme", "npme.local.example.com", "local"), csrfHdr, cookie)
	if rec.Code != 201 {
		t.Fatalf("create local host: %d %s", rec.Code, rec.Body)
	}
	changes := decode(t, rec)["dns"].([]any)
	if c := changes[0].(map[string]any); c["action"] != "create" || c["note"] != "proxy_off_private" {
		t.Errorf("change = %v", c)
	}
	if r := mem.byName("npme.local.example.com"); len(r) != 1 || r[0].Content != "192.168.1.9" || r[0].Proxied {
		t.Fatalf("local host record = %+v", r)
	}
	// the saved host's network decides when the check gets no network
	_, res = verdicts("")
	expectVerdicts("saved local host", res, "lan", "points_here")
	// a caller without hosts:write on all hosts keeps the verdict but sees no private address (security review I2)
	rec = g.do("GET", "/api/v1/hosts/dns-check?domains=npme.local.example.com", "", reader, "")
	if m := decode(t, rec); rec.Code != 200 || len(m["lan_addresses"].([]any)) != 0 {
		t.Fatalf("reader check: %d %v", rec.Code, m)
	} else if r := m["results"].([]any)[0].(map[string]any); r["verdict"] != "points_here" || len(r["records"].([]any)) != 0 {
		t.Errorf("reader result = %v", r)
	}

	// a public host without dns.address still needs a trusted public address (unchanged)
	if rec := g.do("POST", "/api/v1/hosts", host("pub", "www.example.com", "everyone"), csrfHdr, cookie); rec.Code != 422 {
		t.Fatalf("public host without address: %d %s", rec.Code, rec.Body)
	}
	// no LAN address known: a local-only host needs dns.address before it is saved
	if rec := g.do("PUT", "/api/v1/settings/lan-addresses", `{"lan_addresses":[]}`, admin, ""); rec.Code != 200 {
		t.Fatalf("clear: %d %s", rec.Code, rec.Body)
	}
	if rec := g.do("POST", "/api/v1/hosts", host("nas", "nas.local.example.com", "local"), csrfHdr, cookie); rec.Code != 422 {
		t.Fatalf("local host without LAN address: %d %s", rec.Code, rec.Body)
	}
	if len(mem.byName("nas.local.example.com")) != 0 {
		t.Fatal("a record was written")
	}
}

// TestLANSettingReplacesDetection: a wrongly detected interface address is fixed by the setting, which replaces the
// detection; an empty setting is automatic detection again.
func TestLANSettingReplacesDetection(t *testing.T) {
	oldR, oldI := dnsCheckResolver, lanInterfaces
	dnsCheckResolver = apiFakeResolver{"npme.local.example.com": "192.168.1.9", "other.local.example.com": "192.168.1.50"}
	lanInterfaces = func() []string { return []string{"192.168.1.50"} } // detected, but not where the LAN reaches npme
	t.Cleanup(func() { dnsCheckResolver, lanInterfaces = oldR, oldI })

	g := newFixture(t)
	writer := tokenWith(t, g, authz.Grant{Scope: authz.ScopeHostsRead, Kind: authz.KindAll, ID: "*"},
		authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindAll, ID: "*"})
	admin := map[string]string{"Authorization": "Bearer " + g.token(t, authz.ScopeSettingsWrite)}
	check := func(name string, want ...string) {
		t.Helper()
		rec := g.do("GET", "/api/v1/hosts/dns-check?domains=npme.local.example.com,other.local.example.com&network=local", "", writer, "")
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
		for i, r := range decode(t, rec)["results"].([]any) {
			if v := r.(map[string]any)["verdict"]; v != want[i] {
				t.Errorf("%s: %v verdict %v, want %s", name, r.(map[string]any)["domain"], v, want[i])
			}
		}
	}
	settings := func() (stored, detected []any) {
		t.Helper()
		m := decode(t, g.do("GET", "/api/v1/settings/lan-addresses", "", writer, ""))
		return m["lan_addresses"].([]any), m["interface_addresses"].([]any)
	}

	check("automatic", "lan_other", "points_here")
	if stored, detected := settings(); len(stored) != 0 || len(detected) != 1 || detected[0] != "192.168.1.50" {
		t.Fatalf("settings (automatic): %v %v", stored, detected)
	}

	if rec := g.do("PUT", "/api/v1/settings/lan-addresses", `{"lan_addresses":["192.168.1.9"]}`, admin, ""); rec.Code != 200 {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}
	check("set", "points_here", "lan_other")
	if stored, detected := settings(); len(stored) != 1 || stored[0] != "192.168.1.9" || len(detected) != 1 {
		t.Fatalf("settings (set): %v %v", stored, detected)
	}
	m := decode(t, g.do("GET", "/api/v1/system/public-addresses", "", writer, ""))
	if l := m["lan_addresses"].([]any); len(l) != 1 || l[0].(map[string]any)["addr"] != "192.168.1.9" || l[0].(map[string]any)["source"] != "setting" {
		t.Fatalf("public-addresses lan_addresses = %v", l)
	}

	if rec := g.do("PUT", "/api/v1/settings/lan-addresses", `{"lan_addresses":[]}`, admin, ""); rec.Code != 200 {
		t.Fatalf("clear: %d %s", rec.Code, rec.Body)
	}
	check("automatic again", "lan_other", "points_here")
}

// TestLANAddressesNotInYAML: the LAN addresses belong to the machine, the YAML export leaves them out and an import
// that names them is blocked.
func TestLANAddressesNotInYAML(t *testing.T) {
	g := newFixture(t)
	cookie := g.sessionCookie(t)
	if rec := g.do("PUT", "/api/v1/settings/lan-addresses", `{"lan_addresses":["192.168.1.9"]}`, csrfHdr, cookie); rec.Code != 200 {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}
	rec := g.do("GET", "/api/v1/config/export", "", nil, cookie)
	if rec.Code != 200 {
		t.Fatalf("export: %d %s", rec.Code, rec.Body)
	}
	if text := decode(t, rec)["yaml"].(string); strings.Contains(text, "192.168.1.9") || strings.Contains(text, "lan_addresses") {
		t.Fatalf("the export carries the LAN addresses:\n%s", text)
	}
	doc := "apiVersion: npme/v2\nkind: Config\nsettings:\n  lan_addresses:\n    lan_addresses: [192.168.1.20]\n"
	if code, res := configImport(t, g, cookie, doc, true); code != 200 || planStatus(res, "setting", "lan_addresses") != "blocked" {
		t.Fatalf("import dry run: %d %v", code, res)
	}
	if code, res := configImport(t, g, cookie, doc, false); code != 422 || res["code"] != "config_import_blocked" {
		t.Fatalf("import: %d %v", code, res)
	}
	m := decode(t, g.do("GET", "/api/v1/settings/lan-addresses", "", nil, cookie))
	if l := m["lan_addresses"].([]any); len(l) != 1 || l[0] != "192.168.1.9" {
		t.Fatalf("lan_addresses after the import = %v", l)
	}
}
