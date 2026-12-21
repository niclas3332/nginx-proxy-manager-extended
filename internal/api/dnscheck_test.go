package api

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

type apiFakeResolver map[string]string

func (f apiFakeResolver) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	if a, ok := f[host]; ok && (network == "ip4") == netip.MustParseAddr(a).Is4() {
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (apiFakeResolver) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func TestCheckHostDNS(t *testing.T) {
	old := dnsCheckResolver
	dnsCheckResolver = apiFakeResolver{"here.example.com": "192.0.2.10", "away.example.com": "198.51.100.7"}
	t.Cleanup(func() { dnsCheckResolver = old })
	f := newFixture(t)
	// any domain (not only those of existing hosts) needs hosts:write on all hosts (security review I2)
	auth := tokenWith(t, f, authz.Grant{Scope: authz.ScopeHostsRead, Kind: authz.KindAll, ID: "*"},
		authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindAll, ID: "*"})

	rec := f.do("GET", "/api/v1/hosts/dns-check?domains=here.example.com,away.example.com,new.example.com&addresses=192.0.2.10,10.0.0.1", "", auth, "")
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	m := decode(t, rec)
	res := m["results"].([]any)
	for i, want := range []string{"points_here", "elsewhere", "none"} {
		if got := res[i].(map[string]any)["verdict"]; got != want {
			t.Errorf("result %d: verdict %v, want %s", i, got, want)
		}
	}
	if pa := m["public_addresses"].([]any); len(pa) != 1 || pa[0] != "192.0.2.10" {
		t.Errorf("public_addresses = %v, want only the public one", pa)
	}

	// outside a fleet no public address is known
	rec = f.do("GET", "/api/v1/system/public-addresses", "", auth, "")
	if m := decode(t, rec); rec.Code != 200 || len(m["addresses"].([]any)) != 0 {
		t.Fatalf("public-addresses: %d %v", rec.Code, m)
	}

	// only Cloudflare DNS credentials can be linked
	admin := map[string]string{"Authorization": "Bearer " + f.token(t, authz.ScopeSettingsWrite)}
	rec = f.do("PUT", "/api/v1/settings/dns-check", `{"cloudflare_credential_ids":["nope"]}`, admin, "")
	if rec.Code != 422 {
		t.Fatalf("link unknown credential: status %d: %s", rec.Code, rec.Body)
	}
}
