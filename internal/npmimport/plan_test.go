package npmimport

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/npmimport/npmtest"
)

func TestBuildPlan(t *testing.T) {
	fx := npmtest.Default(t)
	path := filepath.Join(t.TempDir(), "database.sqlite")
	npmtest.WriteSQLite(t, path, fx)
	db, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := ReadDB(context.Background(), db, "sqlite")
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	files := Files{LetsEncrypt: map[int]PEMPair{}, CustomSSL: map[int]PEMPair{}}
	for id, p := range fx.LetsEncrypt {
		files.LetsEncrypt[id] = PEMPair(p)
	}
	for id, p := range fx.CustomSSL {
		files.CustomSSL[id] = PEMPair(p)
	}
	now := time.Now().UTC().Truncate(time.Second)
	ck := Checkers{
		Host: func(h hosts.Host) (hosts.Host, error) { err := h.Normalize(); return h, err },
		DNS:  func(string, map[string]string) error { return nil },
		Now:  now,
	}
	build := func(t *testing.T, ex Existing, ck Checkers) Plan {
		t.Helper()
		p, err := BuildPlan(snap, files, ex, ck)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	item := func(t *testing.T, p Plan, key string) Item {
		t.Helper()
		for _, it := range p.Items {
			if it.Key == key {
				return it
			}
		}
		t.Fatalf("no item %s", key)
		return Item{}
	}
	hasIssue := func(it Item, code string) bool {
		return slices.ContainsFunc(it.Issues, func(i Issue) bool { return i.Code == code })
	}

	plan := build(t, Existing{}, ck)

	t.Run("certificates", func(t *testing.T) {
		c4 := item(t, plan, "certificate:4")
		if c4.Status != "merged" || c4.MergedInto != "certificate:1" {
			t.Fatalf("certificate:4 = %s into %q", c4.Status, c4.MergedInto)
		}
		c1 := item(t, plan, "certificate:1")
		if c1.Status != "new" || c1.Cert == nil || c1.Cert.Source != "acme" || c1.Cert.Status != "valid" {
			t.Fatalf("certificate:1 = %+v", c1)
		}
		c2 := item(t, plan, "certificate:2")
		if c2.Status != "new" || c2.Cert == nil || c2.Cert.Source != "acme" || c2.Cert.Status != "pending" ||
			c2.Cert.Challenge != "dns" || !slices.Contains(c2.DependsOn, "dns_credential:1") {
			t.Fatalf("certificate:2 = %+v (cert %+v)", c2, c2.Cert)
		}
		cred := item(t, plan, "dns_credential:1")
		if cred.Credential == nil || cred.Credential.Provider != "cloudflare" || cred.Name != "Cloudflare (NPM)" ||
			c2.Cert.DNSCredentialID != cred.Credential.ID {
			t.Fatalf("dns_credential:1 = %+v", cred)
		}
		if c3 := item(t, plan, "certificate:3"); c3.Status != "new" || c3.Cert == nil || c3.Cert.Source != "custom" {
			t.Fatalf("certificate:3 = %+v", c3)
		}
	})

	t.Run("hosts", func(t *testing.T) {
		h1 := item(t, plan, "proxy_host:1")
		if h1.Status != "new" || !hasIssue(h1, "snippet_npm_path") || !hasIssue(h1, "location_skipped") ||
			len(h1.Host.Proxy.Locations) != 0 || !h1.Host.TLS.HSTS {
			t.Fatalf("proxy_host:1 = %+v", h1)
		}
		h2 := item(t, plan, "proxy_host:2")
		if h2.Enabled || !hasIssue(h2, "disabled_in_npm") || !hasIssue(h2, "trust_forwarded_proto_ignored") ||
			!slices.Contains(h2.DependsOn, "certificate:1") {
			t.Fatalf("proxy_host:2 = %+v", h2)
		}
		if r := item(t, plan, "redirection_host:1"); !hasIssue(r, "option_dropped") {
			t.Fatalf("redirection_host:1 = %+v", r)
		}
		if s := item(t, plan, "stream:1"); s.Host == nil || s.Host.Stream.Protocol != "both" {
			t.Fatalf("stream:1 = %+v", s)
		}
		al := item(t, plan, "access_list:1").AccessList
		want := []hosts.IPRule{{Action: "allow", CIDR: "192.0.2.0/24"}, {Action: "deny", CIDR: "0.0.0.0/0"}, {Action: "deny", CIDR: "::/0"}}
		if al == nil || al.Satisfy != "any" || !slices.Equal(al.Rules, want) {
			t.Fatalf("access_list:1 = %+v", al)
		}
	})

	t.Run("selection", func(t *testing.T) {
		def := plan.DefaultSelection()
		if !slices.Contains(def, "proxy_host:1") || slices.Contains(def, "certificate:4") {
			t.Fatalf("default selection = %v", def)
		}
		sel, err := plan.Resolve([]string{"proxy_host:1"})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(sel.AutoIncluded, []string{"access_list:1", "certificate:1"}) || !slices.Equal(sel.HostKeys, []string{"proxy_host:1"}) ||
			len(sel.AccessLists) != 1 || sel.Hosts[0].AccessListID != sel.AccessLists[0].ID {
			t.Fatalf("resolved = %+v", sel)
		}
		if _, err := plan.Resolve([]string{"certificate:4"}); !errors.Is(err, hosts.ErrInvalid) {
			t.Fatalf("resolve merged item: err = %v", err)
		}
	})

	t.Run("overlap", func(t *testing.T) {
		ex := Existing{Hosts: []hosts.Host{{ID: "ex-b", Name: "b", Kind: hosts.KindProxy, Domains: []string{"b.example.test"}}}}
		if h := item(t, build(t, ex, ck), "proxy_host:2"); h.Status != "exists" || h.ExistingID != "ex-b" {
			t.Fatalf("proxy_host:2 = %+v", h)
		}
		ex = Existing{Hosts: []hosts.Host{{ID: "ex-a", Name: "a", Kind: hosts.KindProxy, Domains: []string{"a.example.test"}}}}
		if h := item(t, build(t, ex, ck), "proxy_host:1"); h.Status != "blocked" || !hasIssue(h, "domain_taken") {
			t.Fatalf("proxy_host:1 = %+v", h)
		}
	})

	t.Run("dns check fails", func(t *testing.T) {
		bad := ck
		bad.DNS = func(string, map[string]string) error { return errors.New("lego rejects the values") }
		p := build(t, Existing{}, bad)
		if c := item(t, p, "dns_credential:1"); c.Status != "blocked" {
			t.Fatalf("dns_credential:1 = %+v", c)
		}
		if c := item(t, p, "certificate:2"); c.Status != "blocked" || !hasIssue(c, "certificate_unavailable") {
			t.Fatalf("certificate:2 = %+v", c)
		}
	})

	t.Run("access lists stay as strict as in NPM", func(t *testing.T) {
		s := snap
		s.AccessLists = []AccessList{
			{ID: 7, Name: "Deny only", SatisfyAny: true, Users: []AccessUser{{"bob", "bob-pw"}}, Clients: []AccessClient{{"192.0.2.5", "deny"}}},
			{ID: 8, Name: "Bad users", Users: []AccessUser{{"bad user", "pw"}}},
			{ID: 9, Name: "Bad users, IP", SatisfyAny: true, Users: []AccessUser{{"bad user", "pw"}}, Clients: []AccessClient{{"192.0.2.0/24", "allow"}}},
		}
		p, err := BuildPlan(s, files, Existing{}, ck)
		if err != nil {
			t.Fatal(err)
		}
		want := []hosts.IPRule{{Action: "deny", CIDR: "192.0.2.5/32"}, {Action: "deny", CIDR: "0.0.0.0/0"}, {Action: "deny", CIDR: "::/0"}}
		if al := item(t, p, "access_list:7").AccessList; al == nil || !slices.Equal(al.Rules, want) {
			t.Fatalf("access_list:7 = %+v", al)
		}
		if it := item(t, p, "access_list:8"); it.Status != "blocked" || !hasIssue(it, "access_list_users_invalid") {
			t.Fatalf("access_list:8 = %+v", it)
		}
		if it := item(t, p, "access_list:9"); it.Status != "new" || !hasIssue(it, "user_skipped") {
			t.Fatalf("access_list:9 = %+v", it)
		}
	})

	t.Run("existing access list with the same name", func(t *testing.T) {
		same := *item(t, plan, "access_list:1").AccessList
		same.ID = "ex-al"
		if it := item(t, build(t, Existing{AccessLists: []hosts.AccessList{same}}, ck), "access_list:1"); it.Status != "exists" || it.ExistingID != "ex-al" {
			t.Fatalf("same rules: access_list:1 = %+v", it)
		}
		other := same
		other.Rules = []hosts.IPRule{{Action: "allow", CIDR: "0.0.0.0/0"}}
		p := build(t, Existing{AccessLists: []hosts.AccessList{other}}, ck)
		if it := item(t, p, "access_list:1"); it.Status != "blocked" || !hasIssue(it, "name_taken") {
			t.Fatalf("other rules: access_list:1 = %+v", it)
		}
		if h := item(t, p, "proxy_host:1"); h.Status != "blocked" || !hasIssue(h, "dependency_blocked") {
			t.Fatalf("other rules: proxy_host:1 = %+v", h)
		}
		// an NPM list with an invalid rule stays blocked even when the valid rest equals an existing list
		s := Snapshot{AccessLists: []AccessList{{ID: 1, Name: "Office", Clients: []AccessClient{
			{Address: "198.51.100.0/24", Directive: "allow"}, {Address: "bad.host.name", Directive: "deny"}}}}}
		valid := hosts.AccessList{ID: "ex-office", Name: "Office", Satisfy: "all", Rules: []hosts.IPRule{
			{Action: "allow", CIDR: "198.51.100.0/24"}, {Action: "deny", CIDR: "0.0.0.0/0"}, {Action: "deny", CIDR: "::/0"}}}
		bp, err := BuildPlan(s, Files{}, Existing{AccessLists: []hosts.AccessList{valid}}, ck)
		if err != nil {
			t.Fatal(err)
		}
		if it := item(t, bp, "access_list:1"); it.Status != "blocked" || !hasIssue(it, "ip_rule_invalid") {
			t.Fatalf("invalid rule: access_list:1 = %+v", it)
		}
	})

	t.Run("stable dns credential names", func(t *testing.T) {
		s := Snapshot{Certificates: []Certificate{
			{ID: 1, Provider: "letsencrypt", Domains: []string{"x.example.test"}, DNSChallenge: true, DNSProvider: "cloudflare", DNSCredentials: "dns_cloudflare_api_token = tok-one"},
			{ID: 2, Provider: "letsencrypt", Domains: []string{"y.example.test"}, DNSChallenge: true, DNSProvider: "cloudflare", DNSCredentials: "dns_cloudflare_api_token = tok-two"},
		}}
		// run 1 imported certificate 1 and its credential
		ex := Existing{Certificates: []certs.Certificate{{ID: "c1", Name: "x.example.test", Domains: []string{"x.example.test"}}},
			Credentials: []certs.DNSCredential{{ID: "d1", Name: "Cloudflare (NPM)"}}}
		p, err := BuildPlan(s, Files{}, ex, ck)
		if err != nil {
			t.Fatal(err)
		}
		cred, cert := item(t, p, "dns_credential:2"), item(t, p, "certificate:2")
		if item(t, p, "dns_credential:1").Status != "exists" || cred.Name != "Cloudflare (NPM 2)" || cred.Credential == nil ||
			cred.Credential.Values["CF_DNS_API_TOKEN"] != "tok-two" || !slices.Contains(cert.DependsOn, "dns_credential:2") {
			t.Fatalf("dns_credential:2 = %+v, certificate:2 = %+v", cred, cert)
		}
	})

	t.Run("no secrets", func(t *testing.T) {
		type visible struct {
			Name, Summary string
			Issues        []Issue
		}
		var out []visible
		for _, it := range plan.Items {
			out = append(out, visible{it.Name, it.Summary, it.Issues})
		}
		b, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"alice-secret-pw", "cf-secret-token", "PRIVATE KEY"} {
			if strings.Contains(string(b), s) {
				t.Fatalf("plan output contains %q", s)
			}
		}
	})
}
