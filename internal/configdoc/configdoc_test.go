package configdoc

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const (
	idNetOffice = "0193a000-0000-7000-8000-000000000001"
	idNetLab    = "0193a000-0000-7000-8000-000000000002"
	idProfEdge  = "0193a000-0000-7000-8000-000000000011"
	idProfCDN   = "0193a000-0000-7000-8000-000000000012"
	idListStaff = "0193a000-0000-7000-8000-000000000021"
	idListOther = "0193a000-0000-7000-8000-000000000022"
	idCred      = "0193a000-0000-7000-8000-000000000031"
	idCertWild  = "0193a000-0000-7000-8000-000000000041"
	idCertOther = "0193a000-0000-7000-8000-000000000042"
	idHostShop  = "0193a000-0000-7000-8000-000000000051"
	idHostOld   = "0193a000-0000-7000-8000-000000000052"
	idHostGone  = "0193a000-0000-7000-8000-000000000053"
	idHostSSH   = "0193a000-0000-7000-8000-000000000054"
	idHostDocs  = "0193a000-0000-7000-8000-000000000055"

	secretValue = "fake-secret-value-123"
	keyPEM      = "-----BEGIN EC PRIVATE KEY-----\nZmFrZS1rZXk=\n-----END EC PRIVATE KEY-----\n"
	certPEM     = "-----BEGIN CERTIFICATE-----\nZmFrZS1jZXJ0\n-----END CERTIFICATE-----\n"
	snippet     = "add_header X-Fake-Snippet 1;"
	locSnippet  = "add_header X-Fake-Location 1;"
)

type fakeSource struct {
	nets     []hosts.Network
	profiles []hosts.ProxyProfile
	lists    []hosts.AccessList // users by name only, as proxy.Service lists them
	hs       []hosts.Host
	certList []certs.Certificate // without key, as certs.Service lists them
	creds    []certs.DNSCredential
	hashes   map[string]map[string]string
}

func (f *fakeSource) ListNetworks(context.Context) ([]hosts.Network, error) { return f.nets, nil }
func (f *fakeSource) ListProxyProfiles(context.Context) ([]hosts.ProxyProfile, error) {
	return f.profiles, nil
}
func (f *fakeSource) ListAccessLists(context.Context) ([]hosts.AccessList, error) {
	return f.lists, nil
}
func (f *fakeSource) ListHosts(context.Context) ([]hosts.Host, error) { return f.hs, nil }
func (f *fakeSource) ListCertificates(context.Context) ([]certs.Certificate, error) {
	return f.certList, nil
}
func (f *fakeSource) ListDNSCredentials(context.Context) ([]certs.DNSCredential, error) {
	return f.creds, nil
}
func (f *fakeSource) CertificateKeyPEM(_ context.Context, id string) (string, error) {
	if id == idCertWild {
		return keyPEM, nil
	}
	return "", nil
}
func (f *fakeSource) DNSCredentialValues(context.Context, string) (map[string]string, error) {
	return map[string]string{"CF_DNS_API_TOKEN": secretValue}, nil
}
func (f *fakeSource) AccessListHashes(_ context.Context, id string) (map[string]string, error) {
	return f.hashes[id], nil
}

func (f *fakeSource) current() Current {
	return Current{
		Networks: f.nets, ProxyProfiles: f.profiles, AccessLists: f.lists, DNSCredentials: f.creds,
		Certificates: f.certList, Hosts: f.hs, AccessListHashes: f.hashes,
	}
}

func hash(t *testing.T, pw string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

var testNow = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

// fixture is a stored state in normalized form: networks, profiles, two access lists, a DNS credential, two
// certificates and a proxy (locations, snippets), redirect, dead, stream and site host.
func fixture(t *testing.T) *fakeSource {
	notAfter := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	return &fakeSource{
		nets: []hosts.Network{
			{ID: idNetLab, Name: "lab", CIDRs: []string{"198.51.100.0/24"}},
			{ID: idNetOffice, Name: "office", CIDRs: []string{"192.0.2.0/24"}},
		},
		profiles: []hosts.ProxyProfile{
			{ID: idProfCDN, Name: "cdn", Kind: "generic", Header: "X-Real-IP", CIDRs: []string{"203.0.113.0/24"}, Enabled: true},
			{ID: idProfEdge, Name: "edge", Kind: "generic", Header: "X-Forwarded-For", CIDRs: []string{"203.0.113.8/29"}, Enabled: true},
		},
		lists: []hosts.AccessList{
			{ID: idListOther, Name: "other", Satisfy: "all", Users: []hosts.BasicUser{{Username: "carol"}}},
			{ID: idListStaff, Name: "staff", Satisfy: "any", PassAuth: true,
				Users: []hosts.BasicUser{{Username: "alice"}, {Username: "bob"}},
				Rules: []hosts.IPRule{{Action: "allow", CIDR: "192.0.2.0/24"}}},
		},
		hashes: map[string]map[string]string{
			idListStaff: {"alice": hash(t, "alice-pw"), "bob": hash(t, "bob-pw")},
			idListOther: {"carol": hash(t, "carol-pw")},
		},
		creds: []certs.DNSCredential{{ID: idCred, Name: "cloudflare-main", Provider: "cloudflare", Values: map[string]string{"CF_DNS_API_TOKEN": ""}}},
		certList: []certs.Certificate{
			{ID: idCertWild, Name: "example-wildcard", Source: certs.SourceACME, Domains: []string{"*.example.com", "example.com"},
				Challenge: certs.ChallengeDNS, DNSCredentialID: idCred, Email: "admin@example.com", KeyType: "ec256",
				Status: certs.StatusValid, CertPEM: certPEM, NotAfter: notAfter},
			{ID: idCertOther, Name: "other-cert", Source: certs.SourceACME, Domains: []string{"other.example.com"},
				Challenge: certs.ChallengeHTTP, KeyType: "ec256", Status: certs.StatusPending},
		},
		hs: []hosts.Host{
			{ID: idHostShop, Name: "shop", Kind: hosts.KindProxy, Enabled: true, Domains: []string{"shop.example.com"},
				Proxy: &hosts.ProxyConfig{Scheme: "http", Host: "app", Port: 8080, Websockets: true, Locations: []hosts.Location{
					{Path: "/api", Scheme: "http", Host: "api", Port: 9000, Snippet: locSnippet},
				}},
				Snippet: snippet, AccessListID: idListStaff, CertificateID: idCertWild, DeployEndpoint: true,
				Network:         hosts.NetworkPolicy{Mode: "custom", NetworkIDs: []string{idNetOffice}, CIDRs: []string{"198.51.100.7/32"}, Deny: "404"},
				ProxyProfileIDs: []string{idProfEdge},
				TLS:             hosts.TLSOptions{ForceHTTPS: true, HTTP2: true}, Privacy: "anonymous"},
			{ID: idHostOld, Name: "old", Kind: hosts.KindRedirect, Enabled: true, Domains: []string{"old.example.com"},
				Redirect: &hosts.RedirectConfig{Scheme: "auto", Domain: "example.com", Code: 301, PreservePath: true},
				Network:  hosts.NetworkPolicy{Mode: "everyone", Deny: "403"}, ProxyProfileIDs: []string{}},
			{ID: idHostGone, Name: "gone", Kind: hosts.KindDead, Domains: []string{"gone.example.com"},
				Network: hosts.NetworkPolicy{Mode: "local", Deny: "403"}},
			{ID: idHostSSH, Name: "ssh", Kind: hosts.KindStream, Enabled: true,
				Stream:  &hosts.StreamConfig{Port: 2222, Protocol: "tcp", Host: "192.0.2.10", ForwardPort: 22},
				Network: hosts.NetworkPolicy{Mode: "everyone"}},
			{ID: idHostDocs, Name: "docs", Kind: hosts.KindSite, Enabled: true, Domains: []string{"docs.example.com"},
				Site:    &hosts.SiteConfig{SiteID: "0193a000-0000-7000-8000-000000000061", CacheAssets: true},
				Network: hosts.NetworkPolicy{Mode: "everyone", Deny: "403"}},
		},
	}
}

func export(t *testing.T, src Source, o ExportOptions) Doc {
	t.Helper()
	o.Now, o.Version = testNow, "0.1.0-test"
	d, err := Export(context.Background(), src, o)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestExportRoundTrip(t *testing.T) {
	d := export(t, fixture(t), ExportOptions{Secrets: true})
	b, err := Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(b)
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, b)
	}
	if !reflect.DeepEqual(got, d) {
		t.Fatalf("round trip differs:\n got %+v\nwant %+v\n%s", got, d, b)
	}
	if len(d.Hosts) != 4 || len(d.Skipped) != 1 || !strings.Contains(d.Skipped[0], idHostDocs) || !strings.Contains(d.Skipped[0], "(site)") {
		t.Fatalf("hosts %d, skipped %q", len(d.Hosts), d.Skipped)
	}
	for _, want := range []string{secretValue, "PRIVATE KEY", "$2a$", snippet, locSnippet, "certificate: example-wildcard",
		"dns_credential: cloudflare-main", "access_list: staff", "- office", "- edge", "deploy_endpoint: true"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("export with secrets misses %q", want)
		}
	}
}

func TestExportWithoutSecrets(t *testing.T) {
	b, err := Marshal(export(t, fixture(t), ExportOptions{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{secretValue, "PRIVATE KEY", "BEGIN CERTIFICATE", "$2a$", snippet, locSnippet} {
		if strings.Contains(string(b), bad) {
			t.Errorf("export without secrets contains %q:\n%s", bad, b)
		}
	}
	for _, want := range []string{"values_omitted: true", "pem_omitted: true", "snippet_omitted: true", "username: alice", "not_after:"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("export without secrets misses %q", want)
		}
	}
}

func TestExportHost(t *testing.T) {
	d := export(t, fixture(t), ExportOptions{HostID: idHostShop})
	var got []string
	for _, n := range d.Networks {
		got = append(got, "network:"+n.Name)
	}
	for _, p := range d.ProxyProfiles {
		got = append(got, "profile:"+p.Name)
	}
	for _, a := range d.AccessLists {
		got = append(got, "access_list:"+a.Name)
	}
	for _, c := range d.DNSCredentials {
		got = append(got, "dns_credential:"+c.Name)
	}
	for _, c := range d.Certificates {
		got = append(got, "certificate:"+c.Name)
	}
	for _, h := range d.Hosts {
		got = append(got, "host:"+h.Name)
	}
	want := []string{"network:office", "profile:edge", "access_list:staff", "dns_credential:cloudflare-main",
		"certificate:example-wildcard", "host:shop"}
	if !reflect.DeepEqual(got, want) || len(d.Skipped) != 0 {
		t.Fatalf("got %q skipped %q, want %q", got, d.Skipped, want)
	}
	if _, err := Export(context.Background(), fixture(t), ExportOptions{HostID: "0193a000-0000-7000-8000-0000000000ff"}); !errors.Is(err, hosts.ErrNotFound) {
		t.Fatalf("unknown host: %v", err)
	}
}

// TestDocCoversModel fails when a model gets a field the document does not carry and that is not ignored on purpose.
func TestDocCoversModel(t *testing.T) {
	ignored := map[string]bool{
		"Host.ID": true, "Host.CreatedAt": true, "Host.UpdatedAt": true,
		"Host.Site": true, "Host.App": true, // host kinds site and app are skipped in YAML v1
		"AccessList.ID": true, "AccessList.CreatedAt": true, "AccessList.UpdatedAt": true,
		"Network.ID": true, "Network.CreatedAt": true, "Network.UpdatedAt": true,
		"ProxyProfile.ID": true, "ProxyProfile.CreatedAt": true, "ProxyProfile.UpdatedAt": true,
		"DNSCredential.ID": true, "DNSCredential.CreatedAt": true, "DNSCredential.UpdatedAt": true, "DNSCredential.Check": true,
		// status and runtime fields of certificates
		"Certificate.ID": true, "Certificate.Status": true, "Certificate.NotBefore": true, "Certificate.LastError": true,
		"Certificate.Failures": true, "Certificate.NextAttemptAt": true, "Certificate.CreatedAt": true, "Certificate.UpdatedAt": true,
	}
	renamed := map[string]string{
		"Host.AccessListID": "AccessList", "Host.CertificateID": "Certificate", "Host.ProxyProfileIDs": "ProxyProfiles",
		"ProxyConfig.Host": "ForwardHost", "ProxyConfig.Port": "ForwardPort",
		"Location.Host": "ForwardHost", "Location.Port": "ForwardPort",
		"StreamConfig.Host":           "ForwardHost",
		"NetworkPolicy.NetworkIDs":    "Networks",
		"Certificate.DNSCredentialID": "DNSCredential",
	}
	pairs := []struct{ model, doc any }{
		{hosts.Host{}, Host{}}, {hosts.ProxyConfig{}, ProxyConfig{}}, {hosts.Location{}, Location{}},
		{hosts.RedirectConfig{}, RedirectConfig{}}, {hosts.StreamConfig{}, StreamConfig{}}, {hosts.TLSOptions{}, TLSOptions{}},
		{hosts.NetworkPolicy{}, NetworkPolicy{}}, {hosts.AccessList{}, AccessList{}}, {hosts.BasicUser{}, AccessUser{}},
		{hosts.IPRule{}, IPRule{}}, {hosts.Network{}, Network{}}, {hosts.ProxyProfile{}, ProxyProfile{}},
		{certs.Certificate{}, Certificate{}}, {certs.DNSCredential{}, DNSCredential{}},
	}
	for _, p := range pairs {
		mt, dt := reflect.TypeOf(p.model), reflect.TypeOf(p.doc)
		for f := range mt.Fields() {
			key := mt.Name() + "." + f.Name
			if ignored[key] {
				continue
			}
			name := f.Name
			if r, ok := renamed[key]; ok {
				name = r
			}
			if _, ok := dt.FieldByName(name); !ok {
				t.Errorf("%s has no field in the document type %s: add one, or list it as ignored", key, dt.Name())
			}
		}
	}
}

func TestParseRejects(t *testing.T) {
	head := "apiVersion: npme/v1\nkind: Config\n"
	bomb := head + "networks:\n  - &n {name: x, cidrs: [" + strings.Repeat("192.0.2.0/24, ", 200) + "192.0.2.0/24]}\n" +
		strings.Repeat("  - *n\n", 3000)
	var keys strings.Builder
	for i := range 100_000 {
		fmt.Fprintf(&keys, "K%d: v, ", i)
	}
	values := head + "dns_credentials:\n  - name: x\n    provider: cloudflare\n    values: {" + keys.String() + "K: v}\n"
	cases := []struct {
		name, doc, msg string
		line           int
	}{
		{"unknown key", head + "hostz: []\n", `unknown field "hostz"`, 3},
		{"version", "apiVersion: npme/v3\nkind: Config\n", "apiVersion must be npme/v1 or npme/v2", 1},
		{"two documents", head + "---\n" + head, "more than one YAML document", 3},
		{"alias bomb", bomb, "anchors (&name) are not supported", 4},
		{"duplicate key", head + "networks:\n  - {name: a, cidrs: [], name: b}\n", `duplicate key "name"`, 4},
		{"100000 distinct keys", values, "more than 64 keys", 6},
		{"too large", head + "skipped:\n  - " + strings.Repeat("x", MaxBytes), "larger than 4 MiB", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.doc))
			var pe *ParseError
			if !errors.As(err, &pe) {
				t.Fatalf("want *ParseError, got %v", err)
			}
			if pe.Line != c.line || !strings.Contains(pe.Msg, c.msg) {
				t.Fatalf("got line %d %q, want line %d %q", pe.Line, pe.Msg, c.line, c.msg)
			}
		})
	}

	// flow style {a,a,…} above the cost bound is refused before any node is built: it allocates less than its own
	// size (yaml.v3 alone needs GiBs for it)
	flow := []byte(head + "hosts:\n  - {" + strings.Repeat("a,", 1_000_000) + "a}\n")
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := Parse(flow)
	runtime.ReadMemStats(&after)
	var pe *ParseError
	if !errors.As(err, &pe) || !strings.Contains(pe.Msg, "too many YAML entries") {
		t.Fatalf("flow mapping: %v", err)
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > uint64(len(flow)) {
		t.Fatalf("flow mapping: %d bytes allocated for a %d byte document", alloc, len(flow))
	}
}

func TestBuildPlan(t *testing.T) {
	src := fixture(t)
	// two certificates with the same name and domains (exported as "dup" and "dup (2)") and a host on the second
	const idDupA, idDupB = "0193a000-0000-7000-8000-000000000043", "0193a000-0000-7000-8000-000000000044"
	for _, id := range []string{idDupA, idDupB} {
		src.certList = append(src.certList, certs.Certificate{ID: id, Name: "dup", Source: certs.SourceACME,
			Domains: []string{"dup.example.com"}, Challenge: certs.ChallengeHTTP, KeyType: "ec256", Status: certs.StatusPending})
	}
	src.hs = append(src.hs, hosts.Host{ID: "0193a000-0000-7000-8000-000000000056", Name: "onb", Kind: hosts.KindProxy,
		Enabled: true, Domains: []string{"onb.example.com"}, Proxy: &hosts.ProxyConfig{Scheme: "http", Host: "onb", Port: 80},
		CertificateID: idDupB, Network: hosts.NetworkPolicy{Mode: "everyone", Deny: "403"}})

	// an export of the stored state plans as unchanged, with and without secrets
	for _, secrets := range []bool{false, true} {
		doc := export(t, src, ExportOptions{Secrets: secrets})
		if !secrets {
			// as if the snippets of "shop" were added after the export: no snippet_omitted flag, still kept
			for i := range doc.Hosts {
				doc.Hosts[i].SnippetOmitted = false
			}
		}
		plan, ch, err := BuildPlan(doc, src.current())
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range plan.Items {
			if it.Status != StatusUnchanged {
				t.Errorf("secrets=%v: %s %q is %s %+v", secrets, it.Kind, it.Name, it.Status, it.Messages)
			}
		}
		if plan.Blocked || len(ch.Batch.Hosts)+len(ch.Batch.Update.Hosts)+len(ch.Certificates) != 0 {
			t.Errorf("secrets=%v: blocked %v, changes %+v", secrets, plan.Blocked, ch)
		}
	}

	// the stored state gets an admin host that uses the network lab
	cur := src.current()
	cur.Hosts = append(cur.Hosts, hosts.Host{ID: "0193a000-0000-7000-8000-000000000059", Name: "admin", Kind: hosts.KindAdmin,
		Enabled: true, Domains: []string{"npme.example.com"}, CertificateID: idCertOther,
		Network: hosts.NetworkPolicy{Mode: "custom", NetworkIDs: []string{idNetLab}, Deny: "403"}})
	no := func() *[]string { return &[]string{} }
	everyone := NetworkPolicy{Mode: "everyone"}
	d := Doc{
		APIVersion: APIVersion, Kind: KindConfig,
		Networks: []Network{
			{Name: "office", CIDRs: []string{"192.0.2.77/24"}}, // the same prefix, written another way
			{Name: "lab", CIDRs: []string{"198.51.100.0/25"}},  // changed, used by the admin host
			{Name: "branch", CIDRs: []string{"203.0.113.0/26"}},
		},
		ProxyProfiles: []ProxyProfile{ // the admin host uses every enabled profile
			{Name: "cdn", Kind: "generic", Header: "X-Real-IP", CIDRs: []string{"203.0.113.0/24"}, Enabled: false},
		},
		AccessLists: []AccessList{
			{Name: "staff", Satisfy: "any", PassAuth: true, Users: []AccessUser{{Username: "alice"}, {Username: "bob"}},
				Rules: []IPRule{{Action: "deny", CIDR: "192.0.2.0/24"}}}, // changed client rule
			{Name: "guests", Satisfy: "all", Users: []AccessUser{{Username: "dave"}}},                                                  // new user without password
			{Name: "slow", Satisfy: "all", Users: []AccessUser{{Username: "erin", PasswordHash: "$2a$10$" + strings.Repeat("a", 53)}}}, // cost above npme's
		},
		Certificates: []Certificate{
			{Name: "uploaded", Source: certs.SourceCustom, Domains: []string{"up.example.com"}, PEMOmitted: true},
			{Name: "fresh-cert", Source: certs.SourceACME, Domains: []string{"fresh.example.com"}, Challenge: certs.ChallengeHTTP, PEMOmitted: true},
		},
		Hosts: []Host{
			{Name: "shop", Kind: "proxy", Domains: []string{"shop.example.com"}, // same domain set, new port
				Proxy:   &ProxyConfig{Scheme: "http", ForwardHost: "app", ForwardPort: 8081, Locations: []Location{{Path: "/api"}}},
				Network: everyone, AccessList: "staff", Certificate: "example-wildcard", SnippetOmitted: true},
			{Name: "mixed", Kind: "redirect", Domains: []string{"old.example.com", "extra.example.com"}, // one domain overlaps "old"
				Redirect: &RedirectConfig{Scheme: "https", Domain: "example.com", Code: 302}, Network: everyone},
			{Name: "broken", Kind: "dead", Domains: []string{"broken.example.com"}, AccessList: "missing", Network: everyone},
			{Name: "ssh", Kind: "stream", Stream: &StreamConfig{Port: 2222, Protocol: "tcp", ForwardHost: "192.0.2.11", ForwardPort: 22},
				Network: everyone},
			{Name: "ssh2", Kind: "stream", Stream: &StreamConfig{Port: 2222, Protocol: "tcp", ForwardHost: "192.0.2.12", ForwardPort: 22},
				Network: everyone}, // same stored stream as "ssh"
			{Name: "site", Kind: "site", Domains: []string{"site.example.com"}, Network: everyone},
			{Name: "fresh", Kind: "proxy", Domains: []string{"fresh.example.com"},
				Proxy:   &ProxyConfig{Scheme: "http", ForwardHost: "fresh", ForwardPort: 3000},
				Network: NetworkPolicy{Mode: "custom", Networks: []string{"branch", "office"}}, ProxyProfiles: no(),
				Certificate: "fresh-cert", TLS: TLSOptions{ForceHTTPS: true}},
		},
	}
	plan, ch, err := BuildPlan(d, cur)
	if err != nil {
		t.Fatal(err)
	}
	type want struct{ status, code string }
	wants := map[string]want{
		"network/office":         {StatusUnchanged, ""},
		"network/lab":            {StatusBlocked, "admin_host_dependency"},
		"network/branch":         {StatusNew, ""},
		"proxy_profile/cdn":      {StatusBlocked, "admin_host_dependency"},
		"access_list/staff":      {StatusUpdate, ""},
		"access_list/guests":     {StatusBlocked, "access_list_password_missing"},
		"access_list/slow":       {StatusBlocked, "invalid"},
		"certificate/uploaded":   {StatusBlocked, "certificate_unavailable"},
		"certificate/fresh-cert": {StatusNew, "cert_reissue"},
		"host/shop":              {StatusUpdate, ""},
		"host/mixed":             {StatusBlocked, "domain_conflict"},
		"host/broken":            {StatusBlocked, "reference_missing"},
		"host/ssh":               {StatusUpdate, ""},
		"host/ssh2":              {StatusBlocked, "port_conflict"},
		"host/site":              {StatusBlocked, "kind_not_supported"},
		"host/fresh":             {StatusNew, ""},
	}
	if len(plan.Items) != len(wants) {
		t.Errorf("%d items, want %d", len(plan.Items), len(wants))
	}
	for _, it := range plan.Items {
		w, ok := wants[it.Kind+"/"+it.Name]
		if !ok {
			t.Errorf("unexpected item %s %q", it.Kind, it.Name)
			continue
		}
		codes := []string{}
		for _, m := range it.Messages {
			codes = append(codes, m.Code)
		}
		if it.Status != w.status || (w.code != "" && !strings.Contains(strings.Join(codes, ","), w.code)) {
			t.Errorf("%s %q: status %s codes %v, want %s %s", it.Kind, it.Name, it.Status, codes, w.status, w.code)
		}
	}
	if !plan.Blocked || plan.Counts[StatusBlocked] != 9 || plan.Counts[StatusNew] != 3 || plan.Counts[StatusUpdate] != 3 {
		t.Errorf("blocked %v counts %v", plan.Blocked, plan.Counts)
	}

	// changes: creates and updates in dependency order, references resolved to new or stored IDs
	b := ch.Batch
	if len(b.Networks) != 1 || b.Networks[0].Name != "branch" || len(b.Update.Networks) != 0 || len(b.Profiles)+len(b.Update.Profiles) != 0 {
		t.Fatalf("networks %+v update %+v", b.Networks, b.Update.Networks)
	}
	if len(b.AccessLists) != 0 || len(b.Update.AccessLists) != 1 {
		t.Fatalf("access lists %+v update %+v", b.AccessLists, b.Update.AccessLists)
	}
	staff := b.Update.AccessLists[0]
	if staff.ID != idListStaff || staff.Users[0].PasswordHash != src.hashes[idListStaff]["alice"] || staff.Users[0].Password != "" || !b.KeepHashes {
		t.Fatalf("staff %+v keep hashes %v", staff, b.KeepHashes)
	}
	if len(ch.Credentials) != 0 || len(ch.Certificates) != 1 || ch.Certificates[0].Name != "fresh-cert" || ch.Certificates[0].ID == "" {
		t.Fatalf("credentials %+v certificates %+v", ch.Credentials, ch.Certificates)
	}
	if len(b.Hosts) != 1 || len(b.Update.Hosts) != 2 {
		t.Fatalf("hosts %d updates %d", len(b.Hosts), len(b.Update.Hosts))
	}
	fresh := b.Hosts[0]
	if fresh.Name != "fresh" || fresh.ID == "" || fresh.CertificateID != ch.Certificates[0].ID ||
		!reflect.DeepEqual(fresh.Network.NetworkIDs, []string{b.Networks[0].ID, idNetOffice}) || fresh.ProxyProfileIDs == nil || !fresh.Enabled {
		t.Fatalf("fresh %+v", fresh)
	}
	shop, ssh := b.Update.Hosts[0], b.Update.Hosts[1]
	if shop.ID != idHostShop || shop.AccessListID != idListStaff || shop.CertificateID != idCertWild || shop.Proxy.Port != 8081 ||
		shop.Snippet != snippet || shop.Proxy.Locations[0].Snippet != locSnippet {
		t.Fatalf("shop %+v", shop)
	}
	if ssh.ID != idHostSSH || ssh.Stream.Host != "192.0.2.11" {
		t.Fatalf("ssh %+v", ssh)
	}
}

// A stream on a port npme reserves is a blocked item (the dry run keeps the plan), and references with surrounding
// white space resolve like the trimmed names.
func TestPlanReservedPortAndTrim(t *testing.T) {
	cur := fixture(t).current()
	cur.CheckHost = func(h hosts.Host) error {
		if h.Stream != nil && h.Stream.Port == 8443 {
			return &hosts.ValidationError{Field: "stream.port", Reason: "port is reserved by npme"}
		}
		return nil
	}
	everyone := NetworkPolicy{Mode: "everyone"}
	d := Doc{APIVersion: APIVersion, Kind: KindConfig,
		Networks: []Network{{Name: " branch\t", CIDRs: []string{"203.0.113.0/26"}}},
		Hosts: []Host{
			{Name: "tls", Kind: "stream", Stream: &StreamConfig{Port: 8443, Protocol: "tcp", ForwardHost: "192.0.2.20", ForwardPort: 443},
				Network: everyone},
			{Name: "trimmed", Kind: "proxy", Domains: []string{"trim.example.com"},
				Proxy:   &ProxyConfig{Scheme: "http", ForwardHost: "app", ForwardPort: 80},
				Network: NetworkPolicy{Mode: "custom", Networks: []string{"branch ", "\toffice"}}, AccessList: " staff"},
		},
	}
	plan, ch, err := BuildPlan(d, cur)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Item{}
	for _, it := range plan.Items {
		got[it.Kind+"/"+it.Name] = it
	}
	if it := got["host/tls"]; it.Status != StatusBlocked || len(it.Messages) != 1 || it.Messages[0].Code != "port_conflict" {
		t.Errorf("tls: %+v", it)
	}
	if it := got["network/branch"]; it.Status != StatusNew {
		t.Errorf("branch: %+v", it)
	}
	if it := got["host/trimmed"]; it.Status != StatusNew {
		t.Fatalf("trimmed: %+v", it)
	}
	h := ch.Batch.Hosts[0]
	if h.AccessListID != idListStaff || !reflect.DeepEqual(h.Network.NetworkIDs, []string{ch.Batch.Networks[0].ID, idNetOffice}) {
		t.Errorf("trimmed host: %+v", h)
	}
}
