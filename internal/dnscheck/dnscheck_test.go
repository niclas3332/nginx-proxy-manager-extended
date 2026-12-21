package dnscheck

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/cfapi"
)

// fakeResolver answers from maps; a missing name is NXDOMAIN.
type fakeResolver struct {
	ips map[string][]string // name → addresses (both families)
	ns  map[string][]string
}

func (f fakeResolver) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range f.ips[host] {
		a := netip.MustParseAddr(s)
		if (network == "ip4") == a.Is4() {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}

func (f fakeResolver) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	var out []*net.NS
	for _, h := range f.ns[name] {
		out = append(out, &net.NS{Host: h})
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	return out, nil
}

func TestCheckVerdicts(t *testing.T) {
	r := fakeResolver{
		ips: map[string][]string{
			"here.example.com":    {"192.0.2.10", "2001:db8::99"},
			"proxied.example.net": {"104.16.1.1", "2606:4700::1"},
			"other.example.com":   {"198.51.100.7"},
		},
		ns: map[string][]string{"example.net": {"ana.ns.cloudflare.com.", "bob.ns.cloudflare.com."}, "example.com": {"ns1.example.com."}},
	}
	c := &Checker{Resolver: r}
	got := c.Check(context.Background(), []string{"here.example.com", "proxied.example.net", "other.example.com", "missing.example.com", "not a domain"},
		[]string{"192.0.2.10", "10.0.0.1"})
	want := []string{PointsHere, Proxied, Elsewhere, None, Invalid}
	for i, w := range want {
		if got[i].Verdict != w {
			t.Errorf("%s: verdict %q, want %q (%+v)", got[i].Domain, got[i].Verdict, w, got[i])
		}
	}
	if o := got[0].Other; len(o) != 1 || o[0] != "2001:db8::99" {
		t.Errorf("points_here: other = %v, want the AAAA record that does not point here", o)
	}
	if got[1].Nameservers != "cloudflare" || got[0].Nameservers != "" {
		t.Errorf("nameservers = %q / %q, want cloudflare / empty", got[1].Nameservers, got[0].Nameservers)
	}
	if got[2].Records[0] != "198.51.100.7" {
		t.Errorf("elsewhere records = %v", got[2].Records)
	}

	// no public address of this instance known: records exist, but cannot be compared
	if v := c.Check(context.Background(), []string{"other.example.com"}, []string{"10.0.0.1"})[0].Verdict; v != Resolves {
		t.Errorf("without a public address: verdict %q, want %q", v, Resolves)
	}
}

func TestCheckCloudflareAPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/zones":
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z1","name":"example.net"}]}`))
		case r.URL.Path == "/zones/z1/dns_records" && r.URL.Query().Get("name") == "proxied.example.net":
			_, _ = w.Write([]byte(`{"success":true,"result":[{"type":"A","name":"proxied.example.net","content":"192.0.2.10","proxied":true}]}`))
		case r.URL.Path == "/zones/z1/dns_records" && r.URL.Query().Get("name") == "away.example.net":
			_, _ = w.Write([]byte(`{"success":true,"result":[{"type":"A","name":"away.example.net","content":"198.51.100.20","proxied":true}]}`))
		default:
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
		}
	}))
	defer srv.Close()
	cl, err := cfapi.New(map[string]string{"CF_DNS_API_TOKEN": "tok"}, cfapi.WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	r := fakeResolver{
		ips: map[string][]string{"proxied.example.net": {"104.16.1.1"}, "away.example.net": {"104.16.1.2"}},
		ns:  map[string][]string{"example.net": {"ana.ns.cloudflare.com"}},
	}
	c := &Checker{Resolver: r, Cloudflare: &Cloudflare{Clients: []*cfapi.Client{cl}}}
	got := c.Check(context.Background(), []string{"proxied.example.net", "away.example.net", "gone.example.net"}, []string{"192.0.2.10"})
	if g := got[0]; g.Verdict != PointsHere || g.Source != "cloudflare_api" || !g.CloudflareProxied {
		t.Errorf("proxied origin here: %+v", g)
	}
	if g := got[1]; g.Verdict != Elsewhere || g.Records[0] != "198.51.100.20" || !g.CloudflareProxied {
		t.Errorf("proxied origin elsewhere: %+v", g)
	}
	if g := got[2]; g.Verdict != None || g.Source != "cloudflare_api" {
		t.Errorf("no record: %+v", g)
	}

	// a refused credential keeps the DNS verdict and says why, without the token
	bad, _ := cfapi.New(map[string]string{"CF_DNS_API_TOKEN": "tok"}, cfapi.WithBaseURL("http://127.0.0.1:1"))
	c.Cloudflare = &Cloudflare{Clients: []*cfapi.Client{bad}}
	g := c.Check(context.Background(), []string{"proxied.example.net"}, []string{"192.0.2.10"})[0]
	if g.Verdict != Proxied || g.Source != "dns" || g.CloudflareError == "" || strings.Contains(g.CloudflareError, "tok") {
		t.Errorf("unreachable API: %+v", g)
	}
}

// A delegated sub-zone at Cloudflare (dev.example.com) under a parent elsewhere is found by walking the labels.
func TestCheckSubZone(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/zones" && r.URL.Query().Get("name") == "dev.example.com":
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z2","name":"dev.example.com"}]}`))
		case r.URL.Path == "/zones/z2/dns_records" && r.URL.Query().Get("name") == "app.dev.example.com":
			_, _ = w.Write([]byte(`{"success":true,"result":[{"type":"A","name":"app.dev.example.com","content":"192.0.2.10","proxied":true}]}`))
		default:
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
		}
	}))
	defer srv.Close()
	cl, _ := cfapi.New(map[string]string{"CF_DNS_API_TOKEN": "tok"}, cfapi.WithBaseURL(srv.URL))
	r := fakeResolver{
		ips: map[string][]string{"app.dev.example.com": {"104.16.1.1"}},
		ns:  map[string][]string{"dev.example.com": {"ana.ns.cloudflare.com"}, "example.com": {"ns1.example.org"}},
	}
	c := &Checker{Resolver: r, Cloudflare: &Cloudflare{Clients: []*cfapi.Client{cl}}}
	g := c.Check(context.Background(), []string{"app.dev.example.com"}, []string{"192.0.2.10"})[0]
	if g.Zone != "dev.example.com" || g.Nameservers != "cloudflare" || g.Source != "cloudflare_api" || g.Verdict != PointsHere {
		t.Errorf("sub-zone: %+v", g)
	}
}

// Zone lookups are cached per credential across checks, and one check makes at most MaxCalls Cloudflare calls.
func TestCheckCloudflareCacheAndBudget(t *testing.T) {
	var zoneCalls, recordCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/zones":
			zoneCalls.Add(1)
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z1","name":"example.net"}]}`))
		default:
			recordCalls.Add(1)
			_, _ = w.Write([]byte(`{"success":true,"result":[{"type":"A","name":"a.example.net","content":"192.0.2.10"}]}`))
		}
	}))
	defer srv.Close()
	cl, _ := cfapi.New(map[string]string{"CF_DNS_API_TOKEN": "tok"}, cfapi.WithBaseURL(srv.URL))
	r := fakeResolver{ns: map[string][]string{"example.net": {"ana.ns.cloudflare.com"}}}
	cache := NewZoneCache(nil)
	check := func(domains ...string) []Result {
		c := &Checker{Resolver: r, Cloudflare: &Cloudflare{Clients: []*cfapi.Client{cl}, IDs: []string{"cred1"}, Cache: cache, MaxCalls: 3}}
		return c.Check(context.Background(), domains, []string{"192.0.2.10"})
	}
	if g := check("a.example.net")[0]; g.Source != "cloudflare_api" {
		t.Fatalf("first check: %+v", g)
	}
	if zoneCalls.Load() != 1 {
		t.Fatalf("zone calls = %d, want 1 (the NS zone only, no label walk)", zoneCalls.Load())
	}
	check("a.example.net")
	if zoneCalls.Load() != 1 {
		t.Errorf("zone calls = %d after a second check, want 1 (cached)", zoneCalls.Load())
	}
	recordCalls.Store(0)
	got := check("a.example.net", "b.example.net", "c.example.net", "d.example.net", "e.example.net")
	budget := 0
	for _, g := range got {
		if strings.Contains(g.CloudflareError, "too many Cloudflare lookups") {
			budget++
		}
	}
	if recordCalls.Load() > 3 || budget == 0 {
		t.Errorf("record calls %d, budget errors %d: want at most 3 calls and the rest refused", recordCalls.Load(), budget)
	}
}

// The instance-wide budget is shared by every check; when it is used up the check answers from DNS and says so.
func TestCheckCloudflareInstanceBudget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/zones" {
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z1","name":"example.net"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"result":[{"type":"A","name":"a.example.net","content":"192.0.2.10"}]}`))
	}))
	defer srv.Close()
	cl, _ := cfapi.New(map[string]string{"CF_DNS_API_TOKEN": "tok"}, cfapi.WithBaseURL(srv.URL))
	r := fakeResolver{ips: map[string][]string{"a.example.net": {"104.16.1.1"}}, ns: map[string][]string{"example.net": {"ana.ns.cloudflare.com"}}}
	now := time.Unix(1_000_000, 0)
	budget := NewBudget(2, 5*time.Minute, func() time.Time { return now })
	check := func() (Result, bool) {
		cf := &Cloudflare{Clients: []*cfapi.Client{cl}, Budget: budget}
		g := (&Checker{Resolver: r, Cloudflare: cf}).Check(context.Background(), []string{"a.example.net"}, []string{"192.0.2.10"})[0]
		return g, cf.Paused()
	}
	if g, paused := check(); g.Source != "cloudflare_api" || paused {
		t.Fatalf("within budget: %+v paused=%v", g, paused)
	}
	g, paused := check()
	if g.Source != "dns" || g.Verdict != Proxied || !paused || g.CloudflareError != ErrCFPaused.Error() {
		t.Fatalf("budget used up: %+v paused=%v", g, paused)
	}
	if budget.Available() {
		t.Fatal("budget available while used up")
	}
	now = now.Add(5 * time.Minute)
	if !budget.Available() {
		t.Fatal("budget not back after the window")
	}
}
