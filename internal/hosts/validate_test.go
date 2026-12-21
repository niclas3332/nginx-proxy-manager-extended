package hosts

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func validProxy() *Host {
	return &Host{
		Name:    "web",
		Kind:    KindProxy,
		Domains: []string{"a.example.com"},
		Proxy:   &ProxyConfig{Scheme: "http", Host: "web_app", Port: 8080, Locations: []Location{{Path: "/api"}}},
		Network: NetworkPolicy{Mode: "everyone"},
	}
}

func TestHostValidationRejectsInjection(t *testing.T) {
	tests := []struct {
		name  string
		field string
		mut   func(h *Host)
		check func(h *Host) error
	}{
		{name: "domain semicolon", field: "domains[0]", mut: func(h *Host) { h.Domains = []string{"a.com;"} }},
		{name: "domain newline", field: "domains[0]", mut: func(h *Host) { h.Domains = []string{"a.com\n"} }},
		{name: "domain space", field: "domains[0]", mut: func(h *Host) { h.Domains = []string{"a .com"} }},
		{name: "domain braces", field: "domains[0]", mut: func(h *Host) { h.Domains = []string{"{a}.com"} }},
		{name: "domain dollar", field: "domains[0]", mut: func(h *Host) { h.Domains = []string{"$host.com"} }},
		{name: "second domain", field: "domains[1]", mut: func(h *Host) { h.Domains = []string{"ok.com", "a.com;"} }},
		{name: "forward host semicolon", field: "proxy.forward_host", mut: func(h *Host) { h.Proxy.Host = "x;y" }},
		{name: "forward host quote", field: "proxy.forward_host", mut: func(h *Host) { h.Proxy.Host = `x"y` }},
		{name: "ipv6 zone", field: "proxy.forward_host", mut: func(h *Host) { h.Proxy.Host = "fe80::1%eth0" }},
		{name: "numeric shorthand", field: "proxy.forward_host", mut: func(h *Host) { h.Proxy.Host = "127.1" }},
		{name: "path root", field: "proxy.locations[0].path", mut: func(h *Host) { h.Proxy.Locations[0].Path = "/" }},
		{name: "path duplicate", field: "proxy.locations[1].path", mut: func(h *Host) { h.Proxy.Locations = append(h.Proxy.Locations, Location{Path: "/api"}) }},
		{name: "path acme", field: "proxy.locations[0].path", mut: func(h *Host) { h.Proxy.Locations[0].Path = "/.well-known/acme-challenge/x" }},
		{name: "path space", field: "proxy.locations[0].path", mut: func(h *Host) { h.Proxy.Locations[0].Path = "/a b" }},
		{name: "path semicolon", field: "proxy.locations[0].path", mut: func(h *Host) { h.Proxy.Locations[0].Path = "/a;" }},
		{name: "path brace", field: "proxy.locations[0].path", mut: func(h *Host) { h.Proxy.Locations[0].Path = "/a{" }},
		{name: "network cidr", field: "network.cidrs[0]", mut: func(h *Host) {
			h.Network = NetworkPolicy{Mode: "custom", CIDRs: []string{"10.0.0.0/33"}}
		}},
		{name: "username colon", field: "access_list.users[1].username", check: func(*Host) error {
			a := &AccessList{Name: "x", Satisfy: "all", Users: []BasicUser{{Username: "ok", Password: "p"}, {Username: "a:b", Password: "p"}}}
			return a.Validate()
		}},
		{name: "hash newline", field: "access_list.users[0].password_hash", check: func(*Host) error {
			a := &AccessList{Name: "x", Satisfy: "all", Users: []BasicUser{{Username: "u", PasswordHash: "x\nadmin:$2a$10$abc"}}}
			return a.Validate()
		}},
		{name: "hash colon", field: "access_list.users[0].password_hash", check: func(*Host) error {
			a := &AccessList{Name: "x", Satisfy: "all", Users: []BasicUser{{Username: "u", PasswordHash: "a:b"}}}
			return a.Validate()
		}},
		{name: "hash space", field: "access_list.users[0].password_hash", check: func(*Host) error {
			a := &AccessList{Name: "x", Satisfy: "all", Users: []BasicUser{{Username: "u", PasswordHash: "a b"}}}
			return a.Validate()
		}},
		{name: "password too long", field: "access_list.users[0].password", check: func(*Host) error {
			a := &AccessList{Name: "x", Satisfy: "all", Users: []BasicUser{{Username: "u", Password: strings.Repeat("a", 73)}}}
			return a.Validate()
		}},
		{name: "duplicate username", field: "access_list.users[1].username", check: func(*Host) error {
			a := &AccessList{Name: "x", Satisfy: "all", Users: []BasicUser{{Username: "u", Password: "p"}, {Username: "u", Password: "p"}}}
			return a.Validate()
		}},
		{name: "blank network name", field: "name", check: func(*Host) error {
			return (&Network{Name: "   "}).Validate()
		}},
		{name: "stream deny", field: "network.deny", check: func(*Host) error {
			h := &Host{Name: "s", Kind: KindStream, Stream: &StreamConfig{Port: 2222, Protocol: "tcp", Host: "10.0.0.5", ForwardPort: 22},
				Network: NetworkPolicy{Mode: "everyone", Deny: "x;y"}}
			return h.Normalize()
		}},
		{name: "host id", field: "id", mut: func(h *Host) { h.ID = "a/../b" }},
		{name: "too many domains", field: "domains", mut: func(h *Host) { h.Domains = make([]string, 101) }},
		{name: "username space", field: "access_list.users[0].username", check: func(*Host) error {
			a := &AccessList{Name: "x", Satisfy: "all", Users: []BasicUser{{Username: "a b", Password: "p"}}}
			return a.Validate()
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.check != nil {
				err = tc.check(nil)
			} else {
				h := validProxy()
				tc.mut(h)
				err = h.Normalize()
			}
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
			var ve *ValidationError
			if !errors.As(err, &ve) || ve.Field != tc.field {
				t.Fatalf("err = %v, want field %q", err, tc.field)
			}
		})
	}
}

func TestHostNormalize(t *testing.T) {
	h := validProxy()
	h.Domains = []string{"Bücher.Example.com", "bücher.example.com", "*.example.com", "  A.Example.com  ", "a.example.com"}
	h.Network = NetworkPolicy{Mode: "custom", CIDRs: []string{"10.1.2.3/8", "10.0.0.0/8"}}
	if err := h.Normalize(); err != nil {
		t.Fatal(err)
	}
	want := []string{"*.example.com", "a.example.com", "xn--bcher-kva.example.com"}
	if !slices.Equal(h.Domains, want) {
		t.Fatalf("domains = %v, want %v", h.Domains, want)
	}
	if !slices.Equal(h.Network.CIDRs, []string{"10.0.0.0/8"}) {
		t.Fatalf("cidrs = %v", h.Network.CIDRs)
	}
	if h.Network.Deny != "403" {
		t.Fatalf("deny = %q, want 403", h.Network.Deny)
	}
}

func TestHostKindConfigMustMatch(t *testing.T) {
	redirectSet := validProxy()
	redirectSet.Redirect = &RedirectConfig{Scheme: "auto", Domain: "b.com", Code: 301}
	noProxy := validProxy()
	noProxy.Proxy = nil
	stream := &Host{
		Name: "s", Kind: KindStream, Domains: []string{"a.example.com"},
		Stream:  &StreamConfig{Port: 2222, Protocol: "tcp", Host: "10.0.0.5", ForwardPort: 22},
		Network: NetworkPolicy{Mode: "everyone"},
	}
	for name, h := range map[string]*Host{"redirect set": redirectSet, "no proxy": noProxy, "stream with domains": stream} {
		if err := h.Normalize(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	stream.Domains = nil
	if err := stream.Normalize(); err != nil {
		t.Errorf("valid stream: %v", err)
	}
	if strings.Contains(stream.Network.Deny, "403") {
		t.Errorf("stream deny must stay untouched, got %q", stream.Network.Deny)
	}
}

func TestHostTLSValidate(t *testing.T) {
	tests := []struct {
		name  string
		field string // "" = valid
		mut   func(h *Host)
	}{
		{name: "force https without certificate", field: "tls.force_https", mut: func(h *Host) { h.TLS.ForceHTTPS = true }},
		{name: "hsts without certificate", field: "tls.hsts", mut: func(h *Host) { h.TLS.HSTS = true }},
		{name: "subdomains without hsts", field: "tls.hsts_subdomains", mut: func(h *Host) { h.CertificateID = "c1"; h.TLS.HSTSSubdomains = true }},
		{name: "bad certificate id", field: "certificate_id", mut: func(h *Host) { h.CertificateID = "C;1" }},
		{name: "all options", mut: func(h *Host) {
			h.CertificateID = "c1"
			h.TLS = TLSOptions{ForceHTTPS: true, HTTP2: true, HSTS: true, HSTSSubdomains: true}
		}},
		{name: "tls on stream", field: "tls", mut: func(h *Host) {
			h.Kind, h.Proxy, h.Domains = KindStream, nil, nil
			h.Stream = &StreamConfig{Port: 2222, Protocol: "tcp", Host: "10.0.0.1", ForwardPort: 22}
			h.TLS.HTTP2 = true
		}},
		{name: "certificate on stream", field: "certificate_id", mut: func(h *Host) {
			h.Kind, h.Proxy, h.Domains = KindStream, nil, nil
			h.Stream = &StreamConfig{Port: 2222, Protocol: "tcp", Host: "10.0.0.1", ForwardPort: 22}
			h.CertificateID = "c1"
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := validProxy()
			tc.mut(h)
			err := h.Validate()
			if tc.field == "" {
				if err != nil {
					t.Fatalf("Validate: %v", err)
				}
				return
			}
			var ve *ValidationError
			if !errors.As(err, &ve) || ve.Field != tc.field {
				t.Fatalf("err = %v, want ValidationError on %s", err, tc.field)
			}
		})
	}
}

func TestValidateStatusHost(t *testing.T) {
	h := &Host{Name: "status", Kind: KindStatus, Domains: []string{"status.example.com"}, CertificateID: "c1",
		TLS: TLSOptions{ForceHTTPS: true}, Snippet: "add_header X-Test 1;", Privacy: "anonymous", Network: NetworkPolicy{Mode: "everyone"}}
	if err := h.Normalize(); err != nil {
		t.Fatalf("status host: %v", err)
	}
	h.Proxy = &ProxyConfig{Scheme: "http", Host: "web", Port: 80}
	var ve *ValidationError
	if err := h.Normalize(); !errors.As(err, &ve) || ve.Field != "proxy" {
		t.Fatalf("status host with proxy: err = %v, want ValidationError on proxy", err)
	}
}

func TestValidateSiteHost(t *testing.T) {
	site := func() *Host {
		return &Host{Name: "www", Kind: KindSite, Domains: []string{"www.example.test"},
			Site: &SiteConfig{SiteID: "s1", CacheAssets: true}, Network: NetworkPolicy{Mode: "everyone"}}
	}
	if err := site().Normalize(); err != nil {
		t.Fatalf("site host: %v", err)
	}
	// preview is a site preview host without an explicit network
	preview := func(domains []string) *Host {
		return &Host{Name: "previews", Kind: KindSite, Domains: domains, Site: &SiteConfig{SiteID: "s1", Previews: true}}
	}
	h := preview([]string{"*.preview.example.test"})
	if err := h.Normalize(); err != nil || h.Network.Mode != "local" {
		t.Fatalf("preview host: err = %v, network mode %q; want nil and local", err, h.Network.Mode)
	}
	h = preview([]string{"*.preview.example.test"})
	h.Network.Mode = "everyone"
	if err := h.Normalize(); err != nil || h.Network.Mode != "everyone" {
		t.Fatalf("preview host with network everyone: err = %v, network mode %q; want nil and everyone", err, h.Network.Mode)
	}
	tests := []struct {
		name, field string
		h           func() *Host
	}{
		{"site with proxy", "proxy", func() *Host {
			h := site()
			h.Proxy = &ProxyConfig{Scheme: "http", Host: "web", Port: 80}
			return h
		}},
		{"site without site", "site", func() *Host { h := site(); h.Site = nil; return h }},
		{"deploy endpoint on redirect", "deploy_endpoint", func() *Host {
			return &Host{Name: "r", Kind: KindRedirect, Domains: []string{"r.example.test"}, CertificateID: "c1", DeployEndpoint: true,
				Redirect: &RedirectConfig{Scheme: "auto", Domain: "example.test", Code: 301}, Network: NetworkPolicy{Mode: "everyone"}}
		}},
		{"deploy endpoint without certificate", "deploy_endpoint", func() *Host { h := site(); h.DeployEndpoint = true; return h }},
		{"proxy location is the deploy endpoint", "proxy.locations[0].path", func() *Host {
			h := validProxy()
			h.CertificateID, h.DeployEndpoint = "c1", true
			h.Proxy.Locations[0].Path = "/api/deploy"
			return h
		}},
		{"preview host without wildcard", "domains", func() *Host { return preview([]string{"preview.example.test"}) }},
		{"preview host with two domains", "domains", func() *Host {
			return preview([]string{"*.preview.example.test", "*.other.example.test"})
		}},
		{"preview host with one label after *.", "domains", func() *Host { return preview([]string{"*.test"}) }},
		{"preview host with deploy endpoint", "deploy_endpoint", func() *Host {
			h := preview([]string{"*.preview.example.test"})
			h.CertificateID, h.DeployEndpoint = "c1", true
			return h
		}},
	}
	for _, tc := range tests {
		var ve *ValidationError
		if err := tc.h().Normalize(); !errors.As(err, &ve) || ve.Field != tc.field {
			t.Errorf("%s: err = %v, want ValidationError on %s", tc.name, err, tc.field)
		}
	}
}

func TestValidateAppHost(t *testing.T) {
	app := func() *Host {
		return &Host{Name: "shop", Kind: KindApp, Domains: []string{"shop.example.test"},
			App: &AppConfig{AppID: "a1", Websockets: true}, Network: NetworkPolicy{Mode: "everyone"}}
	}
	if err := app().Normalize(); err != nil {
		t.Fatalf("app host: %v", err)
	}
	h := app()
	h.Proxy = &ProxyConfig{Scheme: "http", Host: "web", Port: 80}
	var ve *ValidationError
	if err := h.Normalize(); !errors.As(err, &ve) || ve.Field != "proxy" {
		t.Errorf("app host with proxy: err = %v, want ValidationError on proxy", err)
	}
	h = app()
	h.CertificateID, h.DeployEndpoint = "c1", true
	if err := h.Normalize(); err != nil {
		t.Errorf("app host with deploy endpoint: %v", err)
	}

	h = app()
	h.Domains, h.App.Previews, h.Network = []string{"*.preview.example.test"}, true, NetworkPolicy{}
	if err := h.Normalize(); err != nil || h.Network.Mode != "local" {
		t.Errorf("app preview host: err = %v, network mode %q; want nil and local", err, h.Network.Mode)
	}
	h = app()
	h.App.Previews = true
	if err := h.Normalize(); !errors.As(err, &ve) || ve.Field != "domains" {
		t.Errorf("app preview host without wildcard: err = %v, want ValidationError on domains", err)
	}
}

func TestValidateSecurityHeaders(t *testing.T) {
	for _, v := range []string{"", "basic", "strict"} {
		h := validProxy()
		h.SecurityHeaders = v
		if err := h.Normalize(); err != nil {
			t.Errorf("proxy %q: %v", v, err)
		}
	}
	redirect := &Host{Name: "r", Kind: KindRedirect, Domains: []string{"r.example.test"}, SecurityHeaders: "basic",
		Redirect: &RedirectConfig{Scheme: "auto", Domain: "example.test", Code: 301}, Network: NetworkPolicy{Mode: "everyone"}}
	bogus := validProxy()
	bogus.SecurityHeaders = "bogus"
	for name, h := range map[string]*Host{"redirect basic": redirect, "bogus": bogus} {
		var ve *ValidationError
		if err := h.Normalize(); !errors.As(err, &ve) || ve.Field != "security_headers" {
			t.Errorf("%s: err = %v, want field security_headers", name, err)
		}
	}

	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, r := context.Background(), testRepo(s)
		h := proxyHost("web", "a.example.com")
		h.SecurityHeaders = "strict"
		if err := r.CreateHost(ctx, s.DB, h); err != nil {
			t.Fatal(err)
		}
		h.SecurityHeaders = "basic"
		if err := r.UpdateHost(ctx, s.DB, h); err != nil {
			t.Fatal(err)
		}
		if got, err := r.GetHost(ctx, s.DB, h.ID); err != nil || got.SecurityHeaders != "basic" {
			t.Fatalf("stored security headers = %q, %v; want basic", got.SecurityHeaders, err)
		}
	})
}

func TestValidateLimits(t *testing.T) {
	site := func() *Host {
		h := validProxy()
		h.Kind, h.Proxy, h.Site = KindSite, nil, &SiteConfig{SiteID: "0190ab12-0000-7000-8000-000000000051"}
		return h
	}
	tests := []struct {
		name  string
		host  func() *Host
		lim   HostLimits
		field string // "" = valid
	}{
		{"default", validProxy, HostLimits{}, ""},
		{"own rate", validProxy, HostLimits{Rate: LimitSetting{Mode: LimitOwn, Value: 10000, Burst: 100000}}, ""},
		{"off and inherit", validProxy, HostLimits{Rate: LimitSetting{Mode: LimitOff}, UpstreamConcurrency: LimitSetting{Mode: LimitInherit}}, ""},
		{"rate 0", validProxy, HostLimits{Rate: LimitSetting{Mode: LimitOwn}}, "limits.rate.value"},
		{"rate too high", validProxy, HostLimits{Rate: LimitSetting{Mode: LimitOwn, Value: 10001}}, "limits.rate.value"},
		{"burst too high", validProxy, HostLimits{Rate: LimitSetting{Mode: LimitOwn, Value: 5, Burst: 100001}}, "limits.rate.burst"},
		{"negative burst", validProxy, HostLimits{Rate: LimitSetting{Mode: LimitOwn, Value: 5, Burst: -1}}, "limits.rate.burst"},
		{"value without own", validProxy, HostLimits{Rate: LimitSetting{Mode: LimitOff, Value: 5}}, "limits.rate"},
		{"burst on inherit", validProxy, HostLimits{Rate: LimitSetting{Burst: 5}}, "limits.rate"},
		{"unknown mode", validProxy, HostLimits{ConnPerAddress: LimitSetting{Mode: "max"}}, "limits.conn_per_address.mode"},
		{"concurrency bounds", validProxy, HostLimits{UpstreamConcurrency: LimitSetting{Mode: LimitOwn, Value: 10001}}, "limits.upstream_concurrency.value"},
		{"concurrency burst", validProxy, HostLimits{UpstreamConcurrency: LimitSetting{Mode: LimitOwn, Value: 5, Burst: 1}}, "limits.upstream_concurrency.burst"},
		{"connections", validProxy, HostLimits{ConnPerAddress: LimitSetting{Mode: LimitOwn, Value: 10000}}, ""},
		{"site rate", site, HostLimits{Rate: LimitSetting{Mode: LimitOwn, Value: 5}}, ""},
		{"site concurrency", site, HostLimits{UpstreamConcurrency: LimitSetting{Mode: LimitOwn, Value: 5}}, "limits.upstream_concurrency"},
		{"site concurrency off", site, HostLimits{UpstreamConcurrency: LimitSetting{Mode: LimitOff}}, "limits.upstream_concurrency"},
		{"redirect", func() *Host {
			h := validProxy()
			h.Kind, h.Proxy, h.Redirect = KindRedirect, nil, &RedirectConfig{Scheme: "https", Domain: "b.example.com", Code: 301}
			return h
		}, HostLimits{Rate: LimitSetting{Mode: LimitOff}}, "limits"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := tt.host()
			h.Limits = tt.lim
			err := h.Validate()
			if tt.field == "" {
				if err != nil {
					t.Fatalf("Validate: %v", err)
				}
				return
			}
			var ve *ValidationError
			if !errors.As(err, &ve) || ve.Field != tt.field {
				t.Fatalf("Validate = %v, want a ValidationError for %s", err, tt.field)
			}
		})
	}
}

func honeypotHost() *Host {
	return &Host{Name: "trap", Kind: KindHoneypot, Domains: []string{"trap.example.com"}, Network: NetworkPolicy{Mode: "everyone"}}
}

// A honeypot host gets its defaults and privacy full; wildcard domains, snippets, access lists and the other features
// of normal hosts are refused (Ruling R16); a domain of the admin host is taken like any other.
func TestValidateHoneypotHost(t *testing.T) {
	h := honeypotHost()
	h.Privacy, h.Network.Mode = "off", ""
	if err := h.Normalize(); err != nil {
		t.Fatal(err)
	}
	if h.Privacy != "full" || h.Honeypot == nil || *h.Honeypot != (HoneypotConfig{Response: HoneypotClose, Ban: HoneypotBanRule}) ||
		h.Network.Mode != "everyone" {
		t.Fatalf("defaults: privacy %q, honeypot %+v, network %q", h.Privacy, h.Honeypot, h.Network.Mode)
	}
	for _, c := range []struct {
		name, field string
		mut         func(h *Host)
	}{
		{"wildcard domain", "domains[0]", func(h *Host) { h.Domains = append(h.Domains, "*.trap.example.com") }},
		{"snippet", "snippet", func(h *Host) { h.Snippet = "return 200;" }},
		{"access list", "access_list_id", func(h *Host) { h.AccessListID = "a1" }},
		{"network", "network.mode", func(h *Host) { h.Network.Mode = "local" }},
		{"force https", "tls.force_https", func(h *Host) { h.CertificateID, h.TLS.ForceHTTPS = "c1", true }},
		{"hsts", "tls.hsts", func(h *Host) { h.CertificateID, h.TLS.HSTS = "c1", true }},
		{"security headers", "security_headers", func(h *Host) { h.SecurityHeaders = SecurityHeadersBasic }},
		{"appsec", "crowdsec_appsec", func(h *Host) { h.CrowdSecAppSec = true }},
		{"deploy endpoint", "deploy_endpoint", func(h *Host) { h.CertificateID, h.DeployEndpoint = "c1", true }},
		{"response", "honeypot.response", func(h *Host) { h.Honeypot = &HoneypotConfig{Response: "teapot"} }},
		{"ban", "honeypot.ban", func(h *Host) { h.Honeypot = &HoneypotConfig{Ban: "never"} }},
		{"config on another kind", "honeypot", func(h *Host) {
			h.Kind, h.Proxy = KindProxy, &ProxyConfig{Scheme: "http", Host: "app", Port: 80}
			h.Honeypot = &HoneypotConfig{}
		}},
	} {
		h := honeypotHost()
		c.mut(h)
		var ve *ValidationError
		if err := h.Normalize(); !errors.As(err, &ve) || ve.Field != c.field {
			t.Errorf("%s: err %v, want field %s", c.name, err, c.field)
		}
	}
	ok := honeypotHost()
	ok.CertificateID, ok.TLS.HTTP2 = "c1", true
	ok.Honeypot = &HoneypotConfig{Response: HoneypotItWorks, Ban: HoneypotBanEver}
	if err := ok.Normalize(); err != nil {
		t.Fatalf("certificate with http2: %v", err)
	}

	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, r := context.Background(), testRepo(s)
		admin := &Host{Name: "admin", Kind: KindAdmin, Domains: []string{"admin.example.com"}, CertificateID: "c1",
			Network: NetworkPolicy{Mode: "everyone"}}
		if err := admin.Normalize(); err != nil {
			t.Fatal(err)
		}
		if err := r.CreateHost(ctx, s.DB, admin); err != nil {
			t.Fatal(err)
		}
		h := honeypotHost()
		h.Domains = []string{"admin.example.com"}
		if err := h.Normalize(); err != nil {
			t.Fatal(err)
		}
		var dt *DomainTakenError
		if err := r.CreateHost(ctx, s.DB, h); !errors.As(err, &dt) || dt.HostID != admin.ID {
			t.Fatalf("honeypot on the admin domain: %v", err)
		}
		h = honeypotHost()
		h.Honeypot = &HoneypotConfig{Response: HoneypotNotFound, Ban: HoneypotBanEver}
		if err := h.Normalize(); err != nil {
			t.Fatal(err)
		}
		if err := r.CreateHost(ctx, s.DB, h); err != nil {
			t.Fatal(err)
		}
		got, err := r.GetHost(ctx, s.DB, h.ID)
		if err != nil || got.Honeypot == nil || *got.Honeypot != *h.Honeypot || got.Privacy != "full" {
			t.Fatalf("stored honeypot %+v privacy %q: %v", got.Honeypot, got.Privacy, err)
		}
	})
}
