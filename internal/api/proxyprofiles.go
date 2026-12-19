package api

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/adminnet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

type ProxyProfileInputBody struct {
	Name       string   `json:"name" minLength:"1" example:"Cloudflare"`
	Kind       string   `json:"kind" example:"cloudflare" doc:"cloudflare, cloudflare_tunnel, generic or custom"`
	Header     string   `json:"header" example:"CF-Connecting-IP" doc:"CF-Connecting-IP, X-Forwarded-For or X-Real-IP"`
	CIDRs      []string `json:"cidrs" doc:"Trusted proxy addresses. An enabled profile needs at least one."`
	Enabled    bool     `json:"enabled" required:"false"`
	AutoUpdate bool     `json:"auto_update" required:"false" doc:"Cloudflare profiles: refresh the ranges daily"`
}

type proxyProfileBody struct {
	ID string `json:"id"`
	ProxyProfileInputBody
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type proxyProfileChangeOutput struct {
	Status int
	Body   struct {
		ProxyProfile proxyProfileBody `json:"proxy_profile"`
		Diff         string           `json:"diff" doc:"Unified diff of the nginx config; empty if nothing changed"`
		DryRun       bool             `json:"dry_run"`
	}
}

type listProxyProfilesOutput struct {
	Body struct {
		ProxyProfiles []proxyProfileBody `json:"proxy_profiles"`
	}
}

type getProxyProfileOutput struct {
	Body struct {
		ProxyProfile proxyProfileBody `json:"proxy_profile"`
	}
}

type createProxyProfileInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate and render the change without saving it"`
	Body   ProxyProfileInputBody
}

type updateProxyProfileInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate and render the change without saving it"`
	Body   ProxyProfileInputBody
}

func proxyProfileModel(b ProxyProfileInputBody) hosts.ProxyProfile {
	return hosts.ProxyProfile{
		Name: b.Name, Kind: b.Kind, Header: b.Header, CIDRs: slices.Clone(b.CIDRs),
		Enabled: b.Enabled, AutoUpdate: b.AutoUpdate,
	}
}

func proxyProfileResponse(p hosts.ProxyProfile) proxyProfileBody {
	return proxyProfileBody{
		ID: p.ID, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
		ProxyProfileInputBody: ProxyProfileInputBody{
			Name: p.Name, Kind: p.Kind, Header: p.Header, CIDRs: append([]string{}, p.CIDRs...),
			Enabled: p.Enabled, AutoUpdate: p.AutoUpdate,
		},
	}
}

func proxyProfileChange(res proxy.Result[hosts.ProxyProfile]) *proxyProfileChangeOutput {
	out := &proxyProfileChangeOutput{Status: http.StatusOK}
	out.Body.ProxyProfile = proxyProfileResponse(res.Item)
	out.Body.Diff, out.Body.DryRun = res.Diff, res.DryRun
	return out
}

type proxyProfileSuggestionBody struct {
	Address  string    `json:"address" doc:"Address the requests came from (the proxy, for example cloudflared)"`
	Header   string    `json:"header" doc:"CF-Connecting-IP or X-Forwarded-For: the header the requests carried (never its value)"`
	Requests int       `json:"requests" doc:"Such requests in the last 24 hours"`
	LastSeen time.Time `json:"last_seen"`
	Public   bool      `json:"public" doc:"The address is not private, loopback, link-local or CGNAT. Anyone can send forwarding headers from a public address, and a trusted address can set any visitor address, so there is no ready profile: trust it only when it is your own proxy (create the profile by hand)."`
	// The profile the "Trust" button creates.
	Profile *ProxyProfileInputBody `json:"profile,omitempty" doc:"An enabled profile that trusts this address: create it with create-proxy-profile. Only for private, loopback, link-local and CGNAT addresses (public is false)."`
}

// localProxyCIDRs are the ranges a suggestion may offer a ready profile for: adminnet.DefaultCIDRs (loopback, private,
// ULA, IPv6 link-local) plus IPv4 link-local and CGNAT, the scanner's never-block set. cloudflared and local reverse
// proxies live there.
var localProxyCIDRs = func() []netip.Prefix {
	var out []netip.Prefix
	for _, c := range append(slices.Clone(adminnet.DefaultCIDRs), "169.254.0.0/16", "100.64.0.0/10") {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

// proxySuggestionBody turns a hint into a suggestion; only a local address gets the ready profile.
func proxySuggestionBody(s analytics.ProxyHint) proxyProfileSuggestionBody {
	b := proxyProfileSuggestionBody{Address: s.Address.String(), Requests: s.Requests, LastSeen: s.LastSeen, Header: "X-Forwarded-For"}
	if s.Header == analytics.ForwardedCF {
		b.Header = "CF-Connecting-IP"
	}
	a := s.Address.WithZone("").Unmap()
	if !slices.ContainsFunc(localProxyCIDRs, func(p netip.Prefix) bool { return p.Contains(a) }) {
		b.Public = true
		return b
	}
	p := &ProxyProfileInputBody{Kind: "generic", Header: b.Header, Name: "Proxy " + b.Address,
		CIDRs: []string{netip.PrefixFrom(s.Address, s.Address.BitLen()).String()}, Enabled: true}
	if s.Header == analytics.ForwardedCF {
		p.Kind, p.Name = "cloudflare_tunnel", "Cloudflare Tunnel "+b.Address
	}
	b.Profile = p
	return b
}

type proxyProfileSuggestionsOutput struct {
	Body struct {
		Suggestions []proxyProfileSuggestionBody `json:"suggestions"`
	}
}

// proxySuggestions lists the untrusted proxies of d.ProxyHints that no enabled profile trusts by now (a profile that
// was just created trusts the address, while its old requests still count for 24 hours).
func proxySuggestions(ctx context.Context, d Deps) ([]proxyProfileSuggestionBody, error) {
	out := []proxyProfileSuggestionBody{}
	if d.ProxyHints == nil {
		return out, nil
	}
	profiles, err := d.Proxy.ListProxyProfiles(ctx)
	if err != nil {
		return nil, err
	}
	var trusted []netip.Prefix
	for _, p := range profiles {
		if !p.Enabled {
			continue
		}
		for _, c := range p.CIDRs {
			if pfx, err := netip.ParsePrefix(c); err == nil {
				trusted = append(trusted, pfx)
			}
		}
	}
	for _, s := range d.ProxyHints.Suggestions(analytics.HintMinRequests) {
		if slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(s.Address) }) {
			continue
		}
		out = append(out, proxySuggestionBody(s))
	}
	return out, nil
}

func registerProxyProfiles(h huma.API, d Deps) {
	const nf = "proxy_profile_not_found"
	Register(h, huma.Operation{
		OperationID: "list-proxy-profile-suggestions", Method: http.MethodGet, Path: "/api/v1/proxy-profiles/suggestions",
		Summary: "List proxies that no profile trusts", Tags: []string{"proxy-profiles"},
		Description: "Addresses that sent at least 50 requests in the last 24 hours with CF-Connecting-IP or X-Forwarded-For " +
			"while no enabled proxy profile trusts them: npme logs these addresses instead of the visitors. Each entry has " +
			"the profile that would trust it (create it with create-proxy-profile); a public address gets no profile (public " +
			"is true), because anyone can send these headers. npme never trusts an address by itself. " +
			"Counted in memory since the start.",
	}, OpMeta{Scope: authz.ScopeHostsRead}, func(ctx context.Context, _ *struct{}) (*proxyProfileSuggestionsOutput, error) {
		list, err := proxySuggestions(ctx, d)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		out := &proxyProfileSuggestionsOutput{}
		out.Body.Suggestions = list
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-proxy-profiles", Method: http.MethodGet, Path: "/api/v1/proxy-profiles",
		Summary: "List proxy profiles", Tags: []string{"proxy-profiles"},
	}, OpMeta{Scope: authz.ScopeHostsRead}, func(ctx context.Context, _ *struct{}) (*listProxyProfilesOutput, error) {
		all, err := d.Proxy.ListProxyProfiles(ctx)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		out := &listProxyProfilesOutput{}
		out.Body.ProxyProfiles = make([]proxyProfileBody, 0, len(all))
		for _, x := range all {
			out.Body.ProxyProfiles = append(out.Body.ProxyProfiles, proxyProfileResponse(x))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-proxy-profile", Method: http.MethodGet, Path: "/api/v1/proxy-profiles/{id}",
		Summary: "Get a proxy profile", Tags: []string{"proxy-profiles"},
	}, OpMeta{Scope: authz.ScopeHostsRead}, func(ctx context.Context, in *objectIDInput) (*getProxyProfileOutput, error) {
		x, err := d.Proxy.GetProxyProfile(ctx, in.ID)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		out := &getProxyProfileOutput{}
		out.Body.ProxyProfile = proxyProfileResponse(x)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-proxy-profile", Method: http.MethodPost, Path: "/api/v1/proxy-profiles",
		Summary:       "Create a proxy profile",
		Description:   "Needs settings:write: a profile decides which client IPs nginx trusts. Answers 201, or 200 with dry_run=true.",
		Tags:          []string{"proxy-profiles"},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *createProxyProfileInput) (*proxyProfileChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeSettingsWrite, authz.KindAll, "*") {
			return nil, missingScope(authz.ScopeSettingsWrite)
		}
		res, err := d.Proxy.CreateProxyProfile(ctx, actorOf(ctx, in.ip), proxyProfileModel(in.Body), in.DryRun)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		out := proxyProfileChange(res)
		if !in.DryRun {
			out.Status = http.StatusCreated
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-proxy-profile", Method: http.MethodPut, Path: "/api/v1/proxy-profiles/{id}",
		Summary:     "Replace a proxy profile",
		Description: "Needs settings:write. The body replaces the whole profile. The ID in the path wins. Disabling a profile removes real-IP handling from the hosts that use it; their IP rules then see the proxy's address.",
		Tags:        []string{"proxy-profiles"},
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateProxyProfileInput) (*proxyProfileChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeSettingsWrite, authz.KindAll, "*") {
			return nil, missingScope(authz.ScopeSettingsWrite)
		}
		res, err := d.Proxy.UpdateProxyProfile(ctx, actorOf(ctx, in.ip), in.ID, proxyProfileModel(in.Body), in.DryRun)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		return proxyProfileChange(res), nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-proxy-profile", Method: http.MethodDelete, Path: "/api/v1/proxy-profiles/{id}",
		Summary: "Delete a proxy profile", Description: "Needs settings:write.", Tags: []string{"proxy-profiles"},
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *mutateObjectIDInput) (*proxyProfileChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeSettingsWrite, authz.KindAll, "*") {
			return nil, missingScope(authz.ScopeSettingsWrite)
		}
		res, err := d.Proxy.DeleteProxyProfile(ctx, actorOf(ctx, in.ip), in.ID, in.DryRun)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		return proxyProfileChange(res), nil
	})
}
