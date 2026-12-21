package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

type locationBody struct {
	Path          string `json:"path" example:"/api"`
	ForwardScheme string `json:"scheme,omitempty" doc:"http or https; set together with forward_host and forward_port to override the upstream"`
	ForwardHost   string `json:"forward_host,omitempty"`
	ForwardPort   int    `json:"forward_port,omitempty"`
	Snippet       string `json:"snippet,omitempty" doc:"Raw nginx text for this location. Needs the hosts:snippets scope. Hidden (empty) in responses without hosts:snippets. Without hosts:snippets, send it empty or omit it to keep the stored value; any other value is rejected with 403."`
}

type proxyBody struct {
	Scheme        string         `json:"scheme" example:"http" doc:"http or https"`
	ForwardHost   string         `json:"forward_host" example:"app"`
	ForwardPort   int            `json:"forward_port" example:"8080"`
	Websockets    bool           `json:"websockets" required:"false"`
	BlockExploits bool           `json:"block_exploits" required:"false"`
	Caching       bool           `json:"caching" required:"false"`
	Locations     []locationBody `json:"locations,omitempty"`
}

type redirectBody struct {
	Scheme       string `json:"scheme" example:"auto" doc:"auto, http or https"`
	Domain       string `json:"domain" example:"example.com"`
	Code         int    `json:"code" example:"301" doc:"301, 302, 307 or 308"`
	PreservePath bool   `json:"preserve_path" required:"false"`
}

type streamBody struct {
	Port        int    `json:"port" example:"2222"`
	Protocol    string `json:"protocol" example:"tcp" doc:"tcp, udp or both"`
	ForwardHost string `json:"forward_host"`
	ForwardPort int    `json:"forward_port"`
}

type networkBody struct {
	Mode       string   `json:"mode" example:"everyone" doc:"everyone, local, vpn or custom. Empty on a preview host (site.previews or app.previews): local."`
	NetworkIDs []string `json:"network_ids,omitempty"`
	CIDRs      []string `json:"cidrs,omitempty"`
	Deny       string   `json:"deny,omitempty" example:"403" doc:"403, 404 or close; default 403"`
}

// hostSiteBody is the static site a host of kind site serves.
type hostSiteBody struct {
	SiteID      string `json:"site_id" doc:"ID of the static site (create-site)"`
	SPA         bool   `json:"spa" required:"false" doc:"Single-page app: unknown paths show index.html"`
	CacheAssets *bool  `json:"cache_assets,omitempty" doc:"Default true. Let browsers cache hashed assets (for example /assets/index-BXk2a9Zq.js) for a year; everything else is revalidated."`
	Previews    bool   `json:"previews" required:"false" doc:"Serve the site's preview versions instead of the live one: https://<slug>.<preview domain>/ shows the preview <slug>. Needs exactly one wildcard domain *.<preview domain> with at least two labels after *. (for example *.preview.example.com), no deploy_endpoint; network mode empty means local."`
}

// hostAppBody is the app a host of kind app serves.
type hostAppBody struct {
	AppID      string `json:"app_id" doc:"ID of the app (create-app)"`
	Websockets *bool  `json:"websockets,omitempty" doc:"Default true. Pass WebSocket upgrades to the app (Node.js)."`
	Previews   bool   `json:"previews" required:"false" doc:"Serve the app's preview instances instead of the production one: https://<slug>.<preview domain>/ reaches the preview <slug>. Needs exactly one wildcard domain *.<preview domain> with at least two labels after *. (for example *.preview.example.com), no deploy_endpoint; network mode empty means local."`
}

// hostHoneypotBody is the answer and the ban of a host of kind honeypot.
type hostHoneypotBody struct {
	Response string `json:"response,omitempty" enum:"close,not_found,it_works,site" doc:"close (default): nginx closes the connection without an answer; not_found: 404; it_works: 200 with a tiny \"It works!\" page; site: the static site site_id with status (every path answers the site's file of that path, else its index.html)"`
	Ban      string `json:"ban,omitempty" enum:"scanner,forever" doc:"scanner (default): the block duration of the scanner blocker with its escalation; forever: until unblocked"`
	Status   int    `json:"status,omitempty" minimum:"0" maximum:"599" doc:"Response site only: 200 (default) or 400-599 (not 444, 499)"`
	SiteID   string `json:"site_id,omitempty" doc:"Response site only: ID of the static site (create-site)"`
}

type tlsBody struct {
	ForceHTTPS     bool `json:"force_https" required:"false" doc:"Redirect HTTP to HTTPS. Needs certificate_id."`
	HTTP2          bool `json:"http2" required:"false" doc:"Serve HTTP/2, and HTTP/3 when nginx has the HTTP/3 module (QUIC on the UDP side of the HTTPS port, advertised with Alt-Svc; clients that cannot reach the UDP port keep using HTTP/2). Needs certificate_id to take effect."`
	HSTS           bool `json:"hsts" required:"false" doc:"Send Strict-Transport-Security (two years). Needs certificate_id."`
	HSTSSubdomains bool `json:"hsts_subdomains" required:"false" doc:"Add includeSubDomains to HSTS. Needs hsts."`
}

// hostLimitBody is one DoS limit of a host.
type hostLimitBody struct {
	Mode  string `json:"mode,omitempty" enum:"inherit,off,own" doc:"inherit (default): the global default of the rule request_rate (get-scanner-rules); off: no limit; own: value (and burst)"`
	Value int    `json:"value,omitempty" minimum:"0" maximum:"10000" doc:"Only with mode own: requests per second (rate) or connections (upstream_concurrency, conn_per_address), 1..10000"`
	Burst int    `json:"burst,omitempty" minimum:"0" maximum:"100000" doc:"Only with mode own of the rate: requests above the rate an address may send at once (0..100000)"`
}

// hostLimitsBody are the DoS limits of a host (proxy, site and app hosts).
type hostLimitsBody struct {
	Rate                *hostLimitBody `json:"rate,omitempty" doc:"Requests per second per address on this host (nginx answers 429 with Retry-After: 1 above the rate plus the burst). Omitted: inherit."`
	UpstreamConcurrency *hostLimitBody `json:"upstream_concurrency,omitempty" doc:"Concurrent requests to the upstream of this host (proxy and app hosts; nginx answers 503 above it; not ACME, deploy and git webhook requests). Omitted: inherit."`
	ConnPerAddress      *hostLimitBody `json:"conn_per_address,omitempty" doc:"Concurrent connections per address on this host (nginx answers 503 above it). Omitted: inherit."`
}

// HostFields are the fields of a host that a client can write.
type HostFields struct {
	Name         string            `json:"name" minLength:"1" example:"Shop"`
	Kind         string            `json:"kind" example:"proxy" doc:"proxy, redirect, stream, dead, admin, status, site, app or honeypot. A status host serves a public status page (choose its monitors with create-status-page). A site host serves the live version of a static site (site.site_id; create the site with create-site). An app host serves a Node.js or PHP app (app.app_id; create the app with create-app); nginx sends requests to it only while it is healthy, else 503. A honeypot host is a trap that is never linked: any request to it (except ACME challenges) bans the address at once on every fleet instance (scanner rule honeypot); it answers with honeypot.response, gets a certificate like other hosts (HTTP-only without), and refuses wildcard domains, snippets, access lists, a network other than everyone, force_https, hsts, security headers, AppSec and a deploy endpoint; its privacy is always full. An admin host serves the admin API through nginx: at most one, needs certificate_id, ignores tls (always HTTPS with HTTP/2 and HSTS), and needs the settings:write scope to create, change, delete, enable or disable. While port 8081 is limited to loopback, a change that leaves no working admin host (deleted, disabled, other kind, certificate not valid) answers 409 admin_host_required."`
	Domains      []string          `json:"domains,omitempty" doc:"Not allowed for stream hosts"`
	Proxy        *proxyBody        `json:"proxy,omitempty" doc:"Set if and only if kind is proxy"`
	Redirect     *redirectBody     `json:"redirect,omitempty" doc:"Set if and only if kind is redirect"`
	Site         *hostSiteBody     `json:"site,omitempty" doc:"Set if and only if kind is site"`
	App          *hostAppBody      `json:"app,omitempty" doc:"Set if and only if kind is app"`
	Honeypot     *hostHoneypotBody `json:"honeypot,omitempty" doc:"Kind honeypot only. Omitted (also on update): response close, ban scanner"`
	Stream       *streamBody       `json:"stream,omitempty" doc:"Set if and only if kind is stream. May not forward to the HTTP, HTTPS or admin port of this machine. While an admin host exists, creating, changing or enabling a stream host needs the settings:write scope."`
	Snippet      string            `json:"snippet,omitempty" doc:"Raw nginx text inside the server block. Needs the hosts:snippets scope. Hidden (empty) in responses without hosts:snippets. Without hosts:snippets, send it empty or omit it to keep the stored value; any other value is rejected with 403."`
	AccessListID string            `json:"access_list_id,omitempty"`
	// CertificateID: HTTPS is rendered once the certificate has been issued; until then the host is HTTP-only.
	CertificateID string      `json:"certificate_id,omitempty" doc:"Certificate for HTTPS. Not allowed for stream hosts, required for admin hosts. The host is HTTP-only until the certificate has been issued (an admin host answers 503 until then)."`
	TLS           tlsBody     `json:"tls,omitempty" doc:"Not allowed for stream hosts"`
	Network       networkBody `json:"network"`
	// ProxyProfileIDs: omitted or null means all enabled profiles; an empty list means none.
	ProxyProfileIDs []string        `json:"proxy_profile_ids,omitempty" nullable:"true" doc:"Omitted or null: all enabled proxy profiles. Empty list: none."`
	Privacy         string          `json:"privacy,omitempty" doc:"Analytics privacy level: \"\" (use the global setting), full, anonymize_after, anonymous, no_ip or off. Stream hosts: only \"\". Honeypot hosts: ignored, always full."`
	SecurityHeaders string          `json:"security_headers,omitempty" enum:"none,basic,strict" doc:"Security headers nginx adds to every response (replacing the upstream's own). none (default); basic: X-Content-Type-Options nosniff, X-Frame-Options SAMEORIGIN, Referrer-Policy strict-origin-when-cross-origin; strict: X-Content-Type-Options nosniff, X-Frame-Options DENY, Referrer-Policy no-referrer, Permissions-Policy (camera, microphone, geolocation, payment, usb off), Cross-Origin-Opener-Policy same-origin, X-Permitted-Cross-Domain-Policies none. No Content-Security-Policy (add one with a snippet). Kinds proxy, site and app. Update: omitted means none."`
	DeployEndpoint  bool            `json:"deploy_endpoint" required:"false" doc:"Accept deploys at https://<domain>/api/deploy (POST, Bearer token with sites:deploy or apps:deploy, HTTPS only) and git webhooks at https://<domain>/api/hooks/git/<webhook id> (POST, HTTPS only). Kinds proxy, site, app and dead; needs certificate_id; not allowed on a preview host."`
	CrowdSecAppSec  bool            `json:"crowdsec_appsec,omitempty" doc:"Check every request with the CrowdSec AppSec component first (method, URI and headers; never the body): AppSec rejects → 403; AppSec unreachable, an error or no answer within 500 ms → allowed (fail open). The AppSec URL is set in the CrowdSec settings. Kinds proxy, site and app; not with an access list that is satisfied by any rule (satisfy any). Update: omitted means off."`
	BlockResponse   *responseBody   `json:"block_response,omitempty" doc:"The answer to a blocked address on this host (kinds proxy, redirect, dead, status, site, app): kind inherit (default) uses the instance's answer (get-block-responses). Update: omitted means inherit."`
	LimitResponse   *responseBody   `json:"limit_response,omitempty" doc:"The answer to a request the DoS limits of this host refused (kinds proxy, site, app): kind inherit (default) uses the instance's answer (get-block-responses). Update: omitted means inherit."`
	Limits          *hostLimitsBody `json:"limits,omitempty" doc:"DoS limits of the host (kinds proxy, site and app; upstream_concurrency not on site hosts): each one inherits the global default of the scanner rule request_rate, is off, or has an own value. Addresses that are never blocked (loopback, trusted proxies, allow list, fleet, private while never_block_private) are never limited. More than 16 different request rates in the whole config → 422 invalid_input. Update: omitted means inherit."`
}

// hostInputBody is the body of create and update. ID and timestamps are not writable.
type hostInputBody struct {
	HostFields
	Enabled *bool        `json:"enabled,omitempty" doc:"Create: default true. Update: default is the stored value."`
	DNS     *hostDNSBody `json:"dns,omitempty" doc:"Keep the DNS records of the host's domains after the save (DNS management). Omitted: no DNS change. Not stored with the host: send it with every save that should sync."`
}

type hostBody struct {
	ID string `json:"id"`
	HostFields
	ProxyProfileIDs []string  `json:"proxy_profile_ids" nullable:"true" doc:"null means all enabled proxy profiles"`
	Enabled         bool      `json:"enabled"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type hostChangeBody struct {
	Host     hostBody            `json:"host"`
	Diff     string              `json:"diff" doc:"Unified diff of the nginx config; empty if nothing changed"`
	DryRun   bool                `json:"dry_run"`
	Warnings []hostWarningBody   `json:"warnings,omitempty" doc:"Problems that do not stop the save or delete"`
	DNS      []dnsHostChangeBody `json:"dns,omitempty" doc:"DNS record changes of the host (dns.manage on create/update, delete_dns_records on delete); with dry_run the planned ones"`
}

type hostWarningBody struct {
	Code    string `json:"code" example:"certificate_mismatch" doc:"certificate_mismatch: the certificate does not cover every domain of the host; dns_failed: the host is saved (or deleted), but its DNS records were not (all) changed; dns_zone_unmanaged: no DNS credential used for DNS management on this instance reaches the zone of a domain (the message names the fix); dns_records_kept: records of domains the host no longer has stay (deleting needs certs:delete); dns_records_left: the host was deleted, its DNS records stay"`
	Message string `json:"message"`
}

type hostChangeOutput struct {
	Status int
	Body   hostChangeBody
}

type listHostsOutput struct {
	Body struct {
		Hosts []hostBody `json:"hosts"`
	}
}

type getHostOutput struct {
	Body struct {
		Host hostBody `json:"host"`
	}
}

type hostIDInput struct {
	ID string `path:"id" doc:"Host ID"`
}

type mutateHostIDInput struct {
	clientInfo
	ID     string `path:"id" doc:"Host ID"`
	DryRun bool   `query:"dry_run" doc:"Validate and render the change without saving it"`
}

type deleteHostInput struct {
	clientInfo
	ID               string `path:"id" doc:"Host ID"`
	DryRun           bool   `query:"dry_run" doc:"Validate and render the change without saving it"`
	DeleteDNSRecords bool   `query:"delete_dns_records" doc:"Also delete the DNS records this installation keeps for this host (comment npme:<installation id>:<host id>, or a legacy npme:local:<host id>) in the zones of this instance's DNS credentials used for DNS management; other records stay. Needs certs:delete on all resources. Default false"`
}

type createHostInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate and render the change without saving it"`
	Body   hostInputBody
}

type updateHostInput struct {
	clientInfo
	ID     string `path:"id" doc:"Host ID"`
	DryRun bool   `query:"dry_run" doc:"Validate and render the change without saving it"`
	Body   hostInputBody
}

func hostModel(b hostInputBody, enabled bool) hosts.Host {
	h := hosts.Host{
		Name: b.Name, Kind: hosts.Kind(b.Kind), Enabled: enabled, Domains: slices.Clone(b.Domains),
		Snippet: b.Snippet, AccessListID: b.AccessListID, CertificateID: b.CertificateID,
		TLS: hosts.TLSOptions{ForceHTTPS: b.TLS.ForceHTTPS, HTTP2: b.TLS.HTTP2, HSTS: b.TLS.HSTS, HSTSSubdomains: b.TLS.HSTSSubdomains},
		Network: hosts.NetworkPolicy{
			Mode: b.Network.Mode, NetworkIDs: slices.Clone(b.Network.NetworkIDs),
			CIDRs: slices.Clone(b.Network.CIDRs), Deny: b.Network.Deny,
		},
		ProxyProfileIDs: slices.Clone(b.ProxyProfileIDs),
		Privacy:         b.Privacy,
		SecurityHeaders: securityHeadersModel(b.SecurityHeaders),
		DeployEndpoint:  b.DeployEndpoint,
		CrowdSecAppSec:  b.CrowdSecAppSec,
		Limits:          hostLimitsModel(b.Limits),
		BlockResponse:   responseModel(b.BlockResponse),
		LimitResponse:   responseModel(b.LimitResponse),
	}
	if st := b.Site; st != nil {
		h.Site = &hosts.SiteConfig{SiteID: st.SiteID, SPA: st.SPA, CacheAssets: st.CacheAssets == nil || *st.CacheAssets, Previews: st.Previews}
	}
	if a := b.App; a != nil {
		h.App = &hosts.AppConfig{AppID: a.AppID, Websockets: a.Websockets == nil || *a.Websockets, Previews: a.Previews}
	}
	if hp := b.Honeypot; hp != nil {
		h.Honeypot = &hosts.HoneypotConfig{Response: hp.Response, Ban: hp.Ban, Status: hp.Status, SiteID: hp.SiteID}
	} else if h.Kind == hosts.KindHoneypot {
		h.Honeypot = &hosts.HoneypotConfig{} // the defaults (Normalize)
	}
	if p := b.Proxy; p != nil {
		h.Proxy = &hosts.ProxyConfig{
			Scheme: p.Scheme, Host: p.ForwardHost, Port: p.ForwardPort,
			Websockets: p.Websockets, BlockExploits: p.BlockExploits, Caching: p.Caching,
		}
		for _, l := range p.Locations {
			h.Proxy.Locations = append(h.Proxy.Locations, hosts.Location{
				Path: l.Path, Scheme: l.ForwardScheme, Host: l.ForwardHost, Port: l.ForwardPort, Snippet: l.Snippet,
			})
		}
	}
	if r := b.Redirect; r != nil {
		h.Redirect = &hosts.RedirectConfig{Scheme: r.Scheme, Domain: r.Domain, Code: r.Code, PreservePath: r.PreservePath}
	}
	if s := b.Stream; s != nil {
		h.Stream = &hosts.StreamConfig{Port: s.Port, Protocol: s.Protocol, Host: s.ForwardHost, ForwardPort: s.ForwardPort}
	}
	return h
}

// hostLimitsModel maps the REST limits to the stored ones: omitted or inherit is "".
func hostLimitsModel(b *hostLimitsBody) hosts.HostLimits {
	if b == nil {
		return hosts.HostLimits{}
	}
	one := func(l *hostLimitBody) hosts.LimitSetting {
		if l == nil {
			return hosts.LimitSetting{}
		}
		s := hosts.LimitSetting{Mode: l.Mode, Value: l.Value, Burst: l.Burst}
		if s.Mode == hosts.LimitInherit {
			s.Mode = ""
		}
		return s
	}
	return hosts.HostLimits{Rate: one(b.Rate), UpstreamConcurrency: one(b.UpstreamConcurrency), ConnPerAddress: one(b.ConnPerAddress)}
}

// hostLimitsResponse returns the limits of a proxy, site or app host with every mode named (nil for other kinds);
// a site host has no upstream_concurrency.
func hostLimitsResponse(h hosts.Host) *hostLimitsBody {
	if h.Kind != hosts.KindProxy && h.Kind != hosts.KindSite && h.Kind != hosts.KindApp {
		return nil
	}
	one := func(s hosts.LimitSetting) *hostLimitBody {
		b := &hostLimitBody{Mode: s.Mode, Value: s.Value, Burst: s.Burst}
		if s.IsInherit() {
			b.Mode = hosts.LimitInherit
		}
		return b
	}
	b := &hostLimitsBody{Rate: one(h.Limits.Rate), ConnPerAddress: one(h.Limits.ConnPerAddress)}
	if h.Kind != hosts.KindSite {
		b.UpstreamConcurrency = one(h.Limits.UpstreamConcurrency)
	}
	return b
}

// securityHeadersModel maps the REST preset to the stored one: none (or omitted) is "".
func securityHeadersModel(v string) string {
	if v == "none" {
		return ""
	}
	return v
}

// securityHeadersBody maps the stored preset to the REST one: "" is none.
func securityHeadersBody(v string) string {
	if v == "" {
		return "none"
	}
	return v
}

// hostResponse builds the response body. Snippets are hidden (empty) when p lacks hosts:snippets on the host.
func hostResponse(p authz.Principal, h hosts.Host) hostBody {
	if !p.Can(authz.ScopeHostsSnippets, authz.KindHost, h.ID) {
		h.Snippet = ""
		if h.Proxy != nil {
			px := *h.Proxy
			px.Locations = slices.Clone(px.Locations)
			for i := range px.Locations {
				px.Locations[i].Snippet = ""
			}
			h.Proxy = &px
		}
	}
	b := hostBody{
		ID: h.ID, Enabled: h.Enabled, CreatedAt: h.CreatedAt, UpdatedAt: h.UpdatedAt,
		ProxyProfileIDs: h.ProxyProfileIDs,
		HostFields: HostFields{
			Name: h.Name, Kind: string(h.Kind), Domains: append([]string{}, h.Domains...),
			Snippet: h.Snippet, AccessListID: h.AccessListID, CertificateID: h.CertificateID,
			TLS: tlsBody{ForceHTTPS: h.TLS.ForceHTTPS, HTTP2: h.TLS.HTTP2, HSTS: h.TLS.HSTS, HSTSSubdomains: h.TLS.HSTSSubdomains},
			Network: networkBody{
				Mode: h.Network.Mode, NetworkIDs: h.Network.NetworkIDs, CIDRs: h.Network.CIDRs, Deny: h.Network.Deny,
			},
			Privacy:         h.Privacy,
			SecurityHeaders: securityHeadersBody(h.SecurityHeaders),
			DeployEndpoint:  h.DeployEndpoint,
			CrowdSecAppSec:  h.CrowdSecAppSec,
			Limits:          hostLimitsResponse(h),
			BlockResponse:   hostResponseOut(h.BlockResponse, h.Kind, hosts.BlockResponseKinds),
			LimitResponse:   hostResponseOut(h.LimitResponse, h.Kind, hosts.LimitResponseKinds),
		},
	}
	if st := h.Site; st != nil {
		b.Site = &hostSiteBody{SiteID: st.SiteID, SPA: st.SPA, CacheAssets: new(st.CacheAssets), Previews: st.Previews}
	}
	if a := h.App; a != nil {
		b.App = &hostAppBody{AppID: a.AppID, Websockets: new(a.Websockets), Previews: a.Previews}
	}
	if hp := h.Honeypot; hp != nil {
		b.Honeypot = &hostHoneypotBody{Response: hp.Response, Ban: hp.Ban, Status: hp.Status, SiteID: hp.SiteID}
	}
	if p := h.Proxy; p != nil {
		b.Proxy = &proxyBody{
			Scheme: p.Scheme, ForwardHost: p.Host, ForwardPort: p.Port,
			Websockets: p.Websockets, BlockExploits: p.BlockExploits, Caching: p.Caching,
		}
		for _, l := range p.Locations {
			b.Proxy.Locations = append(b.Proxy.Locations, locationBody{
				Path: l.Path, ForwardScheme: l.Scheme, ForwardHost: l.Host, ForwardPort: l.Port, Snippet: l.Snippet,
			})
		}
	}
	if r := h.Redirect; r != nil {
		b.Redirect = &redirectBody{Scheme: r.Scheme, Domain: r.Domain, Code: r.Code, PreservePath: r.PreservePath}
	}
	if s := h.Stream; s != nil {
		b.Stream = &streamBody{Port: s.Port, Protocol: s.Protocol, ForwardHost: s.Host, ForwardPort: s.ForwardPort}
	}
	return b
}

// snippetSet is the sorted list of non-empty snippets of a host: the server snippet and every location snippet with its path.
func snippetSet(h hosts.Host) []string {
	var out []string
	if h.Snippet != "" {
		out = append(out, "server\x00"+string(h.Kind)+"\x00"+h.Snippet)
	}
	if h.Proxy != nil {
		for _, l := range h.Proxy.Locations {
			if l.Snippet != "" {
				out = append(out, "location\x00"+l.Path+"\x00"+l.Snippet)
			}
		}
	}
	slices.Sort(out)
	return out
}

// snippetFields names the snippet fields that differ between before and after ("snippet" for the server snippet,
// "locations.snippet" for any location snippet); never the text.
func snippetFields(before, after hosts.Host) []string {
	var out []string
	if before.Snippet != after.Snippet {
		out = append(out, "snippet")
	}
	loc := func(h hosts.Host) []string {
		s := snippetSet(h)
		return slices.DeleteFunc(s, func(v string) bool { return strings.HasPrefix(v, "server\x00") })
	}
	if !slices.Equal(loc(before), loc(after)) {
		out = append(out, "locations.snippet")
	}
	return out
}

// auditSnippetDryRun records host.snippet_dry_run for a dry run whose request changes snippets: nginx -t ran with
// them. The entry names the fields only. A failure is only logged.
func auditSnippetDryRun(ctx context.Context, d Deps, ip, hostID string, fields []string) {
	if len(fields) == 0 || d.Audit == nil {
		return
	}
	p, _ := authz.FromContext(ctx)
	if err := d.Audit.Record(context.WithoutCancel(ctx), p, ip, "host.snippet_dry_run", "host", hostID,
		map[string]any{"fields": fields}); err != nil {
		d.Log.Error("writing audit entry failed", "action", "host.snippet_dry_run", "target", hostID, "error", err)
	}
}

// keepSnippets fills empty snippets of model from stored: the host snippet, and the snippet of the stored
// location with the same path. A caller without hosts:snippets cannot see them, so empty means "unchanged".
func keepSnippets(model *hosts.Host, stored hosts.Host) {
	if model.Snippet == "" {
		model.Snippet = stored.Snippet
	}
	if model.Proxy == nil || stored.Proxy == nil {
		return
	}
	for i := range model.Proxy.Locations {
		l := &model.Proxy.Locations[i]
		if l.Snippet != "" {
			continue
		}
		for _, sl := range stored.Proxy.Locations {
			if sl.Path == l.Path {
				l.Snippet = sl.Snippet
				break
			}
		}
	}
}

func missingScope(scope authz.Scope) error {
	return Err(http.StatusForbidden, "missing_scope",
		fmt.Sprintf("Missing scope %q.", scope),
		fmt.Sprintf("Ask for a token with the %q scope on the needed resources.", scope))
}

// adminScope returns a missing_scope error when one of kinds is admin and p lacks settings:write.
func adminScope(p authz.Principal, kinds ...hosts.Kind) error {
	if slices.Contains(kinds, hosts.KindAdmin) && !p.Can(authz.ScopeSettingsWrite, authz.KindAll, "*") {
		return missingScope(authz.ScopeSettingsWrite)
	}
	return nil
}

// adminRefScope is adminScope for an access list or network: changing or deleting one that the admin host
// references also needs settings:write, because it loosens the admin host's protection.
func adminRefScope(ctx context.Context, d Deps, p authz.Principal, refs func(hosts.Host) bool) error {
	if p.Can(authz.ScopeSettingsWrite, authz.KindAll, "*") {
		return nil
	}
	all, err := d.Proxy.ListHosts(ctx)
	if err != nil {
		return proxyError(ctx, d.Log, err, "host_not_found")
	}
	for _, h := range all {
		if h.Kind == hosts.KindAdmin && refs(h) {
			return missingScope(authz.ScopeSettingsWrite)
		}
	}
	return nil
}

// streamScope: while an admin host exists, creating, changing or enabling a stream host (one of kinds is stream)
// also needs settings:write. A stream can relay to the published HTTP or HTTPS port (for example through the
// Docker host's address, which npme cannot detect as local); the admin host would then see the relay as the
// client, which bypasses its network policy.
func streamScope(ctx context.Context, d Deps, p authz.Principal, kinds ...hosts.Kind) error {
	if !slices.Contains(kinds, hosts.KindStream) {
		return nil
	}
	return adminRefScope(ctx, d, p, func(hosts.Host) bool { return true })
}

func actorOf(ctx context.Context, ip string) proxy.Actor {
	p, _ := authz.FromContext(ctx)
	return proxy.Actor{Principal: p, IP: ip, HideSnippets: !p.Can(authz.ScopeHostsSnippets, authz.KindHost, "*")}
}

// proxyError maps an error of the proxy service to an API problem. notFoundCode is the code for hosts.ErrNotFound
// (for example "host_not_found"). Unknown errors are logged and become a 500.
func proxyError(ctx context.Context, log *slog.Logger, err error, notFoundCode string) error {
	var testErr *nginx.TestError
	var domainTaken *hosts.DomainTakenError
	var portTaken *hosts.PortTakenError
	var portUnavailable *proxy.PortUnavailableError
	if p, ok := shareInUseProblem(err); ok {
		return p
	}
	switch {
	case errors.Is(err, fleetapply.ErrManaged):
		return fleetManagedProblem()
	case errors.As(err, &testErr):
		return nginxConfigInvalid(ctx, testErr.Output,
			"nginx rejected the new configuration. Check custom snippets and upstream names. The previous configuration is still active.")
	case errors.As(err, &portUnavailable):
		return Err(http.StatusUnprocessableEntity, "port_unavailable", err.Error(),
			"Another process uses this port or npme may not open it. Choose a different port.")
	case errors.Is(err, nginx.ErrStreamUnsupported):
		return Err(http.StatusUnprocessableEntity, "stream_unsupported", err.Error(),
			"This nginx build has no stream module. Disable the stream host or use an nginx with the stream module.")
	case errors.Is(err, nginx.ErrProfilesConflict):
		return Err(http.StatusUnprocessableEntity, "proxy_profiles_conflict", err.Error(),
			"Choose proxy profiles for this host that do not mix X-Real-IP with another header.")
	case errors.Is(err, hosts.ErrInvalid):
		return Err(http.StatusUnprocessableEntity, "invalid_input", err.Error(),
			"Fix the field named in the detail and send the request again.")
	case errors.As(err, &domainTaken):
		return Err(http.StatusConflict, "domain_taken", err.Error(),
			"Remove the domain from the other host first, or use a different domain.")
	case errors.Is(err, hosts.ErrAdminHostExists):
		return Err(http.StatusConflict, "admin_host_exists", err.Error(),
			"There can be only one admin host. Change or delete the existing one.")
	case errors.As(err, &portTaken):
		return Err(http.StatusConflict, "port_taken", err.Error(),
			"Use a different port or protocol, or change the other stream host first.")
	case errors.Is(err, hosts.ErrInUse):
		return Err(http.StatusConflict, "in_use", err.Error(),
			"Remove it from the hosts that use it first.")
	case errors.Is(err, hosts.ErrNameTaken):
		return Err(http.StatusConflict, "name_taken", err.Error(),
			"Use a different name.")
	case errors.Is(err, hosts.ErrNotFound):
		return Err(http.StatusNotFound, notFoundCode, "Not found.",
			"List the objects with the matching GET endpoint to find the ID.")
	case errors.Is(err, proxy.ErrActivateFailed):
		return nginxReloadFailed()
	}
	log.Error("proxy service", "error", err)
	return internalError()
}

// fleetManagedProblem is the 409 fleet_managed problem of a change of a copy shared by the fleet controller
// (fleetapply.ErrManaged).
func fleetManagedProblem() error {
	return Err(http.StatusConflict, "fleet_managed", "Shared by the fleet controller.", "Change it on the controller.")
}

// nginxConfigInvalid is the 422 nginx_config_invalid problem. nginx -t output can quote snippet text: callers
// without hosts:snippets get a generic detail instead of output.
func nginxConfigInvalid(ctx context.Context, output, hint string) error {
	if p, _ := authz.FromContext(ctx); !p.Can(authz.ScopeHostsSnippets, authz.KindHost, "*") {
		return Err(http.StatusUnprocessableEntity, "nginx_config_invalid", "nginx rejected the configuration.",
			"The error may come from a custom snippet. Ask someone with the hosts:snippets permission to check it.")
	}
	return Err(http.StatusUnprocessableEntity, "nginx_config_invalid", output, hint)
}

// nginxReloadFailed is the problem for a change that is saved but that nginx did not load.
func nginxReloadFailed() error {
	return Err(http.StatusInternalServerError, "nginx_reload_failed",
		"The change is saved, but nginx did not load it.",
		"The change is saved, but nginx did not load it. Check the nginx logs; the next successful change applies it again.")
}

// hostChange builds the response of a host mutation. The diff is already redacted by the service when needed.
func hostChange(ctx context.Context, res proxy.Result[hosts.Host]) hostChangeBody {
	p, _ := authz.FromContext(ctx)
	return hostChangeBody{Host: hostResponse(p, res.Item), Diff: res.Diff, DryRun: res.DryRun}
}

// hostWarnings returns the warnings of a saved (or dry-run) host: certificate_mismatch when its certificate does not
// cover every domain. A certificate that cannot be read gives no warning.
func hostWarnings(ctx context.Context, d Deps, h hosts.Host) []hostWarningBody {
	if h.CertificateID == "" || len(h.Domains) == 0 || d.Certs == nil {
		return nil
	}
	c, err := d.Certs.GetCertificate(ctx, h.CertificateID)
	if err != nil {
		return nil
	}
	missing := certs.Uncovered(c.Domains, h.Domains)
	if len(missing) == 0 {
		return nil
	}
	return []hostWarningBody{{Code: "certificate_mismatch",
		Message: "The certificate does not cover " + strings.Join(missing, ", ") + ". Browsers show a certificate error for these domains; " +
			"add them to the certificate or pick another one."}}
}

func registerHosts(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "list-hosts",
		Method:      http.MethodGet,
		Path:        "/api/v1/hosts",
		Summary:     "List hosts",
		Description: "API tokens only see hosts they have a hosts:read grant for.",
		Tags:        []string{"hosts"},
	}, OpMeta{Scope: authz.ScopeHostsRead}, func(ctx context.Context, _ *struct{}) (*listHostsOutput, error) {
		p, _ := authz.FromContext(ctx)
		all, err := d.Proxy.ListHosts(ctx)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		out := &listHostsOutput{}
		out.Body.Hosts = make([]hostBody, 0, len(all))
		for _, x := range all {
			if p.Can(authz.ScopeHostsRead, authz.KindHost, x.ID) {
				out.Body.Hosts = append(out.Body.Hosts, hostResponse(p, x))
			}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-host",
		Method:      http.MethodGet,
		Path:        "/api/v1/hosts/{id}",
		Summary:     "Get a host",
		Tags:        []string{"hosts"},
	}, OpMeta{Scope: authz.ScopeHostsRead}, func(ctx context.Context, in *hostIDInput) (*getHostOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeHostsRead, authz.KindHost, in.ID) {
			return nil, missingScope(authz.ScopeHostsRead)
		}
		x, err := d.Proxy.GetHost(ctx, in.ID)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		out := &getHostOutput{}
		out.Body.Host = hostResponse(p, x)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID:   "create-host",
		Method:        http.MethodPost,
		Path:          "/api/v1/hosts",
		Summary:       "Create a host",
		Description:   "Answers 201, or 200 with dry_run=true (nothing is saved). The response has the nginx config diff." + hostDNSAbout,
		Tags:          []string{"hosts"},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: authz.ScopeHostsWrite}, func(ctx context.Context, in *createHostInput) (*hostChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeHostsWrite, authz.KindHost, "*") {
			return nil, missingScope(authz.ScopeHostsWrite)
		}
		enabled := in.Body.Enabled == nil || *in.Body.Enabled
		model := hostModel(in.Body, enabled)
		if err := adminScope(p, model.Kind); err != nil {
			return nil, err
		}
		if err := streamScope(ctx, d, p, model.Kind); err != nil {
			return nil, err
		}
		if len(snippetSet(model)) > 0 && !p.Can(authz.ScopeHostsSnippets, authz.KindHost, "*") {
			return nil, missingScope(authz.ScopeHostsSnippets)
		}
		if err := hostDNSCheck(ctx, d, in.Body.DNS, len(model.Domains)); err != nil {
			return nil, err
		}
		res, err := d.Proxy.CreateHost(ctx, actorOf(ctx, in.ip), model, in.DryRun)
		if in.DryRun {
			auditSnippetDryRun(ctx, d, in.ip, res.Item.ID, snippetFields(hosts.Host{}, model))
		}
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		status := http.StatusCreated
		if in.DryRun {
			status = http.StatusOK
		}
		body := hostChange(ctx, res)
		body.Warnings = hostWarnings(ctx, d, res.Item)
		var warn []hostWarningBody
		body.DNS, warn = hostDNSSync(ctx, d, in.ip, res.Item, in.Body.DNS, in.DryRun)
		body.Warnings = append(body.Warnings, warn...)
		return &hostChangeOutput{Status: status, Body: body}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-host",
		Method:      http.MethodPut,
		Path:        "/api/v1/hosts/{id}",
		Summary:     "Replace a host",
		Description: "The body replaces the whole host. The ID in the path wins; id and timestamps are not writable." + hostDNSAbout,
		Tags:        []string{"hosts"},
	}, OpMeta{Scope: authz.ScopeHostsWrite}, func(ctx context.Context, in *updateHostInput) (*hostChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeHostsWrite, authz.KindHost, in.ID) {
			return nil, missingScope(authz.ScopeHostsWrite)
		}
		stored, err := d.Proxy.GetHost(ctx, in.ID)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		enabled := stored.Enabled
		if in.Body.Enabled != nil {
			enabled = *in.Body.Enabled
		}
		model := hostModel(in.Body, enabled)
		if err := adminScope(p, stored.Kind, model.Kind); err != nil {
			return nil, err
		}
		if stored.Kind == hosts.KindAdmin {
			if err := d.loopbackGuard(ctx, &model); err != nil {
				return nil, err
			}
		}
		if err := streamScope(ctx, d, p, stored.Kind, model.Kind); err != nil {
			return nil, err
		}
		if !p.Can(authz.ScopeHostsSnippets, authz.KindHost, in.ID) {
			keepSnippets(&model, stored)
		}
		if !slices.Equal(snippetSet(stored), snippetSet(model)) && !p.Can(authz.ScopeHostsSnippets, authz.KindHost, in.ID) {
			return nil, missingScope(authz.ScopeHostsSnippets)
		}
		if err := hostDNSCheck(ctx, d, in.Body.DNS, len(model.Domains)); err != nil {
			return nil, err
		}
		res, err := d.Proxy.UpdateHost(ctx, actorOf(ctx, in.ip), in.ID, model, in.DryRun)
		if in.DryRun {
			auditSnippetDryRun(ctx, d, in.ip, in.ID, snippetFields(stored, model))
		}
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		body := hostChange(ctx, res)
		body.Warnings = hostWarnings(ctx, d, res.Item)
		var warn []hostWarningBody
		body.DNS, warn = hostDNSSync(ctx, d, in.ip, res.Item, in.Body.DNS, in.DryRun)
		body.Warnings = append(body.Warnings, warn...)
		return &hostChangeOutput{Status: http.StatusOK, Body: body}, nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-host",
		Method:      http.MethodDelete,
		Path:        "/api/v1/hosts/{id}",
		Summary:     "Delete a host",
		Description: "With delete_dns_records=true npme also deletes the DNS records it created for the host (dry_run: lists them in dns). " +
			"A DNS failure does not undo the delete: the answer has the warning dns_failed. Without delete_dns_records, a caller with " +
			"certs:read on all resources gets the warning dns_records_left when npme keeps DNS records for the host (they keep pointing " +
			"at this instance's address).",
		Tags: []string{"hosts"},
	}, OpMeta{Scope: authz.ScopeHostsDelete}, func(ctx context.Context, in *deleteHostInput) (*hostChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeHostsDelete, authz.KindHost, in.ID) {
			return nil, missingScope(authz.ScopeHostsDelete)
		}
		stored, err := d.Proxy.GetHost(ctx, in.ID)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		if err := adminScope(p, stored.Kind); err != nil {
			return nil, err
		}
		if stored.Kind == hosts.KindAdmin {
			if err := d.loopbackGuard(ctx, nil); err != nil {
				return nil, err
			}
		}
		if in.DeleteDNSRecords {
			if err := requireGlobal(ctx, authz.ScopeCertsDelete); err != nil {
				return nil, err
			}
			if d.DNS == nil {
				return nil, dnsUnavailable()
			}
		}
		res, err := d.Proxy.DeleteHost(ctx, actorOf(ctx, in.ip), in.ID, in.DryRun)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		body := hostChange(ctx, res)
		if in.DeleteDNSRecords {
			body.DNS, body.Warnings = hostDNSDelete(ctx, d, in.ip, in.ID, in.DryRun)
		} else if w := hostDNSLeft(ctx, d, in.ID); w != nil {
			body.Warnings = append(body.Warnings, *w)
		}
		return &hostChangeOutput{Status: http.StatusOK, Body: body}, nil
	})

	for _, op := range []struct {
		id, action string
		enabled    bool
	}{{"enable-host", "enable", true}, {"disable-host", "disable", false}} {
		Register(h, huma.Operation{
			OperationID: op.id,
			Method:      http.MethodPost,
			Path:        "/api/v1/hosts/{id}/" + op.action,
			Summary:     strings.ToUpper(op.action[:1]) + op.action[1:] + " a host",
			Tags:        []string{"hosts"},
		}, OpMeta{Scope: authz.ScopeHostsWrite}, func(ctx context.Context, in *mutateHostIDInput) (*hostChangeOutput, error) {
			p, _ := authz.FromContext(ctx)
			if !p.Can(authz.ScopeHostsWrite, authz.KindHost, in.ID) {
				return nil, missingScope(authz.ScopeHostsWrite)
			}
			stored, err := d.Proxy.GetHost(ctx, in.ID)
			if err != nil {
				return nil, proxyError(ctx, d.Log, err, "host_not_found")
			}
			if err := adminScope(p, stored.Kind); err != nil {
				return nil, err
			}
			if stored.Kind == hosts.KindAdmin {
				after := stored
				after.Enabled = op.enabled
				if err := d.loopbackGuard(ctx, &after); err != nil {
					return nil, err
				}
			}
			if op.enabled {
				if err := streamScope(ctx, d, p, stored.Kind); err != nil {
					return nil, err
				}
			}
			res, err := d.Proxy.SetHostEnabled(ctx, actorOf(ctx, in.ip), in.ID, op.enabled, in.DryRun)
			if err != nil {
				return nil, proxyError(ctx, d.Log, err, "host_not_found")
			}
			return &hostChangeOutput{Status: http.StatusOK, Body: hostChange(ctx, res)}, nil
		})
	}

	Register(h, huma.Operation{
		OperationID: "set-host-crowdsec-appsec",
		Method:      http.MethodPut,
		Path:        "/api/v1/hosts/{id}/crowdsec-appsec",
		Summary:     "Turn the CrowdSec AppSec check of a host on or off",
		Tags:        []string{"hosts"},
		Description: "Changes only crowdsec_appsec of the host (proxy, site and app hosts; the admin host and other kinds → 422 invalid_input; " +
			"an access list that is satisfied by any rule → 422 invalid_input, like update-host). Recorded in the audit log as " +
			"host.appsec_enabled or host.appsec_disabled. Needs hosts:write on the host.",
	}, OpMeta{Scope: authz.ScopeHostsWrite}, func(ctx context.Context, in *setHostAppSecInput) (*hostChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeHostsWrite, authz.KindHost, in.ID) {
			return nil, missingScope(authz.ScopeHostsWrite)
		}
		stored, err := d.Proxy.GetHost(ctx, in.ID)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		if err := adminScope(p, stored.Kind); err != nil {
			return nil, err
		}
		res, err := d.Proxy.SetHostAppSec(ctx, actorOf(ctx, in.ip), in.ID, in.Body.Enabled, in.DryRun)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		return &hostChangeOutput{Status: http.StatusOK, Body: hostChange(ctx, res)}, nil
	})
}

type setHostAppSecInput struct {
	clientInfo
	ID     string `path:"id" doc:"Host ID"`
	DryRun bool   `query:"dry_run" doc:"Validate and render the change without saving it"`
	Body   struct {
		Enabled bool `json:"enabled" doc:"Check every request with the CrowdSec AppSec component first (see crowdsec_appsec of the host)"`
	}
}
