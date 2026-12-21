package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/cfapi"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/dnscheck"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// dnsCheckKey is kv hosts.dns_check: the Cloudflare DNS credentials linked for the host DNS check and DNS management
// (internal/dnsmgmt reads and writes the same key: one link per credential).
const dnsCheckKey = "hosts.dns_check"

// maxCFLinks is the most linked Cloudflare credentials.
const maxCFLinks = 10

// dnsCheckPerMinute is the most DNS checks per minute per user or token (the host form checks while typing).
const dnsCheckPerMinute = 30

// dnsCheckResolver is the resolver of the DNS check and the public-address lookup (tests replace it).
var dnsCheckResolver dnscheck.Resolver

// dnsCheckZones keeps the Cloudflare zone lookups of the DNS check across requests (per credential: found zones
// 10 minutes, misses 1 minute).
var dnsCheckZones = dnscheck.NewZoneCache(nil)

// dnsCheckBudget is the instance-wide budget of the DNS check's Cloudflare calls (600 per 5 minutes, all callers).
// DNS management and ACME do not count against it.
var dnsCheckBudget = dnscheck.NewBudget(dnscheck.BudgetCalls, dnscheck.BudgetWindow, nil)

type dnsCheckDoc struct {
	CloudflareCredentialIDs []string `json:"cloudflare_credential_ids"`
}

type publicAddrBody struct {
	Addr   string `json:"addr"`
	Source string `json:"source" enum:"controller_seen_by_instances,instance_url" doc:"controller_seen_by_instances: the address the fleet instances see this controller connect from; instance_url: the address of this instance's fleet URL (the IP literal or its A/AAAA answers)"`
}

type publicAddrsOutput struct {
	Body struct {
		Role         string           `json:"role" enum:"off,controller,managed"`
		Addresses    []publicAddrBody `json:"addresses" doc:"The public addresses of this instance npme knows from the fleet; empty when none is known"`
		PrivateOnly  bool             `json:"private_only" doc:"The fleet knows addresses of this instance, but all of them are private (LAN, loopback, CGNAT): it is only reachable in its network"`
		LANAddresses []lanAddrBody    `json:"lan_addresses" doc:"The LAN addresses of this instance, where the domains of a host only private networks may reach (network local, vpn, or custom networks that are all private) must point: the lan_addresses setting when it is set (it replaces the detection), else the private addresses of its own network interfaces (Docker's bridge interfaces and, inside a container, 172.16.0.0/12 left out). Only for callers with hosts:write on all hosts (else empty; lan_known says whether one is known)"`
		LANKnown     bool             `json:"lan_known" doc:"npme knows at least one LAN address of this instance"`
	}
}

type lanAddrBody struct {
	Addr   string `json:"addr"`
	Source string `json:"source" enum:"setting,interface" doc:"setting: the lan_addresses setting (update-lan-address-settings); interface: an address of one of this instance's network interfaces"`
}

// lanInterfaces returns the LAN addresses of this machine's network interfaces (tests replace it).
var lanInterfaces = dnscheck.SystemLAN

// lanAddrs returns the LAN addresses of this instance: the stored setting when set, else its interfaces' addresses.
func lanAddrs(ctx context.Context, d Deps) []dnscheck.LANAddr {
	var kv dnscheck.KV
	if d.Store != nil {
		kv = d.Store
	}
	list, err := dnscheck.LANAddrs(ctx, kv, lanInterfaces)
	if err != nil {
		d.Log.Error("dns check: read the LAN addresses", "error", err)
	}
	return list
}

func lanStrings(list []dnscheck.LANAddr) []string {
	out := make([]string, len(list))
	for i, a := range list {
		out[i] = a.Addr
	}
	return out
}

// previewHost reports whether h is a preview host (hosts.Host.previewHost): an empty network mode means local.
func previewHost(h hosts.Host) bool {
	return (h.Site != nil && h.Site.Previews) || (h.App != nil && h.App.Previews)
}

// networkLocal reports whether a host with this network policy is reached only from private networks: mode local or
// vpn, or custom with CIDRs and networks whose ranges are all private, ULA, CGNAT, loopback or link-local. nets maps
// network IDs to their CIDRs (an unknown network counts as public). An empty mode is everyone, local for a preview
// host.
func networkLocal(p hosts.NetworkPolicy, preview bool, nets map[string][]string) bool {
	mode := p.Mode
	if mode == "" {
		mode = "everyone"
		if preview {
			mode = "local"
		}
	}
	switch mode {
	case "local":
		return dnscheck.LocalOnly(hosts.LocalCIDRs)
	case "vpn":
		return dnscheck.LocalOnly(hosts.VPNCIDRs)
	case "custom":
		cidrs := slices.Clone(p.CIDRs)
		for _, id := range p.NetworkIDs {
			c, ok := nets[id]
			if !ok {
				return false
			}
			cidrs = append(cidrs, c...)
		}
		return dnscheck.LocalOnly(cidrs)
	}
	return false
}

// networkMap returns the CIDRs of every network of this instance by ID, read only when a policy is custom.
func networkMap(ctx context.Context, d Deps, policies ...hosts.NetworkPolicy) map[string][]string {
	out := map[string][]string{}
	need := false
	for _, p := range policies {
		need = need || p.Mode == "custom" && len(p.NetworkIDs) > 0
	}
	if !need || d.Proxy == nil {
		return out
	}
	list, err := d.Proxy.ListNetworks(ctx)
	if err != nil {
		d.Log.Error("dns check: list networks", "error", err)
		return out
	}
	for _, n := range list {
		out[n.ID] = n.CIDRs
	}
	return out
}

// hostLocal reports whether h is reached only from private networks (networkLocal).
func hostLocal(ctx context.Context, d Deps, h hosts.Host) bool {
	return networkLocal(h.Network, previewHost(h), networkMap(ctx, d, h.Network))
}

// ownAddrs returns the addresses this instance knows of itself from the fleet, with their source (public and
// private), and its role.
func ownAddrs(ctx context.Context, d Deps) (string, []publicAddrBody) {
	if d.Fleet == nil {
		return fleet.RoleOff, nil
	}
	role, err := d.Fleet.Role(ctx)
	if err != nil {
		d.Log.Error("dns check: fleet role", "error", err)
		return fleet.RoleOff, nil
	}
	var out []publicAddrBody
	switch role {
	case fleet.RoleController:
		if c := d.Fleet.Controller(); c != nil {
			for _, a := range c.ControllerAddresses() {
				out = append(out, publicAddrBody{Addr: a.Addr, Source: "controller_seen_by_instances"})
			}
		}
	case fleet.RoleManaged:
		m := d.Fleet.Member()
		if m == nil {
			break
		}
		u, err := url.Parse(m.SelfURL())
		if err != nil || u.Hostname() == "" {
			break
		}
		h := u.Hostname()
		if a, err := netip.ParseAddr(h); err == nil {
			out = append(out, publicAddrBody{Addr: a.WithZone("").Unmap().String(), Source: "instance_url"})
			break
		}
		r := dnsCheckResolver
		if r == nil {
			r = net.DefaultResolver
		}
		lctx, cancel := context.WithTimeout(ctx, dnscheck.LookupTimeout)
		addrs, err := r.LookupNetIP(lctx, "ip", h)
		cancel()
		if err == nil {
			for _, a := range addrs {
				out = append(out, publicAddrBody{Addr: a.WithZone("").Unmap().String(), Source: "instance_url"})
			}
		}
	}
	return role, out
}

type dnsCheckInput struct {
	Domains    []string `query:"domains" minItems:"1" maxItems:"20" doc:"The domains of the host, comma-separated (a wildcard *.example.com is checked with a random name below it)"`
	Addresses  []string `query:"addresses" maxItems:"20" doc:"More addresses of this instance the caller knows, comma-separated (for example the controller's view of it from list-fleet-instances); private ones are ignored"`
	Network    string   `query:"network" enum:"everyone,local,vpn,custom" doc:"Who may reach the host (its network.mode, for a host that is not saved yet or changes): a host only private networks may reach (local, vpn, or custom with network_ids and cidrs that are all private) must point to a LAN address of this instance (expect lan). Omitted: per domain the network of the saved host of this instance that has the domain, else everyone"`
	NetworkIDs []string `query:"network_ids" maxItems:"50" doc:"With network=custom: the host's network IDs, comma-separated"`
	CIDRs      []string `query:"cidrs" maxItems:"100" doc:"With network=custom: the host's CIDRs, comma-separated"`
}

type dnsCheckResultBody struct {
	Domain            string   `json:"domain"`
	Checked           string   `json:"checked" doc:"The name that was looked up (a random name below a wildcard domain)"`
	Expect            string   `json:"expect,omitempty" enum:"public,lan" doc:"Always set. Where the domain must point: public = a public address of this instance; lan = a LAN address of this instance, because only private networks may reach the host"`
	Verdict           string   `json:"verdict" enum:"points_here,proxied,elsewhere,resolves,none,error,invalid,private,not_allowed,lan_other,not_local" doc:"points_here: a record is a public address of this instance (expect lan: a LAN address of this instance); proxied: every record is in Cloudflare's proxy ranges (the origin is not visible in DNS); elsewhere: the records point to other addresses; resolves: records exist but no public address (expect lan: no LAN address) of this instance is known; none: no A or AAAA record; error: the lookup failed; invalid: not a domain name; private: the domain resolves only to private addresses (LAN, loopback, CGNAT), which are shown only to callers with hosts:write on all hosts; not_allowed: the caller may check only domains of hosts it can read (other domains need hosts:write on all hosts); lan_other (expect lan): the records are private addresses, but none is a known LAN address of this instance (npme cannot confirm it is this server); not_local (expect lan): a record is a public address (also Cloudflare's proxy ranges) or Cloudflare proxies it, so the private network would reach the host through the internet"`
	Records           []string `json:"records" doc:"The A/AAAA addresses (with source cloudflare_api: the origin addresses of the zone's records). Private addresses only for callers with hosts:write on all hosts"`
	Other             []string `json:"other" doc:"With points_here: records that do not point here (for example an old AAAA record)"`
	Error             string   `json:"error,omitempty"`
	Zone              string   `json:"zone" doc:"The zone of the domain: the longest label suffix with NS records (a delegated sub-zone such as dev.example.com wins), else the registrable domain"`
	Nameservers       string   `json:"nameservers" doc:"cloudflare when the zone's NS records are Cloudflare's"`
	Source            string   `json:"source" doc:"Empty for an invalid domain; dns: this instance's resolver; cloudflare_api: the zone's records read with a linked Cloudflare credential"`
	CloudflareProxied bool     `json:"cloudflare_proxied" doc:"The Cloudflare API reports a record as proxied"`
	CloudflareError   string   `json:"cloudflare_error,omitempty" doc:"Why the linked Cloudflare credentials could not be used for this domain"`
}

type dnsCheckOutput struct {
	Body struct {
		PublicAddresses []string             `json:"public_addresses" doc:"The public addresses of this instance the check compared with"`
		LANAddresses    []string             `json:"lan_addresses" doc:"The LAN addresses of this instance the check compared the domains with expect lan with (get-public-addresses lan_addresses); only for callers with hosts:write on all hosts, else empty"`
		LANKnown        bool                 `json:"lan_known" doc:"npme knows at least one LAN address of this instance"`
		CloudflareLinks int                  `json:"cloudflare_links" doc:"How many Cloudflare credentials are linked for the check"`
		Notes           []string             `json:"notes" enum:"cloudflare_budget" doc:"cloudflare_budget: the instance's DNS checks used their Cloudflare budget (600 calls per 5 minutes), so some or all verdicts come from DNS only; the Cloudflare check is paused for a few minutes"`
		Results         []dnsCheckResultBody `json:"results"`
	}
}

type cfLinkBody struct {
	ID      string `json:"id"`
	Name    string `json:"name" doc:"Empty when the credential no longer exists"`
	Missing bool   `json:"missing" doc:"The credential was deleted or is no Cloudflare credential any more; it is skipped"`
}

type dnsCheckSettingsOutput struct {
	Body struct {
		CloudflareCredentials []cfLinkBody `json:"cloudflare_credentials" doc:"DNS credentials (provider cloudflare) the DNS check uses to read the zone's records"`
	}
}

type updateDNSCheckSettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate without saving"`
	Body   struct {
		CloudflareCredentialIDs []string `json:"cloudflare_credential_ids" maxItems:"10" doc:"IDs of DNS credentials with provider cloudflare; empty = no Cloudflare lookups"`
	}
}

type updateDNSCheckSettingsOutput struct {
	Body struct {
		CloudflareCredentials []cfLinkBody `json:"cloudflare_credentials"`
		DryRun                bool         `json:"dry_run"`
	}
}

func loadDNSCheckDoc(ctx context.Context, d Deps) (dnsCheckDoc, error) {
	var doc dnsCheckDoc
	if d.Store == nil {
		return doc, nil
	}
	v, ok, err := d.Store.KVGet(ctx, dnsCheckKey)
	if err != nil || !ok {
		return doc, err
	}
	if json.Unmarshal([]byte(v), &doc) != nil {
		d.Log.Warn("dns check: stored settings unreadable, no Cloudflare credential linked")
		return dnsCheckDoc{}, nil
	}
	return doc, nil
}

// cfLinks returns the linked credentials with their names (missing = deleted or another provider now).
func cfLinks(ctx context.Context, d Deps, ids []string) ([]cfLinkBody, error) {
	out := make([]cfLinkBody, 0, len(ids))
	for _, id := range ids {
		l := cfLinkBody{ID: id, Missing: true}
		if d.Certs != nil {
			c, err := d.Certs.GetDNSCredential(ctx, id)
			switch {
			case err == nil:
				l.Name, l.Missing = c.Name, c.Provider != "cloudflare"
			case !errors.Is(err, hosts.ErrNotFound):
				return nil, err
			}
		}
		out = append(out, l)
	}
	return out, nil
}

// checkableDomains reports per domain whether the caller may check it: every domain with hosts:write on all hosts
// (the form of a new host), else only the domains of hosts the caller can read.
func checkableDomains(ctx context.Context, d Deps, p authz.Principal, domains []string, writeAll bool) ([]bool, error) {
	out := make([]bool, len(domains))
	if writeAll {
		for i := range out {
			out[i] = true
		}
		return out, nil
	}
	norm := func(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }
	mine := map[string]bool{}
	if d.Proxy != nil {
		all, err := d.Proxy.ListHosts(ctx)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		for _, h := range all {
			if p.Can(authz.ScopeHostsRead, authz.KindHost, h.ID) {
				for _, dom := range h.Domains {
					mine[norm(dom)] = true
				}
			}
		}
	}
	for i, dom := range domains {
		out[i] = mine[norm(dom)]
	}
	return out, nil
}

// hidePrivate drops the private addresses of a result (LAN, loopback, CGNAT): a domain whose records are all private
// gets the verdict private without addresses.
func hidePrivate(r *dnscheck.Result) {
	pub := func(list []string) ([]string, bool) {
		var out []string
		hid := false
		for _, s := range list {
			if a, err := netip.ParseAddr(s); err == nil && !dnscheck.Public(a) {
				hid = true
				continue
			}
			out = append(out, s)
		}
		return out, hid
	}
	var hid bool
	r.Records, hid = pub(r.Records)
	r.Other, _ = pub(r.Other)
	// a local-only host is expected to point to a private address: its verdict stays, only the addresses go
	if hid && len(r.Records) == 0 && r.Expect != dnscheck.ExpectLAN {
		r.Verdict = "private"
	}
}

// cfClients returns API clients of the linked credentials that exist and hold a login, with their IDs. Values stay
// in this process.
func cfClients(ctx context.Context, d Deps, ids []string) ([]string, []*cfapi.Client) {
	var out []*cfapi.Client
	var outIDs []string
	if d.Certs == nil {
		return nil, nil
	}
	for _, id := range ids {
		c, err := d.Certs.GetDNSCredential(ctx, id)
		if err != nil || c.Provider != "cloudflare" {
			continue
		}
		vals, err := d.Certs.DNSCredentialValues(ctx, id)
		if err != nil {
			continue
		}
		if cl, err := cfapi.New(vals); err == nil {
			out = append(out, cl)
			outIDs = append(outIDs, id)
		}
	}
	return outIDs, out
}

// domainsLocal returns per domain whether it belongs to a host only private networks may reach: from the network
// parameters of the check (an unsaved host), else from the saved host of this instance that has the domain.
func domainsLocal(ctx context.Context, d Deps, in *dnsCheckInput) (func(string) bool, error) {
	if in.Network != "" {
		pol := hosts.NetworkPolicy{Mode: in.Network, NetworkIDs: in.NetworkIDs, CIDRs: in.CIDRs}
		local := networkLocal(pol, false, networkMap(ctx, d, pol))
		return func(string) bool { return local }, nil
	}
	norm := func(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }
	byDomain := map[string]bool{}
	if d.Proxy != nil {
		all, err := d.Proxy.ListHosts(ctx)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		var pols []hosts.NetworkPolicy
		for _, h := range all {
			pols = append(pols, h.Network)
		}
		nets := networkMap(ctx, d, pols...)
		for _, h := range all {
			if h.Kind == hosts.KindStream {
				continue
			}
			local := networkLocal(h.Network, previewHost(h), nets)
			for _, dom := range h.Domains {
				if _, seen := byDomain[norm(dom)]; !seen {
					byDomain[norm(dom)] = local
				}
			}
		}
	}
	return func(dom string) bool { return byDomain[norm(dom)] }, nil
}

func registerDNSCheck(h huma.API, d Deps) {
	read := authz.ScopeHostsRead
	Register(h, huma.Operation{
		OperationID: "get-public-addresses", Method: http.MethodGet, Path: "/api/v1/system/public-addresses",
		Summary: "Get the public addresses of this instance", Tags: []string{"system"},
		Description: "The addresses a domain must point to so that this instance serves it, as far as npme knows them from the fleet: " +
			"on a controller the address the instances see it connect from, on a managed instance the address of its fleet URL. " +
			"npme never asks an outside \"what is my IP\" service, so an instance outside a fleet knows none. Private addresses " +
			"(LAN, loopback, CGNAT) are left out; private_only says that only such were known. lan_addresses are the LAN addresses " +
			"of this instance (the lan_addresses setting when set, else the private addresses of its network interfaces), where the domains of a host " +
			"only private networks may reach must point; they are listed only for callers with hosts:write on all hosts. Needs hosts:read.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*publicAddrsOutput, error) {
		role, all := ownAddrs(ctx, d)
		out := &publicAddrsOutput{}
		out.Body.Role, out.Body.Addresses = role, []publicAddrBody{}
		lan := lanAddrs(ctx, d)
		out.Body.LANKnown, out.Body.LANAddresses = len(lan) > 0, []lanAddrBody{}
		if p, _ := authz.FromContext(ctx); p.Can(authz.ScopeHostsWrite, authz.KindHost, "*") {
			for _, a := range lan {
				out.Body.LANAddresses = append(out.Body.LANAddresses, lanAddrBody{Addr: a.Addr, Source: a.Source})
			}
		}
		seen := map[string]bool{}
		for _, a := range all {
			if len(dnscheck.PublicOnly([]string{a.Addr})) == 0 {
				out.Body.PrivateOnly = true
				continue
			}
			if !seen[a.Addr] {
				seen[a.Addr] = true
				out.Body.Addresses = append(out.Body.Addresses, a)
			}
		}
		out.Body.PrivateOnly = out.Body.PrivateOnly && len(out.Body.Addresses) == 0
		return out, nil
	})

	lim := &minuteLimiter{n: dnsCheckPerMinute}
	Register(h, huma.Operation{
		OperationID: "check-host-dns", Method: http.MethodGet, Path: "/api/v1/hosts/dns-check",
		Summary: "Check where the domains of a host point", Tags: []string{"hosts"},
		Description: "Read-only (nothing is changed or audited). Looks up the A and AAAA records of up to 20 domains " +
			"with the resolver of this instance (3 s per lookup) and compares them with the public addresses of this instance " +
			"(get-public-addresses plus the addresses sent): points_here, proxied (every record is in Cloudflare's published ranges), " +
			"elsewhere, resolves (no public address known), none, error or invalid. A domain of a host only private networks may reach " +
			"(network local or vpn, or custom networks that are all private; from the network parameters, else from the saved host with the domain) " +
			"is compared with the LAN addresses of this instance instead (expect lan): points_here (a LAN address of this instance), lan_other " +
			"(another private address), not_local (a public address or a record Cloudflare proxies), resolves (no LAN address known: set " +
			"update-lan-address-settings). It also looks up the NS records of each registrable domain: " +
			"when they are Cloudflare's, a Cloudflare DNS credential is linked (update-dns-check-settings) and the caller has certs:read on " +
			"all resources, the zone's records are read through the Cloudflare API (read-only, 10 s, at most 40 Cloudflare calls per check, " +
			"at most 600 per 5 minutes for all checks of the instance (then note cloudflare_budget and DNS only), zone lookups cached 10 minutes), so a proxied record is judged by its origin address. " +
			"A caller with hosts:write on all hosts may check any domain and sees private answers; others may check only the domains " +
			"of hosts they can read (verdict not_allowed for the rest) and get the verdict private without the addresses for a domain " +
			"that resolves only to private addresses. At most 30 checks per minute per user or token (429 rate_limited).",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *dnsCheckInput) (*dnsCheckOutput, error) {
		for i, v := range in.Domains {
			if len(v) > 253 {
				return nil, invalidAnalyticsInput(fmt.Sprintf("domains[%d]", i), "at most 253 characters")
			}
		}
		for i, v := range in.Addresses {
			if _, err := netip.ParseAddr(strings.TrimSpace(v)); err != nil {
				return nil, invalidAnalyticsInput(fmt.Sprintf("addresses[%d]", i), "not an IP address")
			}
		}
		for i, v := range in.CIDRs {
			if _, err := netip.ParsePrefix(strings.TrimSpace(v)); err != nil {
				if _, err := netip.ParseAddr(strings.TrimSpace(v)); err != nil {
					return nil, invalidAnalyticsInput(fmt.Sprintf("cidrs[%d]", i), "not a CIDR")
				}
			}
		}
		if in.Network != "custom" && (len(in.NetworkIDs) > 0 || len(in.CIDRs) > 0) {
			return nil, invalidAnalyticsInput("network", "network_ids and cidrs need network=custom")
		}
		p, _ := authz.FromContext(ctx)
		if !lim.allow(streamKey(p), d.Now()) {
			return nil, huma.ErrorWithHeaders(
				Err(http.StatusTooManyRequests, "rate_limited", "At most 30 DNS checks per minute.", "Wait a minute and try again."),
				http.Header{"Retry-After": {"60"}})
		}
		writeAll := p.Can(authz.ScopeHostsWrite, authz.KindHost, "*")
		allowed, err := checkableDomains(ctx, d, p, in.Domains, writeAll)
		if err != nil {
			return nil, err
		}
		_, own := ownAddrs(ctx, d)
		here := slices.Clone(in.Addresses)
		for _, a := range own {
			here = append(here, a.Addr)
		}
		here = dnscheck.PublicOnly(here)
		c := &dnscheck.Checker{Resolver: dnsCheckResolver}
		links, paused := 0, false
		if p.Can(authz.ScopeCertsRead, authz.KindAll, "*") {
			doc, err := loadDNSCheckDoc(ctx, d)
			if err != nil {
				d.Log.Error("dns check: read settings", "error", err)
			}
			links = len(doc.CloudflareCredentialIDs)
			if ids, clients := cfClients(ctx, d, doc.CloudflareCredentialIDs); len(clients) > 0 {
				if dnsCheckBudget.Available() {
					c.Cloudflare = &dnscheck.Cloudflare{Clients: clients, IDs: ids, Cache: dnsCheckZones, Budget: dnsCheckBudget}
				} else {
					paused = true
				}
			}
		}
		localOf, err := domainsLocal(ctx, d, in)
		if err != nil {
			return nil, err
		}
		var domains []string
		var local []bool
		for i, dom := range in.Domains {
			if allowed[i] {
				domains = append(domains, dom)
				local = append(local, localOf(dom))
			}
		}
		lan := lanStrings(lanAddrs(ctx, d))
		cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		res := c.CheckReach(cctx, domains, local, here, lan)
		out := &dnsCheckOutput{}
		out.Body.PublicAddresses = orEmpty(here)
		out.Body.LANKnown, out.Body.LANAddresses = len(lan) > 0, []string{}
		if writeAll {
			out.Body.LANAddresses = orEmpty(lan)
		}
		out.Body.CloudflareLinks = links
		if c.Cloudflare != nil && c.Cloudflare.Paused() {
			paused = true
		}
		out.Body.Notes = []string{}
		if paused {
			out.Body.Notes = append(out.Body.Notes, "cloudflare_budget")
			for i := range res {
				if res[i].Nameservers == "cloudflare" && res[i].Source == "dns" && res[i].CloudflareError == "" {
					res[i].CloudflareError = dnscheck.ErrCFPaused.Error()
				}
			}
		}
		out.Body.Results = make([]dnsCheckResultBody, len(in.Domains))
		j := 0
		for i, dom := range in.Domains {
			if !allowed[i] {
				out.Body.Results[i] = dnsCheckResultBody{Domain: dom, Expect: dnscheck.ExpectPublic, Verdict: "not_allowed", Records: []string{}, Other: []string{},
					Error: "You may check only the domains of hosts you can read; other domains need hosts:write on all hosts."}
				continue
			}
			r := res[j]
			j++
			if !writeAll {
				hidePrivate(&r)
			}
			out.Body.Results[i] = dnsCheckResultBody{
				Domain: r.Domain, Checked: r.Checked, Expect: r.Expect, Verdict: r.Verdict, Records: orEmpty(r.Records), Other: orEmpty(r.Other),
				Error: r.Error, Zone: r.Zone, Nameservers: r.Nameservers, Source: r.Source,
				CloudflareProxied: r.CloudflareProxied, CloudflareError: r.CloudflareError,
			}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-dns-check-settings", Method: http.MethodGet, Path: "/api/v1/settings/dns-check",
		Summary: "Get the DNS check settings", Tags: []string{"settings"},
		Description: "The Cloudflare DNS credentials linked for the host DNS check. Needs certs:read on all resources.",
	}, OpMeta{Scope: authz.ScopeCertsRead}, func(ctx context.Context, _ *struct{}) (*dnsCheckSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsRead); err != nil {
			return nil, err
		}
		doc, err := loadDNSCheckDoc(ctx, d)
		if err != nil {
			d.Log.Error("dns check: read settings", "error", err)
			return nil, internalError()
		}
		links, err := cfLinks(ctx, d, doc.CloudflareCredentialIDs)
		if err != nil {
			d.Log.Error("dns check: read credentials", "error", err)
			return nil, internalError()
		}
		out := &dnsCheckSettingsOutput{}
		out.Body.CloudflareCredentials = links
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-dns-check-settings", Method: http.MethodPut, Path: "/api/v1/settings/dns-check",
		Summary: "Link Cloudflare credentials for the DNS check", Tags: []string{"settings"},
		Description: "Replaces the linked Cloudflare DNS credentials. With a link, the host DNS check asks Cloudflare for the records " +
			"of zones whose nameservers are Cloudflare's (read-only: GET /zones, GET /zones/{id}/dns_records); the credential's values " +
			"never leave this instance. The same links are the credentials used for DNS management (set-dns-credential-management, " +
			"DNS page). Each ID must be a DNS credential with provider cloudflare and an API token or API key " +
			"(422 invalid_input). Needs settings:write and, because a link turns on DNS management, certs:write on all resources " +
			"(only settings:write to unlink every credential). A newly linked credential must list its zones (502 dns_provider_error). " +
			"Recorded in the audit log as settings.dns_check_updated (names only).",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateDNSCheckSettingsInput) (*updateDNSCheckSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		var ids []string
		for _, id := range in.Body.CloudflareCredentialIDs {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		if len(ids) > maxCFLinks {
			return nil, invalidAnalyticsInput("cloudflare_credential_ids", "at most 10 credentials")
		}
		links, err := cfLinks(ctx, d, ids)
		if err != nil {
			d.Log.Error("dns check: read credentials", "error", err)
			return nil, internalError()
		}
		names := make([]string, 0, len(links))
		for i, l := range links {
			if l.Missing {
				return nil, invalidAnalyticsInput(fmt.Sprintf("cloudflare_credential_ids[%d]", i), "not a DNS credential with provider cloudflare")
			}
			vals, err := d.Certs.DNSCredentialValues(ctx, l.ID)
			if err != nil {
				return nil, internalError()
			}
			if _, err := cfapi.New(vals); err != nil {
				return nil, invalidAnalyticsInput(fmt.Sprintf("cloudflare_credential_ids[%d]", i), "the credential has no Cloudflare API token or API key")
			}
			names = append(names, l.Name)
		}
		if len(ids) > 0 {
			if err := requireGlobal(ctx, authz.ScopeCertsWrite); err != nil {
				return nil, err
			}
		}
		out := &updateDNSCheckSettingsOutput{}
		out.Body.CloudflareCredentials, out.Body.DryRun = links, in.DryRun
		if d.DNS != nil {
			// one code path with set-dns-credential-management: same lock, provider check and zone cache reset
			if err := d.DNS.ReplaceLinked(ctx, orEmpty(ids), in.DryRun); err != nil {
				return nil, dnsError(ctx, d.Log, err)
			}
		} else if !in.DryRun {
			b, _ := json.Marshal(dnsCheckDoc{CloudflareCredentialIDs: orEmpty(ids)})
			if err := d.Store.KVSet(ctx, dnsCheckKey, string(b)); err != nil {
				d.Log.Error("dns check: store settings", "error", err)
				return nil, internalError()
			}
		}
		if in.DryRun {
			return out, nil
		}
		if d.Audit != nil {
			p, _ := authz.FromContext(ctx)
			if err := d.Audit.Record(context.WithoutCancel(ctx), p, in.ip, "settings.dns_check_updated", "settings", "",
				map[string]any{"cloudflare_credentials": names}); err != nil {
				d.Log.Error("writing audit entry failed", "action", "settings.dns_check_updated", "error", err)
			}
		}
		return out, nil
	})

	registerLANSettings(h, d)
}

type lanSettingsBody struct {
	LANAddresses       []string `json:"lan_addresses" doc:"The stored LAN addresses of this instance (at most 10). When set they are the only LAN addresses npme uses (they replace the detected interface_addresses); empty = automatic detection. Machine-specific: never in a backup or the YAML export, a restore keeps the live value"`
	InterfaceAddresses []string `json:"interface_addresses" doc:"The private addresses npme detects on this instance's own network interfaces (Docker's bridge interfaces and, inside a container, 172.16.0.0/12 left out); used only while lan_addresses is empty"`
}

type lanSettingsOutput struct {
	Body lanSettingsBody
}

type updateLANSettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate without saving"`
	Body   struct {
		LANAddresses []string `json:"lan_addresses" maxItems:"10" doc:"The LAN addresses of this instance (IPv4 or IPv6, no loopback, link-local or multicast); empty = only the addresses of its interfaces"`
	}
}

type updateLANSettingsOutput struct {
	Body struct {
		lanSettingsBody
		DryRun bool `json:"dry_run"`
	}
}

func lanSettings(ctx context.Context, d Deps) (lanSettingsBody, error) {
	var kv dnscheck.KV
	if d.Store != nil {
		kv = d.Store
	}
	stored, err := dnscheck.StoredLAN(ctx, kv)
	if err != nil {
		return lanSettingsBody{}, err
	}
	return lanSettingsBody{LANAddresses: orEmpty(stored), InterfaceAddresses: orEmpty(lanInterfaces())}, nil
}

// registerLANSettings registers the LAN address setting of this instance (next to the DNS check settings).
func registerLANSettings(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "get-lan-address-settings", Method: http.MethodGet, Path: "/api/v1/settings/lan-addresses",
		Summary: "Get the LAN addresses of this instance", Tags: []string{"settings"},
		Description: "The LAN addresses a host only private networks may reach (network local or vpn, or custom networks that are all private) " +
			"must point to: the stored ones when set, else those detected on this instance's network interfaces. The host DNS check (check-host-dns) and the " +
			"host DNS records (dns.manage without dns.address) use them. Needs hosts:write on all hosts or settings:write.",
	}, OpMeta{Scope: authz.ScopeHostsRead}, func(ctx context.Context, _ *struct{}) (*lanSettingsOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeHostsWrite, authz.KindHost, "*") && !p.Can(authz.ScopeSettingsWrite, authz.KindAll, "*") {
			return nil, missingScope(authz.ScopeHostsWrite)
		}
		b, err := lanSettings(ctx, d)
		if err != nil {
			d.Log.Error("lan addresses: read settings", "error", err)
			return nil, internalError()
		}
		return &lanSettingsOutput{Body: b}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-lan-address-settings", Method: http.MethodPut, Path: "/api/v1/settings/lan-addresses",
		Summary: "Set the LAN addresses of this instance", Tags: []string{"settings"},
		Description: "Replaces the stored LAN addresses of this instance (at most 10; each an IPv4 or IPv6 address of a network, " +
			"422 invalid_input otherwise). When set they replace the addresses npme detects on its own network interfaces (so a wrongly " +
			"detected address can be fixed, or one npme cannot see added, for example in a container on a Docker bridge network, which sees " +
			"only 172.x); an empty list = automatic detection again. They belong to this machine: never in a backup or the YAML export, a " +
			"restore keeps the live value. Needs settings:write. Recorded in the audit log as settings.lan_addresses_updated.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateLANSettingsInput) (*updateLANSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		var list []string
		for i, v := range in.Body.LANAddresses {
			a, err := dnscheck.ParseLAN(v)
			if err != nil {
				return nil, invalidAnalyticsInput(fmt.Sprintf("lan_addresses[%d]", i), err.Error())
			}
			if !slices.Contains(list, a) {
				list = append(list, a)
			}
		}
		if len(list) > dnscheck.MaxLANAddrs {
			return nil, invalidAnalyticsInput("lan_addresses", "at most 10 addresses")
		}
		out := &updateLANSettingsOutput{}
		out.Body.DryRun = in.DryRun
		if !in.DryRun && d.Store != nil {
			b, _ := json.Marshal(dnscheck.LANDoc{Addrs: orEmpty(list)})
			if err := d.Store.KVSet(ctx, dnscheck.LANKey, string(b)); err != nil {
				d.Log.Error("lan addresses: store settings", "error", err)
				return nil, internalError()
			}
		}
		out.Body.LANAddresses, out.Body.InterfaceAddresses = orEmpty(list), orEmpty(lanInterfaces())
		if in.DryRun {
			return out, nil
		}
		if d.Audit != nil {
			p, _ := authz.FromContext(ctx)
			if err := d.Audit.Record(context.WithoutCancel(ctx), p, in.ip, "settings.lan_addresses_updated", "settings", "",
				map[string]any{"lan_addresses": orEmpty(list)}); err != nil {
				d.Log.Error("writing audit entry failed", "action", "settings.lan_addresses_updated", "error", err)
			}
		}
		return out, nil
	})
}
