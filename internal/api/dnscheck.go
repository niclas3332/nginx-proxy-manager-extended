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
		Role        string           `json:"role" enum:"off,controller,managed"`
		Addresses   []publicAddrBody `json:"addresses" doc:"The public addresses of this instance npme knows from the fleet; empty when none is known"`
		PrivateOnly bool             `json:"private_only" doc:"The fleet knows addresses of this instance, but all of them are private (LAN, loopback, CGNAT): it is only reachable in its network"`
	}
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
	Domains   []string `query:"domains" minItems:"1" maxItems:"20" doc:"The domains of the host, comma-separated (a wildcard *.example.com is checked with a random name below it)"`
	Addresses []string `query:"addresses" maxItems:"20" doc:"More addresses of this instance the caller knows, comma-separated (for example the controller's view of it from list-fleet-instances); private ones are ignored"`
}

type dnsCheckResultBody struct {
	Domain            string   `json:"domain"`
	Checked           string   `json:"checked" doc:"The name that was looked up (a random name below a wildcard domain)"`
	Verdict           string   `json:"verdict" enum:"points_here,proxied,elsewhere,resolves,none,error,invalid,private,not_allowed" doc:"points_here: a record is a public address of this instance; proxied: every record is in Cloudflare's proxy ranges (the origin is not visible in DNS); elsewhere: the records point to other addresses; resolves: records exist but no public address of this instance is known; none: no A or AAAA record; error: the lookup failed; invalid: not a domain name; private: the domain resolves only to private addresses (LAN, loopback, CGNAT), which are shown only to callers with hosts:write on all hosts; not_allowed: the caller may check only domains of hosts it can read (other domains need hosts:write on all hosts)"`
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
	if hid && len(r.Records) == 0 {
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

func registerDNSCheck(h huma.API, d Deps) {
	read := authz.ScopeHostsRead
	Register(h, huma.Operation{
		OperationID: "get-public-addresses", Method: http.MethodGet, Path: "/api/v1/system/public-addresses",
		Summary: "Get the public addresses of this instance", Tags: []string{"system"},
		Description: "The addresses a domain must point to so that this instance serves it, as far as npme knows them from the fleet: " +
			"on a controller the address the instances see it connect from, on a managed instance the address of its fleet URL. " +
			"npme never asks an outside \"what is my IP\" service, so an instance outside a fleet knows none. Private addresses " +
			"(LAN, loopback, CGNAT) are left out; private_only says that only such were known. Needs hosts:read.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*publicAddrsOutput, error) {
		role, all := ownAddrs(ctx, d)
		out := &publicAddrsOutput{}
		out.Body.Role, out.Body.Addresses = role, []publicAddrBody{}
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
			"elsewhere, resolves (no public address known), none, error or invalid. It also looks up the NS records of each registrable domain: " +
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
		var domains []string
		for i, dom := range in.Domains {
			if allowed[i] {
				domains = append(domains, dom)
			}
		}
		cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		res := c.Check(cctx, domains, here)
		out := &dnsCheckOutput{}
		out.Body.PublicAddresses = orEmpty(here)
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
				out.Body.Results[i] = dnsCheckResultBody{Domain: dom, Verdict: "not_allowed", Records: []string{}, Other: []string{},
					Error: "You may check only the domains of hosts you can read; other domains need hosts:write on all hosts."}
				continue
			}
			r := res[j]
			j++
			if !writeAll {
				hidePrivate(&r)
			}
			out.Body.Results[i] = dnsCheckResultBody{
				Domain: r.Domain, Checked: r.Checked, Verdict: r.Verdict, Records: orEmpty(r.Records), Other: orEmpty(r.Other),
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
}
