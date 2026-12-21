package configdoc

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// Source is what Export reads. The lists come without secrets (access-list users by name, certificates without
// key, DNS credentials without values); the three secret methods are only called for exports with secrets.
type Source interface {
	ListNetworks(context.Context) ([]hosts.Network, error)
	ListProxyProfiles(context.Context) ([]hosts.ProxyProfile, error)
	ListAccessLists(context.Context) ([]hosts.AccessList, error)
	ListHosts(context.Context) ([]hosts.Host, error)
	ListCertificates(context.Context) ([]certs.Certificate, error)
	ListDNSCredentials(context.Context) ([]certs.DNSCredential, error)
	CertificateKeyPEM(context.Context, string) (string, error)
	DNSCredentialValues(context.Context, string) (map[string]string, error)
	AccessListHashes(context.Context, string) (map[string]string, error)
}

// ExportOptions: HostID "" exports everything, else that host and the objects it uses. Secrets adds DNS credential
// values, certificate PEM and key, password hashes and snippets (needs config:export-secrets). Names (the stored
// objects the caller can read, LoadNames) adds the host kinds of YAML v2: site and app hosts name their site or app,
// and status hosts; nil exports the host kinds of YAML v1 only.
type ExportOptions struct {
	HostID  string
	Secrets bool
	Now     time.Time
	Version string
	Names   *Names
}

// securityHeadersNone is the document value of "no security headers" (stored as "").
const securityHeadersNone = "none"

// supportedKind reports whether YAML v1 carries hosts of kind k.
func supportedKind(k hosts.Kind) bool {
	return k == hosts.KindProxy || k == hosts.KindRedirect || k == hosts.KindDead || k == hosts.KindStream
}

// v2HostKind reports whether k is a host kind YAML v2 adds (the admin host is never exported or imported).
func v2HostKind(k hosts.Kind) bool {
	return k == hosts.KindSite || k == hosts.KindApp || k == hosts.KindStatus || k == hosts.KindHoneypot
}

// skipHost returns why h is not exported ("" when it is): a kind the document does not carry, or a site or app the
// caller cannot read.
func skipHost(h hosts.Host, n *Names) string {
	switch {
	case h.Kind == hosts.KindAdmin && n != nil:
		return fmt.Sprintf("host %s %q (admin): the admin host is never exported", h.ID, h.Name)
	case !supportedKind(h.Kind) && (n == nil || !v2HostKind(h.Kind)):
		return fmt.Sprintf("host %s %q (%s): host kind not supported in YAML v1", h.ID, h.Name, h.Kind)
	}
	if _, ok := n.targetName(h); !ok {
		return fmt.Sprintf("host %s %q (%s): its %s is not exported (it needs the read scope on all %ss)", h.ID, h.Name, h.Kind, h.Kind, h.Kind)
	}
	return ""
}

// targetName returns the name of the site or app of a site or app host (ok true for other hosts).
func (n *Names) targetName(h hosts.Host) (string, bool) {
	switch {
	case n == nil:
		return "", h.Site == nil && h.App == nil
	case h.Site != nil:
		return n.Name(KindSite, h.Site.SiteID)
	case h.App != nil:
		return n.Name(KindApp, h.App.AppID)
	}
	return "", true
}

// Export builds the document. With HostID it holds that host plus its access list, networks, proxy profiles (all
// enabled ones when the host uses all), certificate and that certificate's DNS credential; an unknown HostID wraps
// hosts.ErrNotFound. Hosts of kinds the document does not carry are listed in Skipped.
func Export(ctx context.Context, src Source, o ExportOptions) (Doc, error) {
	nets, err := src.ListNetworks(ctx)
	if err != nil {
		return Doc{}, err
	}
	profiles, err := src.ListProxyProfiles(ctx)
	if err != nil {
		return Doc{}, err
	}
	lists, err := src.ListAccessLists(ctx)
	if err != nil {
		return Doc{}, err
	}
	creds, err := src.ListDNSCredentials(ctx)
	if err != nil {
		return Doc{}, err
	}
	certList, err := src.ListCertificates(ctx)
	if err != nil {
		return Doc{}, err
	}
	all, err := src.ListHosts(ctx)
	if err != nil {
		return Doc{}, err
	}
	d := Doc{APIVersion: APIVersion, Kind: KindConfig, ExportedAt: o.Now.UTC(), NPMEVersion: o.Version, Secrets: o.Secrets}

	// the selection: nil = everything
	var want map[string]bool
	hs := all
	if o.HostID != "" {
		i := slices.IndexFunc(all, func(h hosts.Host) bool { return h.ID == o.HostID })
		if i < 0 {
			return Doc{}, fmt.Errorf("host %s: %w", o.HostID, hosts.ErrNotFound)
		}
		h := all[i]
		hs = []hosts.Host{h}
		if why := skipHost(h, o.Names); why != "" {
			d.Skipped = []string{why}
			return d, nil
		}
		want = map[string]bool{h.AccessListID: true, h.CertificateID: true}
		for _, id := range h.Network.NetworkIDs {
			want[id] = true
		}
		for _, p := range profiles {
			if (h.ProxyProfileIDs == nil && p.Enabled) || slices.Contains(h.ProxyProfileIDs, p.ID) {
				want[p.ID] = true
			}
		}
		for _, c := range certList {
			if c.ID == h.CertificateID && c.DNSCredentialID != "" {
				want[c.DNSCredentialID] = true
			}
		}
		delete(want, "")
	}
	keep := func(id string) bool { return want == nil || want[id] }

	names := map[string]string{} // object ID → name in the document
	for _, n := range nets {
		names[n.ID] = n.Name
		if keep(n.ID) {
			d.Networks = append(d.Networks, Network{Name: n.Name, CIDRs: list(n.CIDRs)})
		}
	}
	for _, p := range profiles {
		names[p.ID] = p.Name
		if keep(p.ID) {
			d.ProxyProfiles = append(d.ProxyProfiles, ProxyProfile{
				Name: p.Name, Kind: p.Kind, Header: p.Header, CIDRs: list(p.CIDRs), Enabled: p.Enabled, AutoUpdate: p.AutoUpdate,
			})
		}
	}
	for _, al := range lists {
		names[al.ID] = al.Name
		if !keep(al.ID) {
			continue
		}
		var hashes map[string]string
		if o.Secrets {
			if hashes, err = src.AccessListHashes(ctx, al.ID); err != nil {
				return Doc{}, err
			}
		}
		out := AccessList{Name: al.Name, Satisfy: al.Satisfy, PassAuth: al.PassAuth}
		for _, u := range al.Users {
			out.Users = append(out.Users, AccessUser{Username: u.Username, PasswordHash: hashes[u.Username]})
		}
		for _, r := range al.Rules {
			out.Rules = append(out.Rules, IPRule{Action: r.Action, CIDR: r.CIDR})
		}
		d.AccessLists = append(d.AccessLists, out)
	}
	for _, c := range creds {
		names[c.ID] = c.Name
		if !keep(c.ID) {
			continue
		}
		out := DNSCredential{Name: c.Name, Provider: c.Provider, ValuesOmitted: !o.Secrets}
		if o.Secrets {
			if out.Values, err = src.DNSCredentialValues(ctx, c.ID); err != nil {
				return Doc{}, err
			}
		}
		d.DNSCredentials = append(d.DNSCredentials, out)
	}
	certNames := uniqueCertNames(certList)
	for _, c := range certList {
		names[c.ID] = certNames[c.ID]
		if !keep(c.ID) {
			continue
		}
		out := Certificate{
			Name: certNames[c.ID], Source: c.Source, Domains: list(c.Domains), Challenge: c.Challenge, Email: c.Email,
			Staging: c.Staging, KeyType: c.KeyType,
		}
		if c.DNSCredentialID != "" {
			if out.DNSCredential, err = nameOf(names, "DNS credential", c.DNSCredentialID); err != nil {
				return Doc{}, err
			}
		}
		if !c.NotAfter.IsZero() {
			t := c.NotAfter.UTC()
			out.NotAfter = &t
		}
		switch {
		case c.CertPEM == "":
		case o.Secrets:
			out.CertPEM = c.CertPEM
			if out.KeyPEM, err = src.CertificateKeyPEM(ctx, c.ID); err != nil {
				return Doc{}, err
			}
		default:
			out.PEMOmitted = true
		}
		d.Certificates = append(d.Certificates, out)
	}
	for _, h := range hs {
		if why := skipHost(h, o.Names); why != "" {
			d.Skipped = append(d.Skipped, why)
			continue
		}
		out, err := exportHost(h, names, o.Names, o.Secrets)
		if err != nil {
			return Doc{}, err
		}
		d.Hosts = append(d.Hosts, out)
	}
	return d, nil
}

// exportHost maps h; references become names (sites and apps through targets, which skipHost checked). Without
// secrets every snippet is left out. Proxy, site and app hosts carry their security header preset (none for "").
func exportHost(h hosts.Host, names map[string]string, targets *Names, secrets bool) (Host, error) {
	enabled := h.Enabled
	out := Host{
		Name: h.Name, Kind: string(h.Kind), Enabled: &enabled, Domains: list(h.Domains),
		Network: NetworkPolicy{Mode: h.Network.Mode, CIDRs: list(h.Network.CIDRs), Deny: h.Network.Deny},
		TLS: TLSOptions{
			ForceHTTPS: h.TLS.ForceHTTPS, HTTP2: h.TLS.HTTP2, HSTS: h.TLS.HSTS, HSTSSubdomains: h.TLS.HSTSSubdomains,
		},
		Privacy: h.Privacy, DeployEndpoint: h.DeployEndpoint, Snippet: h.Snippet,
	}
	if h.Kind == hosts.KindProxy || h.Kind == hosts.KindSite || h.Kind == hosts.KindApp {
		sh := h.SecurityHeaders
		if sh == "" {
			sh = securityHeadersNone
		}
		out.SecurityHeaders = &sh
		if h.CrowdSecAppSec {
			// written only when on, so documents of hosts without AppSec stay as before (absent keeps the stored value)
			on := true
			out.CrowdSecAppSec = &on
		}
		out.Limits = exportLimits(h.Limits)
	}
	if s := h.Site; s != nil {
		name, _ := targets.targetName(h)
		out.Site = &SiteRef{Site: name, SPA: s.SPA, CacheAssets: s.CacheAssets, Previews: s.Previews}
	}
	if a := h.App; a != nil {
		name, _ := targets.targetName(h)
		out.App = &AppRef{App: name, Websockets: a.Websockets, Previews: a.Previews}
	}
	if hp := h.Honeypot; hp != nil {
		out.Honeypot = &HoneypotRef{Response: hp.Response, Ban: hp.Ban, Status: hp.Status}
		if hp.SiteID != "" {
			out.Honeypot.Site, _ = targets.Name(KindSite, hp.SiteID)
		}
	}
	// a host's own answers (written only when set; a site the caller cannot read leaves the field out, which keeps
	// the stored answer on import)
	out.BlockResponse, out.LimitResponse = exportResponse(h.BlockResponse, targets), exportResponse(h.LimitResponse, targets)
	var err error
	if h.AccessListID != "" {
		if out.AccessList, err = nameOf(names, "access list", h.AccessListID); err != nil {
			return Host{}, err
		}
	}
	if h.CertificateID != "" {
		if out.Certificate, err = nameOf(names, "certificate", h.CertificateID); err != nil {
			return Host{}, err
		}
	}
	for _, id := range h.Network.NetworkIDs {
		n, err := nameOf(names, "network", id)
		if err != nil {
			return Host{}, err
		}
		out.Network.Networks = append(out.Network.Networks, n)
	}
	if h.ProxyProfileIDs != nil {
		ps := []string{}
		for _, id := range h.ProxyProfileIDs {
			n, err := nameOf(names, "proxy profile", id)
			if err != nil {
				return Host{}, err
			}
			ps = append(ps, n)
		}
		out.ProxyProfiles = &ps
	}
	hasSnippet := h.Snippet != ""
	if p := h.Proxy; p != nil {
		out.Proxy = &ProxyConfig{
			Scheme: p.Scheme, ForwardHost: p.Host, ForwardPort: p.Port,
			Websockets: p.Websockets, BlockExploits: p.BlockExploits, Caching: p.Caching,
		}
		for _, l := range p.Locations {
			hasSnippet = hasSnippet || l.Snippet != ""
			out.Proxy.Locations = append(out.Proxy.Locations, Location{
				Path: l.Path, Scheme: l.Scheme, ForwardHost: l.Host, ForwardPort: l.Port, Snippet: l.Snippet,
			})
		}
	}
	if r := h.Redirect; r != nil {
		out.Redirect = &RedirectConfig{Scheme: r.Scheme, Domain: r.Domain, Code: r.Code, PreservePath: r.PreservePath}
	}
	if s := h.Stream; s != nil {
		out.Stream = &StreamConfig{Port: s.Port, Protocol: s.Protocol, ForwardHost: s.Host, ForwardPort: s.ForwardPort}
	}
	if !secrets && hasSnippet {
		out.Snippet, out.SnippetOmitted = "", true
		if out.Proxy != nil {
			for i := range out.Proxy.Locations {
				out.Proxy.Locations[i].Snippet = ""
			}
		}
	}
	return out, nil
}

func nameOf(names map[string]string, what, id string) (string, error) {
	n, ok := names[id]
	if !ok {
		return "", fmt.Errorf("%s %s is referenced but does not exist", what, id)
	}
	return n, nil
}

// uniqueCertNames gives every certificate a name that no other certificate of the list has: the first one keeps
// its name, later ones with the same name get " (2)", " (3)", … (certificate names are not unique in npme, document
// references are by name). The import matches a renamed one by source and domains.
func uniqueCertNames(list []certs.Certificate) map[string]string {
	taken := map[string]bool{}
	for _, c := range list {
		taken[c.Name] = true
	}
	seen := map[string]bool{}
	out := make(map[string]string, len(list))
	for _, c := range list {
		name := c.Name
		if seen[name] {
			for n := 2; ; n++ {
				if cand := c.Name + " (" + strconv.Itoa(n) + ")"; !taken[cand] {
					name = cand
					break
				}
			}
			taken[name] = true
		}
		seen[name] = true
		out[c.ID] = name
	}
	return out
}

// list returns a copy of s, nil when s is empty (omitted in YAML, so a round trip compares equal).
func list(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return slices.Clone(s)
}

// exportResponse returns the document form of a host's own answer; nil without one, or when its site has no name the
// caller can read.
func exportResponse(r *hosts.Response, targets *Names) *ResponseRef {
	if r == nil || targets == nil {
		return nil
	}
	out := &ResponseRef{Kind: r.Kind, Status: r.Status, Body: r.Body}
	if r.SiteID != "" {
		name, ok := targets.Name(KindSite, r.SiteID)
		if !ok {
			return nil
		}
		out.Site = name
	}
	return out
}
