package hosts

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// acmePath is served by every host for ACME HTTP-01 challenges.
const acmePath = "/.well-known/acme-challenge"

// deployPath is served by hosts with DeployEndpoint.
const deployPath = "/api/deploy"

const (
	maxDomains      = 100
	maxLocations    = 50
	maxSnippetBytes = 64 << 10
	maxPathLen      = 256
	maxNameRunes    = 100
	maxPasswordLen  = 72 // bcrypt truncates silently beyond 72 bytes
	maxUsers        = 100
	maxRules        = 200
	maxCIDRs        = 500
	maxIDs          = 50
	maxDomainLen    = 253
)

// Allow-lists. Nothing that does not match reaches an nginx config.
var (
	// domainRe is applied after IDNA conversion to lowercase ASCII.
	domainRe = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$`)
	// hostnameRe is for forward, redirect and stream hosts. Underscores are allowed inside labels (Docker container names).
	hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?)*$`)
	// numericRe matches names of only digits and dots: inet_aton shorthands like 127.1 or 2130706433 that are not IP literals.
	numericRe  = regexp.MustCompile(`^[0-9.]+$`)
	pathRe     = regexp.MustCompile(`^/[A-Za-z0-9._~\-/]*$`)
	usernameRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	// idRe matches UUIDs and similar identifiers. Lower case only: nginx variable names are case-insensitive.
	idRe = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	// siteNameRe is the name of a static site (sites.ValidateName): the fleet default names the site of a response.
	siteNameRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

func inList(s string, list ...string) bool { return slices.Contains(list, s) }

func fieldIdx(base string, i int) string { return base + "[" + itoa(i) + "]" }

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	n := len(b)
	for ; i > 0; i /= 10 {
		n--
		b[n] = byte('0' + i%10)
	}
	return string(b[n:])
}

// NormalizeDomain trims spaces, lowercases and converts to punycode. A leading "*." is kept.
// Only plain spaces are trimmed, so a trailing newline stays and is rejected later.
func NormalizeDomain(field, s string) (string, error) {
	s = strings.Trim(s, " ")
	wild := strings.HasPrefix(s, "*.")
	if wild {
		s = s[2:]
	}
	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil {
		return "", invalid(field, "not a valid domain name")
	}
	ascii = strings.ToLower(ascii)
	if wild {
		ascii = "*." + ascii
	}
	return ascii, nil
}

// ValidDomain checks an already normalized domain (see NormalizeDomain) against the allow-list.
func ValidDomain(field, s string) error {
	if len(s) > maxDomainLen || !domainRe.MatchString(s) {
		return invalid(field, "not a valid domain name")
	}
	return nil
}

// normalizeHost trims spaces and lowercases; non-ASCII names are converted to punycode. IP literals are canonicalized.
func normalizeHost(field, s string) (string, error) {
	s = strings.ToLower(strings.Trim(s, " "))
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return a.String(), nil
	}
	for _, r := range s {
		if r > unicode.MaxASCII {
			ascii, err := idna.Lookup.ToASCII(s)
			if err != nil {
				return "", invalid(field, "not a valid host name or IP address")
			}
			return strings.ToLower(ascii), nil
		}
	}
	return s, nil
}

func validHost(field, s string) error {
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return invalid(field, "IP address zones are not allowed")
		}
		return nil
	}
	if numericRe.MatchString(s) {
		return invalid(field, "a numeric host must be a full IP address")
	}
	if len(s) > maxDomainLen || !hostnameRe.MatchString(s) {
		return invalid(field, "must be an IP address or a host name")
	}
	return nil
}

// validUpstreamHost is validHost for proxy_pass targets: nginx reads the host "unix" as a unix socket path.
func validUpstreamHost(field, s string) error {
	if strings.EqualFold(s, "unix") {
		return invalid(field, "unix is not allowed as a host name")
	}
	return validHost(field, s)
}

func validPort(field string, p int) error {
	if p < 1 || p > 65535 {
		return invalid(field, "port must be between 1 and 65535")
	}
	return nil
}

func validCIDR(field, s string) error {
	if _, err := netip.ParsePrefix(s); err != nil {
		return invalid(field, "not a valid CIDR")
	}
	return nil
}

func validCIDRs(field string, cidrs []string) error {
	if len(cidrs) > maxCIDRs {
		return invalid(field, "at most 500 CIDRs")
	}
	for i, c := range cidrs {
		if err := validCIDR(fieldIdx(field, i), c); err != nil {
			return err
		}
	}
	return nil
}

func canonicalCIDRs(field string, cidrs []string) ([]string, error) {
	if len(cidrs) == 0 {
		return cidrs, nil
	}
	if len(cidrs) > maxCIDRs {
		return nil, invalid(field, "at most 500 CIDRs")
	}
	out := make([]string, 0, len(cidrs))
	for i, c := range cidrs {
		p, err := netip.ParsePrefix(strings.Trim(c, " "))
		if err != nil {
			return nil, invalid(fieldIdx(field, i), "not a valid CIDR")
		}
		out = append(out, p.Masked().String())
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func validSnippet(field, s string) error {
	if len(s) > maxSnippetBytes {
		return invalid(field, "must be at most 64 KiB")
	}
	if strings.ContainsRune(s, 0) {
		return invalid(field, "must not contain NUL bytes")
	}
	return nil
}

func validName(name string) error {
	n := utf8.RuneCountInString(name)
	if strings.Trim(name, " ") == "" || n < 1 || n > maxNameRunes || !utf8.ValidString(name) {
		return invalid("name", "must be 1 to 100 characters")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return invalid("name", "must not contain control characters")
		}
	}
	return nil
}

func validID(field, s string) error {
	if !idRe.MatchString(s) {
		return invalid(field, "not a valid id")
	}
	return nil
}

func validOptionalID(field, s string) error {
	if s == "" {
		return nil
	}
	return validID(field, s)
}

// Normalize trims and canonicalizes the host (domains to lowercase punycode, sorted and deduplicated;
// CIDRs in canonical masked form, sorted and deduplicated) and then validates it.
func (h *Host) Normalize() error {
	h.Name = strings.TrimSpace(h.Name)
	if len(h.Domains) > maxDomains {
		return invalid("domains", "must contain 1 to 100 domains")
	}
	if len(h.Domains) > 0 {
		out := make([]string, 0, len(h.Domains))
		for i, d := range h.Domains {
			n, err := NormalizeDomain(fieldIdx("domains", i), d)
			if err != nil {
				return err
			}
			out = append(out, n)
		}
		slices.Sort(out)
		h.Domains = slices.Compact(out)
	}
	var err error
	if h.Proxy != nil {
		if h.Proxy.Host, err = normalizeHost("proxy.forward_host", h.Proxy.Host); err != nil {
			return err
		}
		for i := range h.Proxy.Locations {
			l := &h.Proxy.Locations[i]
			if l.Host, err = normalizeHost("proxy.locations["+itoa(i)+"].forward_host", l.Host); err != nil {
				return err
			}
		}
	}
	if h.Redirect != nil {
		if h.Redirect.Domain, err = normalizeHost("redirect.domain", h.Redirect.Domain); err != nil {
			return err
		}
	}
	if h.Stream != nil {
		if h.Stream.Host, err = normalizeHost("stream.forward_host", h.Stream.Host); err != nil {
			return err
		}
	}
	if h.Network.CIDRs, err = canonicalCIDRs("network.cidrs", h.Network.CIDRs); err != nil {
		return err
	}
	if h.Kind != KindStream && h.Network.Deny == "" {
		h.Network.Deny = "403"
	}
	if h.Kind == KindHoneypot {
		h.normalizeHoneypot()
	}
	if err := h.normalizeResponses(); err != nil {
		return err
	}
	if h.Network.Mode == "" && h.previewHost() { // previews are for the owner's network unless widened
		h.Network.Mode = "local"
	}
	return h.Validate()
}

// normalizeHoneypot fills the defaults of a honeypot host (Ruling R16): an empty config answers close and bans for the
// scanner's block duration, an empty network mode is everyone, and the privacy level is always full (the address of
// every request is stored; the input is ignored).
func (h *Host) normalizeHoneypot() {
	hp := HoneypotConfig{}
	if h.Honeypot != nil {
		hp = *h.Honeypot
	}
	if hp.Response == "" {
		hp.Response = HoneypotClose
	}
	if hp.Ban == "" {
		hp.Ban = HoneypotBanRule
	}
	if hp.Response != HoneypotSite {
		hp.Status, hp.SiteID = 0, ""
	} else if hp.Status == 0 {
		hp.Status = 200
	}
	h.Honeypot = &hp
	if h.Network.Mode == "" {
		h.Network.Mode = "everyone"
	}
	h.Privacy = "full"
}

// validHoneypot checks what a honeypot host may not have: a wildcard domain (a honeypot names exact trap domains), a
// snippet, an access list, a network other than everyone, the force-HTTPS redirect and HSTS (the first plain request
// must be answered and logged). Security headers, AppSec, a deploy endpoint and previews are refused by the general
// rules.
func (h *Host) validHoneypot() error {
	hp := h.Honeypot
	if !inList(hp.Response, HoneypotClose, HoneypotNotFound, HoneypotItWorks, HoneypotSite) {
		return invalid("honeypot.response", "must be close, not_found, it_works or site")
	}
	if hp.Response == HoneypotSite {
		if err := validID("honeypot.site_id", hp.SiteID); err != nil {
			return invalid("honeypot.site_id", "required for the response site: the static site the honeypot answers with")
		}
		if hp.Status != 200 && (hp.Status < 400 || hp.Status > 599 || hp.Status == 444 || hp.Status == 499) {
			return invalid("honeypot.status", "must be 200 or between 400 and 599 (not 444 or 499)")
		}
	} else if hp.Status != 0 || hp.SiteID != "" {
		return invalid("honeypot.site_id", "status and site are only allowed with the response site")
	}
	if !inList(hp.Ban, HoneypotBanRule, HoneypotBanEver) {
		return invalid("honeypot.ban", "must be scanner or forever")
	}
	for i, d := range h.Domains {
		if strings.HasPrefix(d, "*.") {
			return invalid(fieldIdx("domains", i), "a honeypot host cannot have a wildcard domain")
		}
	}
	switch {
	case h.Snippet != "":
		return invalid("snippet", "not allowed for honeypot hosts")
	case h.AccessListID != "":
		return invalid("access_list_id", "not allowed for honeypot hosts")
	case h.Network.Mode != "everyone":
		return invalid("network.mode", "a honeypot host must be reachable by everyone")
	case h.TLS.ForceHTTPS:
		return invalid("tls.force_https", "not allowed for honeypot hosts: the first plain HTTP request must be answered")
	case h.TLS.HSTS:
		return invalid("tls.hsts", "not allowed for honeypot hosts")
	}
	return nil
}

// previewHost reports whether the host serves preview versions (site.previews or app.previews).
func (h *Host) previewHost() bool {
	return (h.Site != nil && h.Site.Previews) || (h.App != nil && h.App.Previews)
}

// validPreviewDomains checks the domains of a preview host: exactly one wildcard domain *.<preview domain> with at
// least two labels after "*.", so <slug>.<preview domain> names one preview.
func validPreviewDomains(domains []string) error {
	if len(domains) != 1 || !strings.HasPrefix(domains[0], "*.") || !strings.Contains(domains[0][2:], ".") {
		return invalid("domains", "a preview host needs exactly one wildcard domain *.<preview domain> with at least two labels after *. (for example *.preview.example.com)")
	}
	return nil
}

// Validate checks the host against the allow-lists. Call Normalize first for user input.
func (h *Host) Validate() error {
	if err := validOptionalID("id", h.ID); err != nil {
		return err
	}
	if err := validName(h.Name); err != nil {
		return err
	}
	if !inList(string(h.Kind), "proxy", "redirect", "stream", "dead", "admin", "status", "site", "app", "honeypot") {
		return invalid("kind", "must be proxy, redirect, stream, dead, admin, status, site, app or honeypot")
	}
	if err := validSnippet("snippet", h.Snippet); err != nil {
		return err
	}
	if h.Privacy != "" && !slices.Contains(PrivacyLevels, h.Privacy) {
		return invalid("privacy", "must be empty, full, anonymize_after, anonymous, no_ip or off")
	}
	if h.SecurityHeaders != "" {
		if !inList(h.SecurityHeaders, SecurityHeadersBasic, SecurityHeadersStrict) {
			return invalid("security_headers", "must be none, basic or strict")
		}
		if !inList(string(h.Kind), "proxy", "site", "app") {
			return invalid("security_headers", "only proxy, site and app hosts send security headers")
		}
	}
	if h.CrowdSecAppSec && !inList(string(h.Kind), "proxy", "site", "app") {
		return invalid("crowdsec_appsec", "only proxy, site and app hosts can use CrowdSec AppSec")
	}
	if err := h.validLimits(); err != nil {
		return err
	}
	if err := h.validResponses(); err != nil {
		return err
	}

	// exactly the matching config
	if (h.Kind == KindProxy) != (h.Proxy != nil) {
		return invalid("proxy", "must be set if and only if kind is proxy")
	}
	if (h.Kind == KindRedirect) != (h.Redirect != nil) {
		return invalid("redirect", "must be set if and only if kind is redirect")
	}
	if (h.Kind == KindStream) != (h.Stream != nil) {
		return invalid("stream", "must be set if and only if kind is stream")
	}
	if (h.Kind == KindSite) != (h.Site != nil) {
		return invalid("site", "must be set if and only if kind is site")
	}
	if (h.Kind == KindApp) != (h.App != nil) {
		return invalid("app", "must be set if and only if kind is app")
	}
	if (h.Kind == KindHoneypot) != (h.Honeypot != nil) {
		return invalid("honeypot", "must be set if and only if kind is honeypot")
	}

	if h.Kind == KindStream {
		if len(h.Domains) != 0 {
			return invalid("domains", "must be empty for stream hosts")
		}
		if h.AccessListID != "" {
			return invalid("access_list_id", "not allowed for stream hosts")
		}
		if h.CertificateID != "" {
			return invalid("certificate_id", "not allowed for stream hosts")
		}
		if h.TLS != (TLSOptions{}) {
			return invalid("tls", "not allowed for stream hosts")
		}
		if h.Privacy != "" {
			return invalid("privacy", "not allowed for stream hosts (streams are not tracked)")
		}
	} else {
		if len(h.Domains) < 1 || len(h.Domains) > maxDomains {
			return invalid("domains", "must contain 1 to 100 domains")
		}
		if h.previewHost() {
			if err := validPreviewDomains(h.Domains); err != nil {
				return err
			}
		}
		for i, d := range h.Domains {
			if err := ValidDomain(fieldIdx("domains", i), d); err != nil {
				return err
			}
		}
	}

	switch {
	case h.Proxy != nil:
		if err := h.Proxy.validate(); err != nil {
			return err
		}
	case h.Redirect != nil:
		if err := h.Redirect.validate(); err != nil {
			return err
		}
	case h.Stream != nil:
		if err := h.Stream.validate(); err != nil {
			return err
		}
	case h.Site != nil:
		if err := validID("site.site_id", h.Site.SiteID); err != nil {
			return err
		}
	case h.App != nil:
		if err := validID("app.app_id", h.App.AppID); err != nil {
			return err
		}
	case h.Honeypot != nil:
		if err := h.validHoneypot(); err != nil {
			return err
		}
	}
	if h.DeployEndpoint {
		if h.previewHost() {
			return invalid("deploy_endpoint", "not allowed on a preview host: turn it on for a host with a normal domain")
		}
		if !inList(string(h.Kind), "proxy", "site", "app", "dead") {
			return invalid("deploy_endpoint", "only proxy, site, app and 404 hosts can have a deploy endpoint")
		}
		if h.CertificateID == "" {
			return invalid("deploy_endpoint", "needs a certificate: the deploy token must not travel over plain HTTP")
		}
		if h.Proxy != nil {
			for i, l := range h.Proxy.Locations {
				if l.Path == deployPath {
					return invalid("proxy.locations["+itoa(i)+"].path", "%s is the deploy endpoint of this host", deployPath)
				}
			}
		}
	}

	if h.AccessListID != "" {
		if err := validID("access_list_id", h.AccessListID); err != nil {
			return err
		}
	}
	if err := validOptionalID("certificate_id", h.CertificateID); err != nil {
		return err
	}
	if h.Kind == KindAdmin && h.CertificateID == "" {
		return invalid("certificate_id", "required for admin hosts")
	}
	if h.CertificateID == "" {
		switch {
		case h.TLS.ForceHTTPS:
			return invalid("tls.force_https", "needs a certificate_id")
		case h.TLS.HSTS:
			return invalid("tls.hsts", "needs a certificate_id")
		case h.TLS.HSTSSubdomains:
			return invalid("tls.hsts_subdomains", "needs a certificate_id")
		}
	}
	if h.TLS.HSTSSubdomains && !h.TLS.HSTS {
		return invalid("tls.hsts_subdomains", "needs hsts")
	}
	if len(h.ProxyProfileIDs) > maxIDs {
		return invalid("proxy_profile_ids", "at most 50 profiles")
	}
	for i, id := range h.ProxyProfileIDs {
		if err := validID(fieldIdx("proxy_profile_ids", i), id); err != nil {
			return err
		}
	}
	return h.Network.validate()
}

func (p *ProxyConfig) validate() error {
	if !inList(p.Scheme, "http", "https") {
		return invalid("proxy.scheme", "must be http or https")
	}
	if err := validUpstreamHost("proxy.forward_host", p.Host); err != nil {
		return err
	}
	if err := validPort("proxy.forward_port", p.Port); err != nil {
		return err
	}
	if len(p.Locations) > maxLocations {
		return invalid("proxy.locations", "at most 50 locations")
	}
	paths := map[string]bool{}
	for i := range p.Locations {
		l := &p.Locations[i]
		f := "proxy.locations[" + itoa(i) + "]"
		if len(l.Path) > maxPathLen || !pathRe.MatchString(l.Path) {
			return invalid(f+".path", "must start with / and contain only letters, digits and ._~-/ (max 256)")
		}
		if l.Path == acmePath || strings.HasPrefix(l.Path, acmePath+"/") {
			return invalid(f+".path", "%s is reserved for certificate validation", acmePath)
		}
		if l.Path == "/" {
			return invalid(f+".path", "/ is the default location of the host")
		}
		if paths[l.Path] {
			return invalid(f+".path", "duplicate path")
		}
		paths[l.Path] = true
		if l.Host != "" || l.Scheme != "" || l.Port != 0 {
			if !inList(l.Scheme, "http", "https") {
				return invalid(f+".scheme", "must be http or https")
			}
			if err := validUpstreamHost(f+".forward_host", l.Host); err != nil {
				return err
			}
			if err := validPort(f+".forward_port", l.Port); err != nil {
				return err
			}
		}
		if err := validSnippet(f+".snippet", l.Snippet); err != nil {
			return err
		}
	}
	return nil
}

func (r *RedirectConfig) validate() error {
	if !inList(r.Scheme, "auto", "http", "https") {
		return invalid("redirect.scheme", "must be auto, http or https")
	}
	if err := validHost("redirect.domain", r.Domain); err != nil {
		return err
	}
	if r.Code != 301 && r.Code != 302 && r.Code != 307 && r.Code != 308 {
		return invalid("redirect.code", "must be 301, 302, 307 or 308")
	}
	return nil
}

func (s *StreamConfig) validate() error {
	if err := validPort("stream.port", s.Port); err != nil {
		return err
	}
	if !inList(s.Protocol, "tcp", "udp", "both") {
		return invalid("stream.protocol", "must be tcp, udp or both")
	}
	if err := validUpstreamHost("stream.forward_host", s.Host); err != nil {
		return err
	}
	return validPort("stream.forward_port", s.ForwardPort)
}

// validate checks the policy. Deny is always validated; streams ignore it when rendering (they always close).
func (n *NetworkPolicy) validate() error {
	if !inList(n.Mode, "everyone", "local", "vpn", "custom") {
		return invalid("network.mode", "must be everyone, local, vpn or custom")
	}
	if !inList(n.Deny, "", "403", "404", "close") {
		return invalid("network.deny", "must be 403, 404 or close")
	}
	if n.Mode == "custom" {
		if len(n.NetworkIDs) == 0 && len(n.CIDRs) == 0 {
			return invalid("network.network_ids", "custom mode needs at least one network or CIDR")
		}
	} else if len(n.NetworkIDs) > 0 || len(n.CIDRs) > 0 {
		return invalid("network.mode", "networks and CIDRs are only allowed in custom mode")
	}
	if len(n.NetworkIDs) > maxIDs {
		return invalid("network.network_ids", "at most 50 networks")
	}
	for i, id := range n.NetworkIDs {
		if err := validID(fieldIdx("network.network_ids", i), id); err != nil {
			return err
		}
	}
	return validCIDRs("network.cidrs", n.CIDRs)
}

// Validate checks the access list. Each user needs a valid username and either a Password or a PasswordHash.
func (a *AccessList) Validate() error {
	a.Name = strings.Trim(a.Name, " ")
	if err := validOptionalID("id", a.ID); err != nil {
		return err
	}
	if len(a.Users) > maxUsers {
		return invalid("access_list.users", "at most 100 users")
	}
	if len(a.Rules) > maxRules {
		return invalid("access_list.rules", "at most 200 rules")
	}
	if err := validName(a.Name); err != nil {
		return err
	}
	if !inList(a.Satisfy, "all", "any") {
		return invalid("access_list.satisfy", "must be all or any")
	}
	seen := map[string]bool{}
	for i, u := range a.Users {
		f := "access_list.users[" + itoa(i) + "]"
		if !usernameRe.MatchString(u.Username) {
			return invalid(f+".username", "must be 1 to 64 characters of letters, digits and ._@-")
		}
		if seen[u.Username] {
			return invalid(f+".username", "duplicate username")
		}
		seen[u.Username] = true
		if len(u.Password) > maxPasswordLen {
			return invalid(f+".password", "must be at most 72 bytes")
		}
		if u.Password == "" && u.PasswordHash == "" {
			return invalid(f+".password", "required")
		}
		if strings.ContainsFunc(u.PasswordHash, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) || r == ':' }) {
			return invalid(f+".password_hash", "contains forbidden characters")
		}
	}
	for i, r := range a.Rules {
		f := "access_list.rules[" + itoa(i) + "]"
		if !inList(r.Action, "allow", "deny") {
			return invalid(f+".action", "must be allow or deny")
		}
		if err := validCIDR(f+".cidr", r.CIDR); err != nil {
			return err
		}
	}
	return nil
}

// Validate checks the network.
func (n *Network) Validate() error {
	n.Name = strings.Trim(n.Name, " ")
	if err := validOptionalID("id", n.ID); err != nil {
		return err
	}
	if err := validName(n.Name); err != nil {
		return err
	}
	return validCIDRs("cidrs", n.CIDRs)
}

// Validate checks the proxy profile. An enabled profile needs at least one CIDR.
func (p *ProxyProfile) Validate() error {
	p.Name = strings.Trim(p.Name, " ")
	if err := validOptionalID("id", p.ID); err != nil {
		return err
	}
	if err := validName(p.Name); err != nil {
		return err
	}
	if !inList(p.Kind, "cloudflare", "cloudflare_tunnel", "generic", "custom") {
		return invalid("kind", "must be cloudflare, cloudflare_tunnel, generic or custom")
	}
	if !inList(p.Header, "CF-Connecting-IP", "X-Forwarded-For", "X-Real-IP") {
		return invalid("header", "must be CF-Connecting-IP, X-Forwarded-For or X-Real-IP")
	}
	if p.Enabled && len(p.CIDRs) == 0 {
		return invalid("cidrs", "an enabled profile needs at least one CIDR")
	}
	return validCIDRs("cidrs", p.CIDRs)
}

// validLimits checks the DoS limits: only proxy, site and app hosts set them (every other kind inherits, which renders
// nothing), a mode of inherit, off or own, values only with own and inside the bounds, and no upstream concurrency on a
// site host (it has no upstream).
func (h *Host) validLimits() error {
	l := h.Limits
	if l.IsZero() {
		return nil
	}
	if !inList(string(h.Kind), "proxy", "site", "app") {
		return invalid("limits", "only proxy, site and app hosts have limits")
	}
	if h.Kind == KindSite && !l.UpstreamConcurrency.IsInherit() {
		return invalid("limits.upstream_concurrency", "a site host has no upstream")
	}
	check := func(field string, s LimitSetting, max int, burst bool) error {
		if !inList(s.Mode, "", LimitInherit, LimitOff, LimitOwn) {
			return invalid(field+".mode", "must be inherit, off or own")
		}
		if s.Mode != LimitOwn {
			if s.Value != 0 || s.Burst != 0 {
				return invalid(field, "value and burst are only allowed with mode own")
			}
			return nil
		}
		if s.Value < 1 || s.Value > max {
			return invalid(field+".value", "must be between 1 and %d", max)
		}
		if !burst && s.Burst != 0 {
			return invalid(field+".burst", "only the request rate has a burst")
		}
		if s.Burst < 0 || s.Burst > MaxLimitBurst {
			return invalid(field+".burst", "must be between 0 and %d", MaxLimitBurst)
		}
		return nil
	}
	if err := check("limits.rate", l.Rate, MaxLimitRate, true); err != nil {
		return err
	}
	if err := check("limits.upstream_concurrency", l.UpstreamConcurrency, MaxLimitConns, false); err != nil {
		return err
	}
	return check("limits.conn_per_address", l.ConnPerAddress, MaxLimitConns, false)
}
