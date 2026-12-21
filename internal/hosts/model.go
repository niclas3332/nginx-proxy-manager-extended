// Package hosts holds the data model of nginx hosts and their strict validation.
// Everything that can reach an nginx config file must pass the allow-lists in validate.go.
package hosts

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/adminnet"
)

// Kind is the type of a host.
type Kind string

const (
	KindProxy    Kind = "proxy"
	KindRedirect Kind = "redirect"
	KindStream   Kind = "stream"
	KindDead     Kind = "dead"
	// KindAdmin serves the admin API through nginx (at most one; needs a certificate).
	KindAdmin Kind = "admin"
	// KindStatus serves a public uptime status page through nginx.
	KindStatus Kind = "status"
	// KindSite serves the active version of a static site.
	KindSite Kind = "site"
	// KindApp serves a Node.js or PHP app (proxy_pass or FastCGI to its instance, gated by its health marker).
	KindApp Kind = "app"
	// KindHoneypot is a trap host that is never linked: it answers with a fixed response and every request to it bans
	// the address at once (scanner rule honeypot).
	KindHoneypot Kind = "honeypot"
)

// Honeypot responses (HoneypotConfig.Response) and ban durations (HoneypotConfig.Ban).
const (
	HoneypotClose    = "close"     // nginx closes the connection without an answer (444)
	HoneypotNotFound = "not_found" // 404
	HoneypotItWorks  = "it_works"  // 200 with a tiny "It works!" page
	HoneypotSite     = "site"      // a static site of this instance with HoneypotConfig.Status (default 200)
	HoneypotBanRule  = "scanner"   // the scanner's block duration with its escalation
	HoneypotBanEver  = "forever"   // until unblocked
)

// HoneypotConfig is the answer of a honeypot host and how long a request to it bans the address. The JSON tags are the
// stored form inside hosts.config_json (key "Honeypot").
type HoneypotConfig struct {
	Response string `json:"response"`
	Ban      string `json:"ban"`
	// Status (200 or 400–599, default 200) and SiteID are set only with the response site.
	Status int    `json:"status,omitempty"`
	SiteID string `json:"site_id,omitempty"`
}

// Host is one nginx host. Exactly one of Proxy, Redirect, Stream, Site, App, Honeypot is set, matching Kind (none for
// KindDead, KindAdmin and KindStatus).
type Host struct {
	ID, Name string
	Kind     Kind
	Enabled  bool
	// Domains: proxy, redirect, dead, admin, status, site, app: 1..100; stream: none.
	Domains  []string
	Proxy    *ProxyConfig
	Redirect *RedirectConfig
	Stream   *StreamConfig
	Site     *SiteConfig
	App      *AppConfig      `json:"app,omitempty"`
	Honeypot *HoneypotConfig `json:"honeypot,omitempty"`
	// DeployEndpoint serves POST /api/deploy of this host (kinds proxy, site, app and dead; needs a CertificateID).
	DeployEndpoint bool
	// Snippet is raw nginx text inside the server block, at most 64 KiB.
	Snippet string
	// AccessListID is "" for none; not allowed for stream.
	AccessListID string
	Network      NetworkPolicy
	// ProxyProfileIDs: nil = all enabled profiles; empty = none.
	ProxyProfileIDs []string
	// CertificateID is "" for none; not allowed for stream, required for admin. TLS is rendered only once the
	// certificate has a PEM. An admin host ignores TLS: it always forces HTTPS with HTTP/2 and HSTS.
	CertificateID string
	TLS           TLSOptions
	// Privacy is the analytics privacy level (one of PrivacyLevels); "" = use the global setting. Stream hosts: only "".
	Privacy string
	// SecurityHeaders is the security header preset nginx adds to every response: "" (none), basic or strict. Only
	// proxy, site and app hosts.
	SecurityHeaders string
	// CrowdSecAppSec checks every request with the CrowdSec AppSec component before it is served (proxy, site and app
	// hosts; stored in config_json).
	CrowdSecAppSec bool
	// Limits are the DoS limits of the host (proxy, site and app hosts; stored in config_json): each one inherits the
	// global default (the scanner rule request_rate), is off, or has an own value.
	Limits HostLimits
	// BlockResponse is the answer of this host to a blocked address and LimitResponse to a request its DoS limits
	// refuse (stored in config_json); nil = the instance setting (BlockResponseKinds, LimitResponseKinds).
	BlockResponse, LimitResponse *Response
	CreatedAt, UpdatedAt         time.Time
}

// Limit modes (LimitSetting.Mode). "" is inherit.
const (
	LimitInherit = "inherit"
	LimitOff     = "off"
	LimitOwn     = "own"
)

// Bounds of the host limits (own values) and of the global defaults.
const (
	MaxLimitRate  = 10000  // requests per second per address
	MaxLimitBurst = 100000 // requests above the rate an address may send at once
	MaxLimitConns = 10000  // connections (upstream concurrency, connections per address)
)

// LimitSetting is one DoS limit of a host: Mode inherit ("" too) uses the global default, off sets no limit, own uses
// Value (and Burst for the request rate). Value and Burst are only set with own.
type LimitSetting struct {
	Mode  string `json:"mode,omitempty"`
	Value int    `json:"value,omitempty"`
	Burst int    `json:"burst,omitempty"`
}

// HostLimits are the DoS limits of a host: the request rate per address, the concurrent requests to the upstream
// (proxy and app hosts) and the connections per address.
type HostLimits struct {
	Rate                LimitSetting `json:"rate"`
	UpstreamConcurrency LimitSetting `json:"upstream_concurrency"`
	ConnPerAddress      LimitSetting `json:"conn_per_address"`
}

// IsInherit reports whether s uses the global default.
func (s LimitSetting) IsInherit() bool { return s.Mode == "" || s.Mode == LimitInherit }

// IsZero reports whether every limit inherits without values (the default of every host).
func (l HostLimits) IsZero() bool {
	z := func(s LimitSetting) bool { return s.IsInherit() && s.Value == 0 && s.Burst == 0 }
	return z(l.Rate) && z(l.UpstreamConcurrency) && z(l.ConnPerAddress)
}

// Security header presets (Host.SecurityHeaders; "" = none).
const (
	SecurityHeadersBasic  = "basic"
	SecurityHeadersStrict = "strict"
)

// PrivacyLevels are the analytics privacy levels a host can override the global setting with.
var PrivacyLevels = []string{"full", "anonymize_after", "anonymous", "no_ip", "off"}

// TLSOptions are the HTTPS settings of a host. ForceHTTPS, HSTS and HSTSSubdomains need a CertificateID,
// HSTSSubdomains needs HSTS. The JSON tags are the stored form (hosts.tls_json).
type TLSOptions struct {
	ForceHTTPS     bool `json:"force_https"`
	HTTP2          bool `json:"http2"`
	HSTS           bool `json:"hsts"`
	HSTSSubdomains bool `json:"hsts_subdomains"`
}

// ProxyConfig forwards requests to an upstream. Scheme is http or https.
type ProxyConfig struct {
	Scheme                             string
	Host                               string
	Port                               int
	Websockets, BlockExploits, Caching bool
	Locations                          []Location // at most 50
}

// Location overrides the upstream or adds a snippet for one path. If Host, Scheme or Port is set, all three must be valid.
type Location struct {
	Path         string
	Scheme, Host string
	Port         int
	Snippet      string
}

// RedirectConfig redirects to Domain. Scheme is auto, http or https; Code is 301, 302, 307 or 308.
type RedirectConfig struct {
	Scheme       string
	Domain       string
	Code         int
	PreservePath bool
}

// StreamConfig forwards a TCP/UDP port. Protocol is tcp, udp or both.
type StreamConfig struct {
	Port        int
	Protocol    string
	Host        string
	ForwardPort int
}

// SiteConfig serves the static site SiteID. SPA answers unknown paths with index.html; CacheAssets lets browsers
// cache hashed assets for a year. Previews serves the site's preview versions instead of the live one: the leftmost
// label of the host's one wildcard domain names the preview (<SitesDir>/<site id>/previews/<slug>). The JSON tags
// are the stored form inside hosts.config_json (key "Site").
type SiteConfig struct {
	SiteID      string `json:"site_id"`
	SPA         bool   `json:"spa,omitempty"`
	CacheAssets bool   `json:"cache_assets"`
	Previews    bool   `json:"previews,omitempty"`
}

// AppConfig serves the app AppID. Websockets forwards Upgrade requests (Node apps). Previews serves the app's
// preview instances instead of the production one (by the leftmost label of the host's one wildcard domain). The
// JSON tags are the stored form inside hosts.config_json (key "App").
type AppConfig struct {
	AppID      string `json:"app_id"`
	Websockets bool   `json:"websockets"`
	Previews   bool   `json:"previews,omitempty"`
}

// AppTarget is what nginx needs of an app (table apps): the port of its active instance (0 = none), the runtime
// (node or php), the active version ("" = none) and, for PHP, the document root relative to the version's app
// folder and the upload limit in MiB, for Node.js the largest request body in MiB (MaxBodyMB, 0 = nginx's default
// of 1). Previews are the app's previews with a port and a version, by slug (P14).
type AppTarget struct {
	Port                    int
	Runtime                 string
	VersionID, DocumentRoot string
	UploadMaxMB             int
	MaxBodyMB               int
	Previews                []AppPreview
}

// AppPreview is one preview instance of an app (table app_previews): nginx routes <slug>.<preview domain> to Port
// while the marker <RunDir>/apps/<app id>~<slug>.up exists. A PHP preview serves its own copy of the version,
// <AppsDir>/<app id>/previews/<slug>/versions/<VersionID>/app.
type AppPreview struct {
	Slug      string
	Port      int
	VersionID string
}

// NetworkPolicy says who may reach a host. Mode is everyone, local, vpn or custom; Deny is 403, 404 or close.
type NetworkPolicy struct {
	Mode       string
	NetworkIDs []string
	CIDRs      []string
	Deny       string
}

// AccessList is HTTP basic auth plus IP rules. Satisfy is all or any.
type AccessList struct {
	ID, Name             string
	Satisfy              string
	PassAuth             bool
	Users                []BasicUser
	Rules                []IPRule
	CreatedAt, UpdatedAt time.Time
}

// BasicUser is one basic auth user. Password is input only: the service hashes it, it is never stored or returned.
type BasicUser struct {
	Username, PasswordHash string
	Password               string
}

// IPRule allows or denies a CIDR.
type IPRule struct {
	Action string // allow|deny
	CIDR   string
}

// Network is a named set of CIDRs.
type Network struct {
	ID, Name             string
	CIDRs                []string
	CreatedAt, UpdatedAt time.Time
}

// ProxyProfile describes trusted proxies in front of npme. Kind is cloudflare, cloudflare_tunnel, generic or custom;
// Header is CF-Connecting-IP, X-Forwarded-For or X-Real-IP.
type ProxyProfile struct {
	ID, Name             string
	Kind                 string
	Header               string
	CIDRs                []string
	Enabled, AutoUpdate  bool
	CreatedAt, UpdatedAt time.Time
}

// State is the complete set of objects a config is rendered from.
type State struct {
	Hosts       []Host
	AccessLists []AccessList
	Networks    []Network
	Profiles    []ProxyProfile
	// ReadyCerts holds the IDs of certificates that have a PEM. Hosts with other certificate IDs render HTTP-only.
	ReadyCerts map[string]bool
	// Apps maps app IDs to their targets. An app host whose app has no port or version answers 503.
	Apps map[string]AppTarget
	// Limits are the global DoS defaults (not stored with the hosts: the proxy service sets them from the scanner rule
	// request_rate before every render).
	Limits GlobalLimits
	// Responses are the instance's answers to a blocked address and a limited request (not stored with the hosts: the
	// proxy service sets its own setting or the fleet default before every render). A zero value is DefaultResponses.
	Responses Responses
	// OwnResponses is the instance's own setting, also while the fleet default is used (the sites it names are in use).
	OwnResponses Responses
	// Sites maps the IDs of the static sites to their names (table sites): a response with a site needs its folder, the
	// fleet default names its site.
	Sites map[string]string
}

// GlobalLimits are the global DoS defaults nginx renders (nginx.Limits). Enabled turns the shared request rate (Rate
// requests per second per address and host, Burst) on for every host that inherits it; UpstreamConcurrency and
// ConnPerAddress are the defaults of the host limits that inherit (0 = off); Total adds the instance-wide rate per
// address (TotalRate, TotalBurst) to every rate-limited server.
type GlobalLimits struct {
	Enabled               bool
	Rate, Burst           int
	UpstreamConcurrency   int
	ConnPerAddress        int
	Total                 bool
	TotalRate, TotalBurst int
}

// LocalCIDRs are the private, loopback and link-local ranges (a copy of adminnet.DefaultCIDRs).
var LocalCIDRs = slices.Clone(adminnet.DefaultCIDRs)

// VPNCIDRs are the CGNAT range and the Tailscale IPv6 range.
var VPNCIDRs = []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"}

// ErrInvalid is wrapped by every ValidationError.
var ErrInvalid = errors.New("invalid input")

// ValidationError names the invalid field (JSON-style path, e.g. proxy.locations[0].path) and the reason.
type ValidationError struct {
	Field, Reason string
}

func (e *ValidationError) Error() string { return e.Field + ": " + e.Reason }

// Unwrap makes errors.Is(err, ErrInvalid) true.
func (e *ValidationError) Unwrap() error { return ErrInvalid }

func invalid(field, format string, args ...any) error {
	return &ValidationError{Field: field, Reason: fmt.Sprintf(format, args...)}
}
