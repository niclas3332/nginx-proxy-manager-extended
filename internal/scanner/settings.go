package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hostwatch"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// settingsKey is the config kv key of the scanner settings.
const settingsKey = "scanner.settings"

const (
	maxAllowCIDRs     = 100
	maxAllowHosts     = 20
	maxCustomPatterns = 100
)

// MaxAllowCIDRs is the most entries allow_cidrs holds.
const MaxAllowCIDRs = maxAllowCIDRs

// MaxAllowHosts is the most hostname entries an allow list holds (allow_hosts, the fleet list and its copy).
const MaxAllowHosts = maxAllowHosts

// Settings are the scanner blocker settings (config kv key scanner.settings).
type Settings struct {
	Enabled           bool     `json:"enabled"`
	Threshold         int      `json:"threshold"`
	WindowMinutes     int      `json:"window_minutes"`
	BlockMinutes      int      `json:"block_minutes"`
	Escalate          bool     `json:"escalate"`
	NotFoundThreshold int      `json:"not_found_threshold"`
	NeverBlockPrivate bool     `json:"never_block_private"`
	AllowCIDRs        []string `json:"allow_cidrs"`
	// AllowHosts are host names whose addresses are never blocked (resolved by the host watcher; at most 20).
	AllowHosts      []string `json:"allow_hosts"`
	BuiltinPatterns bool     `json:"builtin_patterns"`
	CustomPatterns  []string `json:"custom_patterns"`
	// IPv6PrefixBlock is off or 64: with 64 an automatic block of an IPv6 address blocks its /64.
	IPv6PrefixBlock string `json:"ipv6_prefix_block"`
	// HostSweep blocks an address that requests many different hosts in a short time.
	HostSweep HostSweepRule `json:"host_sweep"`
	// DefaultServer scores requests that reach the default server (a Host no host serves).
	DefaultServer ToggleRule `json:"default_server"`
	// NoUserAgent scores requests without a User-Agent header.
	NoUserAgent ToggleRule `json:"no_user_agent"`
	// UserAgents refuses requests of known scanner user agents (nginx answers 444) and scores them.
	UserAgents UARule `json:"user_agents"`
	// Honeypot bans an address at once for any request to a honeypot host (rule honeypot).
	Honeypot ToggleRule `json:"honeypot"`
	// RequestRate are nginx's DoS limits (rule request_rate): the global defaults of every proxy, site and app host.
	RequestRate RateRule `json:"request_rate"`
	// RateLimitBan blocks an address that keeps hitting the request rate (rule rate_limit).
	RateLimitBan RateBanRule `json:"rate_limit"`
}

// RateRule is the request rate rule: Rate requests per second per address and host with Burst (Enabled), and the
// defaults of the host limits UpstreamConcurrency (concurrent requests to a host's upstream) and ConnPerAddress
// (connections per address and host), 0 = off. Total is the instance-wide rate per address across every limited host.
// A host can inherit, turn off or replace each of them (hosts.HostLimits); the total has no per-host setting.
type RateRule struct {
	Enabled             bool      `json:"enabled"`
	Rate                int       `json:"rate"`
	Burst               int       `json:"burst"`
	UpstreamConcurrency int       `json:"upstream_concurrency"`
	ConnPerAddress      int       `json:"conn_per_address"`
	Total               TotalRule `json:"total"`
}

// TotalRule is the instance-wide request rate per address (off by default).
type TotalRule struct {
	Enabled bool `json:"enabled"`
	Rate    int  `json:"rate"`
	Burst   int  `json:"burst"`
}

// RateBanRule is the flood ban: Threshold answers 429 of the request rate to one address within one minute block it.
type RateBanRule struct {
	Enabled   bool `json:"enabled"`
	Threshold int  `json:"threshold"`
}

// Limits returns the global DoS defaults nginx renders: nothing while the rule is off (own host values still apply).
func (r RateRule) Limits() hosts.GlobalLimits {
	if !r.Enabled {
		return hosts.GlobalLimits{}
	}
	l := hosts.GlobalLimits{Enabled: true, Rate: r.Rate, Burst: r.Burst, UpstreamConcurrency: r.UpstreamConcurrency, ConnPerAddress: r.ConnPerAddress}
	if r.Total.Enabled {
		l.Total, l.TotalRate, l.TotalBurst = true, r.Total.Rate, r.Total.Burst
	}
	return l
}

// DefaultRateRule and DefaultRateBanRule are the defaults of the rules request_rate and rate_limit.
var (
	DefaultRateRule    = RateRule{Enabled: true, Rate: 50, Burst: 1000, Total: TotalRule{Rate: 200, Burst: 2000}}
	DefaultRateBanRule = RateBanRule{Enabled: true, Threshold: 500}
)

// HostSweepRule is the host sweep rule: Hosts different hosts of one address inside WindowMinutes block it.
type HostSweepRule struct {
	Enabled       bool `json:"enabled"`
	Hosts         int  `json:"hosts"`
	WindowMinutes int  `json:"window_minutes"`
}

// ToggleRule is a rule that is only on or off.
type ToggleRule struct {
	Enabled bool `json:"enabled"`
}

// UARule is the blocked user agents rule: every built-in pattern except BuiltinOff and the Custom entries; a hit of a
// built-in pattern in BuiltinBan or a Custom entry with Ban blocks the address at once.
type UARule struct {
	Enabled    bool      `json:"enabled"`
	BuiltinOff []string  `json:"builtin_off"`
	BuiltinBan []string  `json:"builtin_ban"`
	Custom     []UAEntry `json:"custom"`
}

// UAEntry is an own blocked user-agent pattern: a lowercase text the User-Agent header contains.
type UAEntry struct {
	Pattern string `json:"pattern"`
	Ban     bool   `json:"ban"`
}

// IPv6 prefix block settings.
const (
	IPv6PrefixOff = "off"
	IPv6Prefix64  = "64"
)

// DefaultSettings returns the settings used until an admin saves others.
func DefaultSettings() Settings {
	return Settings{
		Enabled: true, Threshold: 5, WindowMinutes: 10, BlockMinutes: 1440, Escalate: true,
		NeverBlockPrivate: true, AllowCIDRs: []string{}, AllowHosts: []string{}, BuiltinPatterns: true, CustomPatterns: []string{},
		IPv6PrefixBlock: IPv6PrefixOff,
		HostSweep:       HostSweepRule{Enabled: true, Hosts: 8, WindowMinutes: 10},
		DefaultServer:   ToggleRule{Enabled: true},
		NoUserAgent:     ToggleRule{Enabled: false},
		UserAgents:      UARule{Enabled: true, BuiltinOff: []string{}, BuiltinBan: []string{}, Custom: []UAEntry{}},
		Honeypot:        ToggleRule{Enabled: true},
		RequestRate:     DefaultRateRule,
		RateLimitBan:    DefaultRateBanRule,
	}
}

// Normalize validates all fields, lowercases the custom patterns and user-agent patterns and canonicalizes allow_cidrs
// (an address becomes /32 or /128, IPv4-mapped IPv6 is unmapped). Errors are *hosts.ValidationError with the JSON key
// as field name.
func (s *Settings) Normalize() error {
	r := s.Rules()
	if err := r.Normalize(); err != nil {
		return err
	}
	if len(s.AllowCIDRs) > maxAllowCIDRs {
		return &hosts.ValidationError{Field: "allow_cidrs", Reason: fmt.Sprintf("at most %d entries", maxAllowCIDRs)}
	}
	cidrs := make([]string, len(s.AllowCIDRs))
	for i, c := range s.AllowCIDRs {
		p, err := canonicalPrefix(c)
		if err != nil {
			return &hosts.ValidationError{Field: fmt.Sprintf("allow_cidrs[%d]", i), Reason: err.Error()}
		}
		cidrs[i] = p.String()
	}
	if len(s.AllowHosts) > maxAllowHosts {
		return &hosts.ValidationError{Field: "allow_hosts", Reason: fmt.Sprintf("at most %d entries", maxAllowHosts)}
	}
	names := make([]string, 0, len(s.AllowHosts))
	for i, h := range s.AllowHosts {
		n, err := NormalizeHostname(h)
		if err != nil {
			return &hosts.ValidationError{Field: fmt.Sprintf("allow_hosts[%d]", i), Reason: err.Error()}
		}
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	*s = s.WithRules(r)
	s.AllowCIDRs = cidrs
	s.AllowHosts = names
	return nil
}

// NormalizeHostname returns the canonical form of a hostname allow entry (hostwatch.NormalizeName): lowercase, a
// trailing dot dropped, at most 253 characters, labels of a-z, 0-9 and - (1..63 characters, not starting or ending
// with -), at least one dot, not an IP address, no wildcard.
func NormalizeHostname(v string) (string, error) { return hostwatch.NormalizeName(v) }

// NormalizeAllowList canonicalizes an allow list like allow_cidrs (an address becomes /32 or /128, no host bits,
// IPv4-mapped forms unmapped) and drops duplicates, keeping the first order. More than 100 distinct entries is an error.
// Errors are *hosts.ValidationError with field cidrs[i] (an entry) or cidrs (too many).
func NormalizeAllowList(in []string) ([]string, error) {
	out := make([]string, 0, min(len(in), maxAllowCIDRs))
	for i, c := range in {
		p, err := canonicalPrefix(strings.TrimSpace(c))
		if err != nil {
			return nil, &hosts.ValidationError{Field: fmt.Sprintf("cidrs[%d]", i), Reason: err.Error()}
		}
		if v := p.String(); !slices.Contains(out, v) {
			if len(out) >= maxAllowCIDRs {
				return nil, &hosts.ValidationError{Field: "cidrs", Reason: fmt.Sprintf("at most %d entries", maxAllowCIDRs)}
			}
			out = append(out, v)
		}
	}
	return out, nil
}

// canonicalPrefix parses an address or a masked CIDR. An address becomes a /32 or /128 prefix;
// IPv4-mapped IPv6 addresses and prefixes are unmapped.
func canonicalPrefix(c string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(c); err == nil {
		a = a.WithZone("").Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(c)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("must be an IP address or a CIDR")
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("the CIDR must not have host bits set, e.g. %s", p.Masked())
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p, nil
}

// LoadSettings reads the settings from the config store. A missing key gives DefaultSettings. Stored
// settings that do not parse or validate give DefaultSettings with Enabled false and invalid true:
// an unreadable allow list must not start blocking.
func LoadSettings(ctx context.Context, st *store.Store) (s Settings, invalid bool, err error) {
	v, ok, err := st.KVGet(ctx, settingsKey)
	if err != nil {
		return disabledDefaults(), false, fmt.Errorf("read scanner settings: %w", err)
	}
	if !ok {
		return DefaultSettings(), false, nil
	}
	s = DefaultSettings()
	if json.Unmarshal([]byte(v), &s) != nil || s.Normalize() != nil {
		return disabledDefaults(), true, nil
	}
	return s, false, nil
}

func disabledDefaults() Settings {
	s := DefaultSettings()
	s.Enabled = false
	return s
}

// SaveSettings stores s in the config store. It does not validate s.
func SaveSettings(ctx context.Context, st *store.Store, s Settings) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := st.KVSet(ctx, settingsKey, string(b)); err != nil {
		return fmt.Errorf("save scanner settings: %w", err)
	}
	return nil
}
