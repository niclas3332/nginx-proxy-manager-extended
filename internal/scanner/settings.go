package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// settingsKey is the config kv key of the scanner settings.
const settingsKey = "scanner.settings"

const (
	maxAllowCIDRs     = 100
	maxCustomPatterns = 100
)

// MaxAllowCIDRs is the most entries allow_cidrs holds.
const MaxAllowCIDRs = maxAllowCIDRs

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
	BuiltinPatterns   bool     `json:"builtin_patterns"`
	CustomPatterns    []string `json:"custom_patterns"`
	// IPv6PrefixBlock is off or 64: with 64 an automatic block of an IPv6 address blocks its /64.
	IPv6PrefixBlock string `json:"ipv6_prefix_block"`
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
		NeverBlockPrivate: true, AllowCIDRs: []string{}, BuiltinPatterns: true, CustomPatterns: []string{},
		IPv6PrefixBlock: IPv6PrefixOff,
	}
}

// Normalize validates all fields, lowercases the custom patterns and canonicalizes allow_cidrs
// (an address becomes /32 or /128, IPv4-mapped IPv6 is unmapped). Errors are *hosts.ValidationError
// with the JSON key as field name.
func (s *Settings) Normalize() error {
	if s.Threshold < 1 || s.Threshold > 1000 {
		return &hosts.ValidationError{Field: "threshold", Reason: "must be between 1 and 1000"}
	}
	if s.WindowMinutes < 1 || s.WindowMinutes > 60 {
		return &hosts.ValidationError{Field: "window_minutes", Reason: "must be between 1 and 60"}
	}
	if s.BlockMinutes < 1 || s.BlockMinutes > 43200 {
		return &hosts.ValidationError{Field: "block_minutes", Reason: "must be between 1 and 43200"}
	}
	if s.NotFoundThreshold != 0 && (s.NotFoundThreshold < 20 || s.NotFoundThreshold > 10000) {
		return &hosts.ValidationError{Field: "not_found_threshold", Reason: "must be 0 (off) or between 20 and 10000"}
	}
	switch s.IPv6PrefixBlock {
	case "":
		s.IPv6PrefixBlock = IPv6PrefixOff
	case IPv6PrefixOff, IPv6Prefix64:
	default:
		return &hosts.ValidationError{Field: "ipv6_prefix_block", Reason: "must be off or 64"}
	}
	if len(s.AllowCIDRs) > maxAllowCIDRs {
		return &hosts.ValidationError{Field: "allow_cidrs", Reason: fmt.Sprintf("at most %d entries", maxAllowCIDRs)}
	}
	if len(s.CustomPatterns) > maxCustomPatterns {
		return &hosts.ValidationError{Field: "custom_patterns", Reason: fmt.Sprintf("at most %d entries", maxCustomPatterns)}
	}
	cidrs := make([]string, len(s.AllowCIDRs))
	for i, c := range s.AllowCIDRs {
		p, err := canonicalPrefix(c)
		if err != nil {
			return &hosts.ValidationError{Field: fmt.Sprintf("allow_cidrs[%d]", i), Reason: err.Error()}
		}
		cidrs[i] = p.String()
	}
	patterns := make([]string, len(s.CustomPatterns))
	for i, p := range s.CustomPatterns {
		p = strings.ToLower(p)
		if err := ValidatePattern(p); err != nil {
			return &hosts.ValidationError{Field: fmt.Sprintf("custom_patterns[%d]", i), Reason: err.Error()}
		}
		patterns[i] = p
	}
	s.AllowCIDRs, s.CustomPatterns = cidrs, patterns
	return nil
}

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
