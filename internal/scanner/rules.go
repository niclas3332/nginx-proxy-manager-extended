package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// Rule IDs (API, overrides, counters and block reasons rule:<id>).
const (
	RuleAttackPaths   = "attack_paths"
	RuleMany404s      = "many_404s"
	RuleHostSweep     = "host_sweep"
	RuleDefaultServer = "default_server"
	RuleNoUserAgent   = "no_user_agent"
	RuleUserAgents    = "user_agents"
	RuleHoneypot      = "honeypot"
	RuleRequestRate   = "request_rate"
	RuleRateLimit     = "rate_limit"
)

// RuleIDs are the rules in the order of the API.
var RuleIDs = []string{RuleAttackPaths, RuleMany404s, RuleHostSweep, RuleDefaultServer, RuleNoUserAgent, RuleUserAgents, RuleHoneypot,
	RuleRequestRate, RuleRateLimit}

// tieOrder decides between rules with the same number of hits when the rule of a block is chosen.
var tieOrder = []string{RuleAttackPaths, RuleUserAgents, RuleDefaultServer, RuleNoUserAgent, RuleMany404s, RuleHostSweep}

// Hit keys of rules that are not path patterns: rule:<id> (host sweep, default server, no user agent) and ua:<pattern>.
const (
	hitRulePrefix = "rule:"
	hitUAPrefix   = "ua:"
	// ReasonRulePrefix starts the reason of every automatic block from F6 on: rule:<rule id>.
	ReasonRulePrefix = "rule:"
)

// overridesKey is the config kv key of the rules this instance turns off while it holds the fleet's rules.
const overridesKey = "scanner.rule_overrides"

const (
	maxCustomUA    = 100
	minSweepHosts  = 3
	maxSweepHosts  = 64
	acmePathPrefix = "/.well-known/acme-challenge/"
)

// BuiltinUserAgents are the built-in blocked user-agent patterns: a User-Agent header that contains one (case
// insensitive) is refused.
var BuiltinUserAgents = []string{
	"l9scan", "l9explore", "l9tcpid", "zgrab", "masscan", "nuclei", "sqlmap", "nikto", "nmap scripting engine",
	"gobuster", "dirbuster", "wpscan", "ffuf", "feroxbuster", "censysinspect", "expanse",
}

var uaPatternRe = regexp.MustCompile(`^[a-z0-9][a-z0-9 ._/+()-]{1,63}$`)

// ValidateUAPattern checks a user-agent pattern: 2–64 characters of a-z, 0-9, space and . _ / + ( ) -, starting with a
// letter or digit (lowercase: the caller lowercases first).
func ValidateUAPattern(p string) error {
	if !uaPatternRe.MatchString(p) {
		return errors.New("must be 2 to 64 characters of a-z, 0-9, space and . _ / + ( ) -, starting with a letter or digit")
	}
	return nil
}

// ErrFleetManaged is returned by UpdateSettings when a rule field changes while this instance holds the fleet's rules.
var ErrFleetManaged = errors.New("the blocking rules are shared by the fleet controller")

// ErrNoFleetRules is returned by SetRuleOverrides while this instance holds no copy of the fleet's rules.
var ErrNoFleetRules = errors.New("this instance holds no shared blocking rules")

// Rules is the part of the settings the fleet controller shares: everything except the allow fields.
type Rules struct {
	Enabled           bool          `json:"enabled"`
	Threshold         int           `json:"threshold"`
	WindowMinutes     int           `json:"window_minutes"`
	BlockMinutes      int           `json:"block_minutes"`
	Escalate          bool          `json:"escalate"`
	NotFoundThreshold int           `json:"not_found_threshold"`
	BuiltinPatterns   bool          `json:"builtin_patterns"`
	CustomPatterns    []string      `json:"custom_patterns"`
	IPv6PrefixBlock   string        `json:"ipv6_prefix_block"`
	HostSweep         HostSweepRule `json:"host_sweep"`
	DefaultServer     ToggleRule    `json:"default_server"`
	NoUserAgent       ToggleRule    `json:"no_user_agent"`
	UserAgents        UARule        `json:"user_agents"`
	Honeypot          ToggleRule    `json:"honeypot"`
	RequestRate       RateRule      `json:"request_rate"`
	RateLimitBan      RateBanRule   `json:"rate_limit"`
	// Responses is the fleet default of the answers to blocked addresses and limited requests (the controller's own
	// setting, sites by name; the proxy service uses it, the scanner ignores it). Set only in the shared copy: nil in
	// the rules of the scanner settings, and from a controller of an older version.
	Responses *hosts.Responses `json:"responses,omitempty"`
}

// UnmarshalJSON starts from the defaults of the rules honeypot, request_rate and rate_limit, so a copy of rules from
// before them (a fleet copy, a controller of an older version) keeps them on with their defaults.
func (r *Rules) UnmarshalJSON(b []byte) error {
	type plain Rules
	p := plain{Honeypot: ToggleRule{Enabled: true}, RequestRate: DefaultRateRule, RateLimitBan: DefaultRateBanRule}
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*r = Rules(p)
	return nil
}

// Rules returns the rule fields of s (slices cloned).
func (s Settings) Rules() Rules {
	return Rules{
		Enabled: s.Enabled, Threshold: s.Threshold, WindowMinutes: s.WindowMinutes, BlockMinutes: s.BlockMinutes,
		Escalate: s.Escalate, NotFoundThreshold: s.NotFoundThreshold, BuiltinPatterns: s.BuiltinPatterns,
		CustomPatterns: slices.Clone(s.CustomPatterns), IPv6PrefixBlock: s.IPv6PrefixBlock, HostSweep: s.HostSweep,
		DefaultServer: s.DefaultServer, NoUserAgent: s.NoUserAgent, UserAgents: s.UserAgents.clone(), Honeypot: s.Honeypot,
		RequestRate: s.RequestRate, RateLimitBan: s.RateLimitBan,
	}
}

// WithRules returns s with the rule fields of r (slices cloned); the allow fields stay.
func (s Settings) WithRules(r Rules) Settings {
	s.Enabled, s.Threshold, s.WindowMinutes, s.BlockMinutes = r.Enabled, r.Threshold, r.WindowMinutes, r.BlockMinutes
	s.Escalate, s.NotFoundThreshold, s.BuiltinPatterns = r.Escalate, r.NotFoundThreshold, r.BuiltinPatterns
	s.CustomPatterns, s.IPv6PrefixBlock = slices.Clone(r.CustomPatterns), r.IPv6PrefixBlock
	s.HostSweep, s.DefaultServer, s.NoUserAgent, s.UserAgents = r.HostSweep, r.DefaultServer, r.NoUserAgent, r.UserAgents.clone()
	s.RequestRate, s.RateLimitBan, s.Honeypot = r.RequestRate, r.RateLimitBan, r.Honeypot
	return s
}

func (u UARule) clone() UARule {
	u.BuiltinOff, u.BuiltinBan, u.Custom = slices.Clone(u.BuiltinOff), slices.Clone(u.BuiltinBan), slices.Clone(u.Custom)
	return u
}

// Normalize validates the rules, lowercases the custom path and user-agent patterns, drops duplicate built-in names and
// turns nil lists into empty ones. Errors are *hosts.ValidationError with the JSON key as field name.
func (r *Rules) Normalize() error {
	if r.Threshold < 1 || r.Threshold > 1000 {
		return &hosts.ValidationError{Field: "threshold", Reason: "must be between 1 and 1000"}
	}
	if r.WindowMinutes < 1 || r.WindowMinutes > 60 {
		return &hosts.ValidationError{Field: "window_minutes", Reason: "must be between 1 and 60"}
	}
	if r.BlockMinutes < 1 || r.BlockMinutes > 43200 {
		return &hosts.ValidationError{Field: "block_minutes", Reason: "must be between 1 and 43200"}
	}
	if r.NotFoundThreshold != 0 && (r.NotFoundThreshold < 20 || r.NotFoundThreshold > 10000) {
		return &hosts.ValidationError{Field: "not_found_threshold", Reason: "must be 0 (off) or between 20 and 10000"}
	}
	switch r.IPv6PrefixBlock {
	case "":
		r.IPv6PrefixBlock = IPv6PrefixOff
	case IPv6PrefixOff, IPv6Prefix64:
	default:
		return &hosts.ValidationError{Field: "ipv6_prefix_block", Reason: "must be off or 64"}
	}
	if len(r.CustomPatterns) > maxCustomPatterns {
		return &hosts.ValidationError{Field: "custom_patterns", Reason: fmt.Sprintf("at most %d entries", maxCustomPatterns)}
	}
	patterns := make([]string, len(r.CustomPatterns))
	for i, p := range r.CustomPatterns {
		p = strings.ToLower(p)
		if err := ValidatePattern(p); err != nil {
			return &hosts.ValidationError{Field: fmt.Sprintf("custom_patterns[%d]", i), Reason: err.Error()}
		}
		patterns[i] = p
	}
	r.CustomPatterns = patterns
	if r.HostSweep.Hosts < minSweepHosts || r.HostSweep.Hosts > maxSweepHosts {
		return &hosts.ValidationError{Field: "host_sweep.hosts", Reason: fmt.Sprintf("must be between %d and %d", minSweepHosts, maxSweepHosts)}
	}
	if r.HostSweep.WindowMinutes < 1 || r.HostSweep.WindowMinutes > 60 {
		return &hosts.ValidationError{Field: "host_sweep.window_minutes", Reason: "must be between 1 and 60"}
	}
	if err := r.RequestRate.validate(); err != nil {
		return err
	}
	if t := r.RateLimitBan.Threshold; t < minBanThreshold || t > maxBanThreshold {
		return &hosts.ValidationError{Field: "rate_limit.threshold", Reason: fmt.Sprintf("must be between %d and %d", minBanThreshold, maxBanThreshold)}
	}
	return r.UserAgents.normalize()
}

// Bounds of the flood ban threshold (429 answers per minute).
const (
	minBanThreshold = 50
	maxBanThreshold = 100000
)

// validate checks the bounds of the request rate rule (the same as the own values of a host, hosts.MaxLimit*).
func (r RateRule) validate() error {
	check := func(field string, v, lo, hi int) error {
		if v < lo || v > hi {
			return &hosts.ValidationError{Field: "request_rate." + field, Reason: fmt.Sprintf("must be between %d and %d", lo, hi)}
		}
		return nil
	}
	for _, c := range []struct {
		field     string
		v, lo, hi int
	}{
		{"rate", r.Rate, 1, hosts.MaxLimitRate}, {"burst", r.Burst, 0, hosts.MaxLimitBurst},
		{"upstream_concurrency", r.UpstreamConcurrency, 0, hosts.MaxLimitConns}, {"conn_per_address", r.ConnPerAddress, 0, hosts.MaxLimitConns},
		{"total.rate", r.Total.Rate, 1, hosts.MaxLimitRate}, {"total.burst", r.Total.Burst, 0, hosts.MaxLimitBurst},
	} {
		if err := check(c.field, c.v, c.lo, c.hi); err != nil {
			return err
		}
	}
	return nil
}

// normalize checks the built-in names and the custom entries of the user-agent rule.
func (u *UARule) normalize() error {
	builtin := func(field string, in []string) ([]string, error) {
		out := make([]string, 0, len(in))
		for i, v := range in {
			v = strings.ToLower(strings.TrimSpace(v))
			if !slices.Contains(BuiltinUserAgents, v) {
				return nil, &hosts.ValidationError{Field: fmt.Sprintf("user_agents.%s[%d]", field, i), Reason: "must be a built-in user-agent pattern"}
			}
			if !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
		return out, nil
	}
	var err error
	if u.BuiltinOff, err = builtin("builtin_off", u.BuiltinOff); err != nil {
		return err
	}
	if u.BuiltinBan, err = builtin("builtin_ban", u.BuiltinBan); err != nil {
		return err
	}
	if len(u.Custom) > maxCustomUA {
		return &hosts.ValidationError{Field: "user_agents.custom", Reason: fmt.Sprintf("at most %d entries", maxCustomUA)}
	}
	custom := make([]UAEntry, len(u.Custom))
	for i, e := range u.Custom {
		e.Pattern = strings.ToLower(e.Pattern)
		field := fmt.Sprintf("user_agents.custom[%d].pattern", i)
		if err := ValidateUAPattern(e.Pattern); err != nil {
			return &hosts.ValidationError{Field: field, Reason: err.Error()}
		}
		if slices.Contains(BuiltinUserAgents, e.Pattern) {
			return &hosts.ValidationError{Field: field, Reason: "is a built-in pattern (use builtin_ban to block it at once)"}
		}
		if slices.ContainsFunc(custom[:i], func(x UAEntry) bool { return x.Pattern == e.Pattern }) {
			return &hosts.ValidationError{Field: field, Reason: "is listed twice"}
		}
		custom[i] = e
	}
	u.Custom = custom
	return nil
}

// lookup reports whether pattern is an active pattern of the rule (a built-in one not turned off, or a custom one) and
// whether a hit of it blocks at once.
func (u *UARule) lookup(pattern string) (known, ban bool) {
	if slices.Contains(BuiltinUserAgents, pattern) {
		return !slices.Contains(u.BuiltinOff, pattern), slices.Contains(u.BuiltinBan, pattern)
	}
	for _, e := range u.Custom {
		if e.Pattern == pattern {
			return true, e.Ban
		}
	}
	return false, false
}

// sameRules reports whether a and b (both normalized) are the same rules.
func sameRules(a, b Rules) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(x) == string(y)
}

// effective returns the settings the blocker uses: with fleet rules (a copy of the controller's) they replace the rule
// fields of local, and every override turns its rule off; without fleet rules local as it is (overrides only apply to
// shared rules).
func effective(local Settings, fleet *Rules, off []string) Settings {
	if fleet == nil {
		return local
	}
	s := local.WithRules(*fleet)
	for _, id := range off {
		switch id {
		case RuleAttackPaths:
			s.BuiltinPatterns, s.CustomPatterns = false, []string{}
		case RuleMany404s:
			s.NotFoundThreshold = 0
		case RuleHostSweep:
			s.HostSweep.Enabled = false
		case RuleDefaultServer:
			s.DefaultServer.Enabled = false
		case RuleNoUserAgent:
			s.NoUserAgent.Enabled = false
		case RuleUserAgents:
			s.UserAgents.Enabled = false
		case RuleHoneypot:
			s.Honeypot.Enabled = false
		case RuleRequestRate:
			s.RequestRate.Enabled = false
		case RuleRateLimit:
			s.RateLimitBan.Enabled = false
		}
	}
	return s
}

// ruleOn reports whether rule id is on in s.
func ruleOn(s Settings, id string) bool {
	switch id {
	case RuleAttackPaths:
		return s.BuiltinPatterns || len(s.CustomPatterns) > 0
	case RuleMany404s:
		return s.NotFoundThreshold > 0
	case RuleHostSweep:
		return s.HostSweep.Enabled
	case RuleDefaultServer:
		return s.DefaultServer.Enabled
	case RuleNoUserAgent:
		return s.NoUserAgent.Enabled
	case RuleUserAgents:
		return s.UserAgents.Enabled
	case RuleHoneypot:
		return s.Honeypot.Enabled
	case RuleRequestRate:
		return s.RequestRate.Enabled
	case RuleRateLimit:
		return s.RateLimitBan.Enabled
	}
	return false
}

// hitRule returns the rule of a hit key: ua:<pattern> → user_agents, rule:<id> → id, a path pattern → attack_paths.
func hitRule(key string) string {
	switch {
	case strings.HasPrefix(key, hitUAPrefix):
		return RuleUserAgents
	case strings.HasPrefix(key, hitRulePrefix):
		return strings.TrimPrefix(key, hitRulePrefix)
	}
	return RuleAttackPaths
}

// blockRule returns the rule with the most hits: counts per hit key, notFound 404s count for many_404s. Ties are
// decided by tieOrder; no hits at all gives many_404s.
func blockRule(counts map[string]int, notFound int) string {
	per := map[string]int{RuleMany404s: notFound}
	for k, n := range counts {
		per[hitRule(k)] += n
	}
	best, bestN := RuleMany404s, -1
	for _, id := range tieOrder {
		if n := per[id]; n > bestN {
			best, bestN = id, n
		}
	}
	if bestN <= 0 {
		return RuleMany404s
	}
	return best
}

// ruleStats counts the hits per rule in 24 hourly buckets (in memory). Not safe for concurrent use: the caller holds
// the service mutex.
type ruleStats struct {
	m map[string]*[24]hourCount
}

type hourCount struct {
	hour int64 // unix hour; 0 = unused
	n    int
}

func (r *ruleStats) add(id string, at time.Time) {
	if r.m == nil {
		r.m = map[string]*[24]hourCount{}
	}
	b := r.m[id]
	if b == nil {
		b = &[24]hourCount{}
		r.m[id] = b
	}
	h := at.Unix() / 3600
	if h <= 0 {
		return
	}
	c := &b[h%24]
	if c.hour > h {
		return
	}
	if c.hour != h {
		*c = hourCount{hour: h}
	}
	c.n++
}

// sum returns the hits of rule id in the 24 hours up to and including the hour of now.
func (r *ruleStats) sum(id string, now time.Time) int {
	b := r.m[id]
	if b == nil {
		return 0
	}
	cur, n := now.Unix()/3600, 0
	for _, c := range b {
		if c.hour != 0 && c.hour <= cur && c.hour > cur-24 {
			n += c.n
		}
	}
	return n
}

// RuleView is one rule of the Rules view.
type RuleView struct {
	ID string
	// Enabled: the rule is on in the rules in use (this instance's own, or the fleet's copy) before overrides.
	Enabled bool
	// OffHere: an override turns the rule off on this instance (only while the fleet's rules are used).
	OffHere   bool
	Hits24h   int
	Blocks24h int
}

// RulesView is the state of the blocking rules.
type RulesView struct {
	Source     string // local | fleet
	Controller string // the controller that shares the rules (source fleet)
	Overrides  []string
	Items      []RuleView
	Since      time.Time // the counters start here: the service start or 24 hours ago
	// Honeypots are the honeypot hosts with their hits (in memory since the start), ordered by first domain.
	Honeypots []HoneypotView
	// Limits are the requests per host that nginx limited in the last 24 hours (in memory since the start): answers 429
	// of a request rate and 503 of a connection limit. Hosts without one are left out; the default server has host ID "".
	Limits []HostLimitView
}

// HostLimitView are the limited requests of one host in the last 24 hours.
type HostLimitView struct {
	HostID                         string
	RateLimited24h, ConnLimited24h int
}

// SetFleetRules sets the fleet's rules (a copy of the controller's); nil = this instance's own rules. Safe before Load.
// The rules are normalized; rules that do not validate are ignored (logged) and the own rules apply.
func (s *Service) SetFleetRules(r *Rules) { s.SetFleetRulesFrom(r, "") }

// SetFleetRulesFrom is SetFleetRules with the name of the controller that shares the rules (RulesView.Controller).
func (s *Service) SetFleetRulesFrom(r *Rules, controller string) {
	var cp *Rules
	if r != nil {
		c := *r
		c.CustomPatterns, c.UserAgents = slices.Clone(r.CustomPatterns), r.UserAgents.clone()
		if err := c.Normalize(); err != nil {
			s.log.Error("scanner: the shared blocking rules are invalid; this instance uses its own rules", "error", err)
		} else {
			cp = &c
		}
	}
	s.cfgMu.Lock()
	s.fleet, s.fleetController = cp, controller
	if cp == nil {
		s.fleetController = ""
	}
	c := s.cfg.Load()
	s.storeLocked(s.buildLocked(c.set, c.invalid))
	s.cfgMu.Unlock()
	s.signalRecheck()
	s.settingsSaved()
}

// FleetRules returns a copy of the fleet's rules in use; nil when this instance uses its own rules.
func (s *Service) FleetRules() *Rules {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if s.fleet == nil {
		return nil
	}
	c := *s.fleet
	c.CustomPatterns, c.UserAgents = slices.Clone(s.fleet.CustomPatterns), s.fleet.UserAgents.clone()
	return &c
}

// RuleOverrides returns the rules turned off on this instance (stored; they apply only while the fleet's rules are used).
func (s *Service) RuleOverrides() []string {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return slices.Clone(s.off)
}

// normalizeOverrides checks the rule IDs and returns them without duplicates in the order of RuleIDs.
func normalizeOverrides(off []string) ([]string, error) {
	for i, id := range off {
		if !slices.Contains(RuleIDs, id) {
			return nil, &hosts.ValidationError{Field: fmt.Sprintf("off[%d]", i), Reason: "must be one of " + strings.Join(RuleIDs, ", ")}
		}
	}
	out := []string{}
	for _, id := range RuleIDs {
		if slices.Contains(off, id) {
			out = append(out, id)
		}
	}
	return out, nil
}

type overridesDoc struct {
	Off []string `json:"off"`
}

// loadOverrides reads the stored overrides; unknown IDs are dropped.
func (s *Service) loadOverrides(ctx context.Context) ([]string, error) {
	v, ok, err := s.o.Store.KVGet(ctx, overridesKey)
	if err != nil || !ok {
		return []string{}, err
	}
	var d overridesDoc
	if err := json.Unmarshal([]byte(v), &d); err != nil {
		s.log.Error("scanner: the stored rule overrides cannot be read; no rule is turned off", "error", err)
		return []string{}, nil
	}
	known := slices.DeleteFunc(d.Off, func(id string) bool { return !slices.Contains(RuleIDs, id) })
	out, _ := normalizeOverrides(known)
	return out, nil
}

// SetRuleOverrides turns the rules in off off on this instance while it uses the fleet's rules (kv
// scanner.rule_overrides, audit scanner.rule_overrides_updated). An unknown ID is a *hosts.ValidationError for field
// off[i]; without the fleet's rules ErrNoFleetRules. With dryRun it only checks.
func (s *Service) SetRuleOverrides(ctx context.Context, actor authz.Principal, ip string, off []string, dryRun bool) error {
	list, err := normalizeOverrides(off)
	if err != nil {
		return err
	}
	if s.o.Store == nil {
		return errors.New("scanner: no config store")
	}
	s.cfgMu.Lock()
	if s.fleet == nil {
		s.cfgMu.Unlock()
		return ErrNoFleetRules
	}
	if err := s.checkRatesLocked("off", effective(s.cfg.Load().set, s.fleet, list).RequestRate); err != nil {
		s.cfgMu.Unlock()
		return err
	}
	if dryRun {
		s.cfgMu.Unlock()
		return nil
	}
	b, _ := json.Marshal(overridesDoc{Off: list})
	if err := s.o.Store.KVSet(ctx, overridesKey, string(b)); err != nil {
		s.cfgMu.Unlock()
		return fmt.Errorf("save scanner rule overrides: %w", err)
	}
	s.off = list
	c := s.cfg.Load()
	s.storeLocked(s.buildLocked(c.set, c.invalid))
	s.cfgMu.Unlock()
	s.record(ctx, actor, ip, "scanner.rule_overrides_updated", "scanner_settings", "", map[string]any{"off": list})
	return nil
}

// ClearRuleOverrides deletes the stored overrides (fleet reset).
func (s *Service) ClearRuleOverrides(ctx context.Context) error {
	if s.o.Store == nil {
		return errors.New("scanner: no config store")
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if err := DeleteRuleOverrides(ctx, s.o.Store); err != nil {
		return err
	}
	s.off = []string{}
	c := s.cfg.Load()
	s.storeLocked(s.buildLocked(c.set, c.invalid))
	return nil
}

// DeleteRuleOverrides deletes the stored overrides without a running service (npme fleet-reset).
func DeleteRuleOverrides(ctx context.Context, st *store.Store) error {
	if _, err := st.DB.ExecContext(ctx, st.Rebind("DELETE FROM kv WHERE key = ?"), overridesKey); err != nil {
		return fmt.Errorf("delete scanner rule overrides: %w", err)
	}
	return nil
}

// EffectiveSettings returns the settings the blocker uses: this instance's settings with the fleet's rules and the
// overrides applied.
func (s *Service) EffectiveSettings() Settings {
	return s.cfg.Load().eff
}

// Rules returns the state of the blocking rules with the hits (in memory since the start) and the blocks of the last
// 24 hours.
func (s *Service) Rules(ctx context.Context) (RulesView, error) {
	if s.repo == nil {
		return RulesView{}, errors.New("scanner: no config store")
	}
	now := s.now()
	since := now.Add(-24 * time.Hour)
	blocks, err := s.repo.CountByReason(ctx, s.o.Store.DB, since)
	if err != nil {
		return RulesView{}, err
	}
	s.cfgMu.Lock()
	fleet, controller, off := s.fleet, s.fleetController, slices.Clone(s.off)
	c := s.cfg.Load()
	s.cfgMu.Unlock()
	v := RulesView{Source: "local", Overrides: off, Since: since}
	rules := c.set
	if fleet != nil {
		v.Source, v.Controller = "fleet", controller
		rules = c.set.WithRules(*fleet)
	}
	if s.started.After(since) {
		v.Since = s.started
	}
	s.mu.Lock()
	for _, id := range RuleIDs {
		n := blocks[ReasonRulePrefix+id]
		if id == RuleHoneypot {
			n = honeypotBlocks(blocks)
		}
		v.Items = append(v.Items, RuleView{
			ID: id, Enabled: ruleOn(rules, id), OffHere: fleet != nil && slices.Contains(off, id),
			Hits24h: s.stats.sum(id, now), Blocks24h: n,
		})
	}
	v.Limits = s.limited.view(now)
	v.Honeypots = s.honeypotViewLocked(c, now)
	s.mu.Unlock()
	return v, nil
}
