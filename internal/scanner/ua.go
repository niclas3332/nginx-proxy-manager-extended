package scanner

import (
	"slices"
	"strings"
)

// UAPatterns returns the blocked user-agent patterns of s in the order nginx checks them (the order of the user-agent
// file): the built-in patterns that are not turned off, then the own ones. Empty while the blocker or the rule is off.
func UAPatterns(s Settings) []string {
	out := []string{}
	if !s.Enabled || !s.UserAgents.Enabled {
		return out
	}
	for _, p := range BuiltinUserAgents {
		if !slices.Contains(s.UserAgents.BuiltinOff, p) {
			out = append(out, p)
		}
	}
	for _, e := range s.UserAgents.Custom {
		out = append(out, e.Pattern)
	}
	return out
}

// MatchUA is the Go mirror of the nginx user-agent map: the first of patterns (lowercase, in order) that ua contains,
// compared case-insensitively for ASCII letters only (like the case-insensitive regex of nginx, which has no UTF-8
// mode); the pattern characters are literal.
func MatchUA(patterns []string, ua string) (pattern string, ok bool) {
	if ua == "" {
		return "", false
	}
	l := asciiLower(ua)
	for _, p := range patterns {
		if p != "" && strings.Contains(l, p) {
			return p, true
		}
	}
	return "", false
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// UAMatch is the blocked user-agent pattern a User-Agent header matches: Ban = a hit blocks the address at once,
// Builtin = one of BuiltinUserAgents.
type UAMatch struct {
	Pattern      string
	Ban, Builtin bool
}

// MatchUserAgent returns the pattern of the settings in use that nginx refuses ua with; false when none matches or the
// blocker or the user-agent rule is off.
func (s *Service) MatchUserAgent(ua string) (UAMatch, bool) {
	eff := s.cfg.Load().eff
	p, ok := MatchUA(UAPatterns(eff), ua)
	if !ok {
		return UAMatch{}, false
	}
	_, ban := eff.UserAgents.lookup(p)
	return UAMatch{Pattern: p, Ban: ban, Builtin: slices.Contains(BuiltinUserAgents, p)}, true
}

// SetOnUserAgents sets fn, called with the effective user-agent patterns (UAPatterns) at once, after Load and after
// every change of them (a local save, the fleet's rules, an override, the fleet reset). fn runs while the settings
// mutex is held, so it must not block and must not call the service. nil removes it.
func (s *Service) SetOnUserAgents(fn func(patterns []string)) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	s.onUA, s.uaSent = fn, nil
	s.pushUALocked()
}

// storeLocked makes c the config in use, hands a changed user-agent list to the hook and the hostname entries to the
// host watcher. The caller holds cfgMu.
func (s *Service) storeLocked(c *config) {
	s.cfg.Store(c)
	s.pushUALocked()
	s.pushLimitsLocked()
	if s.watcher != nil { // Set never blocks; a new name is resolved within a second and rebuilds the config then
		s.watcher.Set(WatchLocal, c.set.AllowHosts)
		s.watcher.Set(WatchShared, s.sharedHosts)
	}
}

// pushUALocked calls the user-agent hook when the effective list differs from the one it got last. The caller holds
// cfgMu.
func (s *Service) pushUALocked() {
	if s.onUA == nil {
		return
	}
	l := UAPatterns(s.cfg.Load().eff)
	if s.uaSent != nil && slices.Equal(l, s.uaSent) {
		return
	}
	s.uaSent = l
	s.onUA(slices.Clone(l))
}
