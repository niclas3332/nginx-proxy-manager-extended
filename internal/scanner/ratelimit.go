package scanner

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
)

// DoS protection (F6 Task 18): nginx limits the request rate per address and host (429, log field blk "rate") and the
// connections (503, blk "conn"). Every limited request is counted per host (24 h); the 429s of the request rate are
// also counted per address in one-minute buckets, and an address that reaches the threshold of the rule rate_limit
// within one minute is blocked (reason rule:rate_limit). A 503 of a connection limit never counts toward a ban: it
// protects the upstream, and an innocent client can hit it while the app is slow (Ruling R30).

const (
	// maxRateAddrs is the most addresses the flood counter holds; when it is full the counts of earlier minutes are
	// dropped first, then new addresses are not counted.
	maxRateAddrs = 50000
	// MaxExemptPrefixes is the most never-block prefixes the rate-limit exempt file holds.
	MaxExemptPrefixes = 20000
	// limitedKeyDefault is the counter key of the default server (no host ID).
	limitedKeyDefault = ""
)

// ErrTooManyRates is joined to the *hosts.ValidationError of a request rate change that would need more than
// nginx.MaxRateZones distinct rates with the current hosts (every later nginx render would fail).
var ErrTooManyRates = errors.New("scanner: too many different request rates")

// checkRatesLocked reports ErrTooManyRates (joined with a *hosts.ValidationError for field) when the request rate rule
// r with the current hosts needs more than nginx.MaxRateZones rate zones. The caller holds cfgMu (s.state).
func (s *Service) checkRatesLocked(field string, r RateRule) error {
	if nginx.RateZones(s.state.Hosts, r.Limits()) > nginx.MaxRateZones {
		return errors.Join(ErrTooManyRates, nginx.TooManyRates(field))
	}
	return nil
}

// CheckFleetRules reports ErrTooManyRates when r as the fleet's rules (with this instance's overrides) would need more
// distinct request rates than nginx allows with the current hosts; the fleet then refuses the copy like an invalid one.
func (s *Service) CheckFleetRules(r Rules) error {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.checkRatesLocked("request_rate.rate", effective(s.cfg.Load().set, &r, s.off).RequestRate)
}

// rateCount is the number of 429s of one address in one minute (unix minute).
type rateCount struct {
	minute int64
	n      int
}

// rateTracker counts the 429s of the request rate per address in the current minute. Not safe for concurrent use: the
// caller holds the service mutex.
type rateTracker struct {
	m       map[netip.Addr]*rateCount
	refused uint64
}

// add counts one 429 of ip at at and returns the count of its minute; 0 when the table is full.
func (t *rateTracker) add(ip netip.Addr, at time.Time) int {
	if t.m == nil {
		t.m = map[netip.Addr]*rateCount{}
	}
	minute := at.Unix() / 60
	c := t.m[ip]
	if c == nil {
		if len(t.m) >= maxRateAddrs {
			t.dropBefore(minute)
		}
		if len(t.m) >= maxRateAddrs {
			t.refused++
			return 0
		}
		c = &rateCount{minute: minute}
		t.m[ip] = c
	}
	switch {
	case minute > c.minute:
		*c = rateCount{minute: minute}
	case minute < c.minute: // a late line of an earlier minute
		return 0
	}
	c.n++
	return c.n
}

// dropBefore drops the counts of minutes before minute.
func (t *rateTracker) dropBefore(minute int64) {
	for ip, c := range t.m {
		if c.minute < minute {
			delete(t.m, ip)
		}
	}
}

func (t *rateTracker) forget(ip netip.Addr) { delete(t.m, ip) }

// limitedStats counts the limited requests per host and kind (rate, conn) in 24 hourly buckets.
type limitedStats struct {
	rate, conn ruleStats
}

func (l *limitedStats) add(hostID, kind string, at time.Time) {
	if kind == analytics.BlockedConn {
		l.conn.add(hostID, at)
		return
	}
	l.rate.add(hostID, at)
}

// view returns the hosts with limited requests in the last 24 hours, the most limited first.
func (l *limitedStats) view(now time.Time) []HostLimitView {
	ids := map[string]bool{}
	for id := range l.rate.m {
		ids[id] = true
	}
	for id := range l.conn.m {
		ids[id] = true
	}
	out := []HostLimitView{}
	for id := range ids {
		v := HostLimitView{HostID: id, RateLimited24h: l.rate.sum(id, now), ConnLimited24h: l.conn.sum(id, now)}
		if v.RateLimited24h > 0 || v.ConnLimited24h > 0 {
			out = append(out, v)
		}
	}
	slices.SortFunc(out, func(a, b HostLimitView) int {
		return cmp.Or(cmp.Compare(b.RateLimited24h+b.ConnLimited24h, a.RateLimited24h+a.ConnLimited24h), cmp.Compare(a.HostID, b.HostID))
	})
	return out
}

// observeLimited handles a request nginx limited (Observe): it counts it for its host and the rule request_rate, and a
// 429 of the request rate toward the flood ban of its address. Addresses of the never-block set are never counted
// toward a ban (nginx does not limit them either).
func (s *Service) observeLimited(c *config, r *analytics.Request) {
	at := s.now()
	if r.TS > 0 {
		at = time.UnixMilli(r.TS)
	}
	ip := r.IP.WithZone("").Unmap()
	ban := r.Blocked == analytics.BlockedRate && c.eff.Enabled && c.eff.RateLimitBan.Enabled && ip.IsValid() && !c.allow.contains(ip)
	threshold := max(c.eff.RateLimitBan.Threshold, 1)
	full := false
	s.mu.Lock()
	s.limited.add(cmp.Or(r.HostID, limitedKeyDefault), r.Blocked, at)
	s.stats.add(RuleRequestRate, at)
	if n := 0; ban {
		n = s.rates.add(ip, at)
		_, queued := s.queued[ip]
		if n >= threshold && !queued && !s.coveredLocked(ip) {
			sus := Suspect{IP: ip, Hits: n, Patterns: []string{hitRulePrefix + RuleRateLimit}, HostIDs: []string{},
				LastHit: at, Rule: RuleRateLimit}
			if r.HostID != "" {
				sus.HostIDs = []string{r.HostID}
			}
			select {
			case s.queue <- sus:
				s.queued[ip] = struct{}{}
				s.stats.add(RuleRateLimit, at)
			default:
				full = true
			}
		}
	}
	s.mu.Unlock()
	if full && s.once(&s.lastQueueWarn, time.Minute) {
		s.log.Warn("scanner: the block queue is full; blocks are delayed")
	}
}

// NeverBlockPrefixes returns every prefix of the never-block set (what Blockable refuses: loopback, enabled proxy
// profiles, the allow list, the fleet's shared entries, resolved hostname entries, the automatic fleet addresses and,
// while never_block_private is on, the private ranges), masked, sorted and without duplicates, at most
// MaxExemptPrefixes. nginx never rate limits them (the exempt file).
func (s *Service) NeverBlockPrefixes() []netip.Prefix {
	return exemptPrefixes(s.cfg.Load().allow)
}

func exemptPrefixes(a *allowSet) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(a.prefixes))
	for _, p := range a.prefixes {
		out = append(out, p.Masked())
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return cmp.Or(a.Addr().Compare(b.Addr()), a.Bits()-b.Bits()) })
	out = slices.Compact(out)
	if len(out) > MaxExemptPrefixes {
		out = out[:MaxExemptPrefixes]
	}
	return out
}

// SetOnNeverBlock sets fn, called with NeverBlockPrefixes at once and after every change of the never-block set (a
// settings save, proxy profiles, the fleet's entries, a resolved hostname). fn runs while the settings mutex is held,
// so it must not block and must not call the service. nil removes it.
func (s *Service) SetOnNeverBlock(fn func([]netip.Prefix)) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	s.onNever, s.neverSent = fn, nil
	s.pushLimitsLocked()
}

// SetOnLimits sets fn, called with the request rate rule in use (the fleet's rules and the overrides applied) at once
// and after every change of it. fn runs while the settings mutex is held, so it must not block and must not call the
// service. nil removes it.
func (s *Service) SetOnLimits(fn func(RateRule)) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	s.onLimits, s.limitsSent = fn, nil
	s.pushLimitsLocked()
}

// pushLimitsLocked calls the never-block and limits hooks when their value changed since their last call. The caller
// holds cfgMu.
func (s *Service) pushLimitsLocked() {
	c := s.cfg.Load()
	if s.onNever != nil {
		if l := exemptPrefixes(c.allow); s.neverSent == nil || !slices.Equal(l, s.neverSent) {
			s.neverSent = l
			s.onNever(l)
		}
	}
	if s.onLimits != nil {
		if r := c.eff.RequestRate; s.limitsSent == nil || *s.limitsSent != r {
			s.limitsSent = &r
			s.onLimits(r)
		}
	}
}
