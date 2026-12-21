package scanner

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// Honeypot hosts (F6 Task 7): hosts that are never linked anywhere. Any request to one bans the address at once (rule
// honeypot): reason honeypot:<first domain>, the scanner's block duration with its escalation or no end (ban forever).
// The block goes to the fleet like every automatic block (Ruling R3) and to CrowdSec with scenario npme/honeypot.
const (
	// ReasonHoneypotPrefix starts the reason of a honeypot block: honeypot:<first domain of the honeypot host>.
	ReasonHoneypotPrefix = "honeypot:"
	// ScenarioScanner and ScenarioHoneypot are the CrowdSec scenarios of pushed blocks.
	ScenarioScanner  = "npme/scanner"
	ScenarioHoneypot = "npme/honeypot"

	// maxWouldBan bounds the addresses whose "would have banned" line was logged within the last hour.
	maxWouldBan   = 1000
	wouldBanEvery = time.Hour
)

// ScenarioAlertSink is an AlertSink that also takes the CrowdSec scenario of the block. Honeypot blocks use it with
// ScenarioHoneypot; a sink without it gets them through PushBlock (scenario npme/scanner).
type ScenarioAlertSink interface {
	PushBlockScenario(target netip.Prefix, until time.Time, patterns []string, scenario string)
}

// honeypotInfo is a honeypot host as Observe needs it: its first domain (the block reason), its domains and whether a
// request bans forever.
type honeypotInfo struct {
	Domain  string
	Domains []string
	Forever bool
}

// honeypotsOf returns the enabled honeypot hosts of st by host ID.
func honeypotsOf(st hosts.State) map[string]honeypotInfo {
	out := map[string]honeypotInfo{}
	for _, h := range st.Hosts {
		if !h.Enabled || h.Kind != hosts.KindHoneypot || h.Honeypot == nil || len(h.Domains) == 0 {
			continue
		}
		out[h.ID] = honeypotInfo{Domain: strings.ToLower(h.Domains[0]), Domains: slices.Clone(h.Domains), Forever: h.Honeypot.Ban == hosts.HoneypotBanEver}
	}
	return out
}

// IsHoneypotRule reports whether rule is the rule of a honeypot block, honeypot:<domain> (fleet blocks).
func IsHoneypotRule(rule string) bool {
	d, ok := strings.CutPrefix(rule, ReasonHoneypotPrefix)
	return ok && hosts.ValidDomain("rule", d) == nil && !strings.HasPrefix(d, "*.")
}

// honeypotBlocks sums the blocks of honeypots in counts (by reason): honeypot:* and the fleet copies fleet:honeypot:*.
func honeypotBlocks(counts map[string]int) int {
	n := 0
	for reason, c := range counts {
		if strings.HasPrefix(reason, ReasonHoneypotPrefix) || strings.HasPrefix(reason, ReasonFleetPrefix+ReasonHoneypotPrefix) {
			n += c
		}
	}
	return n
}

// honeypotStats are the hits of one honeypot host: per hour of the last 24 hours (requests and addresses that would
// have been banned) and the last hit (unix ms, 0 = none since the start).
type honeypotStats struct {
	hits, would ruleStats
	last        int64
}

// HoneypotView is one honeypot host of the Rules view.
type HoneypotView struct {
	HostID      string
	Domains     []string
	Hits24h     int
	LastHitAt   int64 // unix ms; 0 = no hit since the start
	WouldBan24h int   // addresses of the never-block set that would have been banned (each at most once per hour)
}

// observeHoneypot handles a request to a honeypot host (the only hit source of such a request: it never reaches the
// host sweep or the other rules). ACME challenges and 421 answers are ignored. A request the block checks refused
// (scanner, CrowdSec, a range) is an address that is blocked already; one the user-agent check refused still bans.
// The hit is counted; an address in the never-block set is never banned (a log line at most once per address per
// hour and the would_ban counter); else, while the blocker and the rule are on, the address is queued for a block at
// once.
func (s *Service) observeHoneypot(c *config, r *analytics.Request, hp honeypotInfo) {
	if r.Status == 421 || isACME(r.Path) {
		return
	}
	if analytics.RefusedByBlock(r.Blocked) {
		s.m.ScannerBlockedRequest()
	}
	if r.Blocked != "" && r.Blocked != analytics.BlockedUA {
		return
	}
	ip := r.IP.WithZone("").Unmap()
	if !ip.IsValid() {
		return
	}
	at := s.now()
	if r.TS > 0 {
		at = time.UnixMilli(r.TS)
	}
	ban := c.eff.Enabled && c.eff.Honeypot.Enabled
	allowed := c.allow.contains(ip)
	if !allowed {
		s.m.ScannerHit()
		r.Rule = analytics.RuleHoneypot // stored with the row: observers run before the analytics writer
	}
	logWould, full := false, false
	s.mu.Lock()
	st := s.honeypotLocked(r.HostID)
	st.hits.add(RuleHoneypot, at)
	st.last = max(st.last, at.UnixMilli())
	s.stats.add(RuleHoneypot, at)
	switch {
	case allowed:
		if ban && s.wouldBanLocked(ip, at) {
			st.would.add(RuleHoneypot, at)
			logWould = true
		}
	case ban:
		_, queued := s.queued[ip]
		if !queued && !s.coveredLocked(ip) {
			sus := Suspect{IP: ip, Hits: 1, Patterns: []string{}, HostIDs: []string{r.HostID}, LastHit: at, Rule: RuleHoneypot,
				Honeypot: hp.Domain, Forever: hp.Forever}
			select {
			case s.queue <- sus:
				s.queued[ip] = struct{}{}
			default:
				full = true
			}
		}
	}
	s.mu.Unlock()
	if logWould {
		s.log.Info("honeypot: would have banned an address in the never-block set", "host", hp.Domain, "ip", ip.String())
	}
	if full && s.once(&s.lastQueueWarn, time.Minute) {
		s.log.Warn("scanner: the block queue is full; blocks are delayed")
	}
}

// honeypotLocked returns the stats of a honeypot host (created on first use). The caller holds s.mu.
func (s *Service) honeypotLocked(hostID string) *honeypotStats {
	if s.hp == nil {
		s.hp = map[string]*honeypotStats{}
	}
	st := s.hp[hostID]
	if st == nil {
		st = &honeypotStats{}
		s.hp[hostID] = st
	}
	return st
}

// wouldBanLocked reports whether the "would have banned" line of ip is due (at most once per address per hour, at
// most maxWouldBan addresses remembered; while the list is full of addresses of the last hour nothing is logged).
// The caller holds s.mu.
func (s *Service) wouldBanLocked(ip netip.Addr, at time.Time) bool {
	if s.wouldBan == nil {
		s.wouldBan = map[netip.Addr]time.Time{}
	}
	if last, ok := s.wouldBan[ip]; ok && at.Sub(last) < wouldBanEvery {
		return false
	}
	if _, ok := s.wouldBan[ip]; !ok && len(s.wouldBan) >= maxWouldBan {
		for a, t := range s.wouldBan {
			if at.Sub(t) >= wouldBanEvery {
				delete(s.wouldBan, a)
			}
		}
		if len(s.wouldBan) >= maxWouldBan {
			return false
		}
	}
	s.wouldBan[ip] = at
	return true
}

// honeypotViewLocked returns the honeypot hosts of c with their counters, ordered by first domain; stats of hosts that
// are no honeypot any more are dropped. The caller holds s.mu.
func (s *Service) honeypotViewLocked(c *config, now time.Time) []HoneypotView {
	out := make([]HoneypotView, 0, len(c.honeypots))
	for id, hp := range c.honeypots {
		v := HoneypotView{HostID: id, Domains: slices.Clone(hp.Domains)}
		if st := s.hp[id]; st != nil {
			v.Hits24h, v.WouldBan24h, v.LastHitAt = st.hits.sum(RuleHoneypot, now), st.would.sum(RuleHoneypot, now), st.last
		}
		out = append(out, v)
	}
	for id := range s.hp {
		if _, ok := c.honeypots[id]; !ok {
			delete(s.hp, id)
		}
	}
	slices.SortFunc(out, func(a, b HoneypotView) int {
		return cmp.Or(cmp.Compare(a.Domains[0], b.Domains[0]), cmp.Compare(a.HostID, b.HostID))
	})
	return out
}

// pushAlert pushes an automatic block to CrowdSec: a honeypot block (honeypot != "") with ScenarioHoneypot when the
// sink takes a scenario, every other block with PushBlock (npme/scanner).
func (s *Service) pushAlert(target netip.Prefix, until time.Time, patterns []string, honeypot string) {
	if s.o.Alerts == nil {
		return
	}
	if sc, ok := s.o.Alerts.(ScenarioAlertSink); ok && honeypot != "" {
		sc.PushBlockScenario(target, until, patterns, ScenarioHoneypot)
		return
	}
	s.o.Alerts.PushBlock(target, until, patterns)
}
