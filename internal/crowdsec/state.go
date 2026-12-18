package crowdsec

import (
	"net/netip"
	"slices"
	"strings"
	"time"
)

// MaxAddresses is the most addresses CrowdSec blocks at once (Ruling 25); further decisions are skipped as "limit".
const MaxAddresses = 100000

// Skip reasons of a decision that blocks no address.
const (
	SkipUnsupportedType  = "unsupported_type"  // not a ban
	SkipUnsupportedScope = "unsupported_scope" // not ip or range (country, as, username, …)
	SkipInvalidValue     = "invalid_value"     // value or duration does not parse
	SkipRangeTooLarge    = "range_too_large"   // IPv4 shorter than /24, IPv6 shorter than /120
	SkipProtected        = "protected"         // every address is never blocked (loopback, proxy profiles, allow list, private)
	SkipLimit            = "limit"             // MaxAddresses reached
)

const (
	minV4Bits = 24
	minV6Bits = 120
)

// decision is one stored decision: the LAPI fields, the covered prefix (a single address has the full length), the
// local expiry and the outcome of the last apply.
type decision struct {
	d       Decision
	prefix  netip.Prefix // invalid when static is set
	until   time.Time
	static  string // skip reason known from the decision itself
	skip    string // skip reason of the last apply ("" = applied)
	counted string // skip reason last counted in npme_crowdsec_skipped_total
}

// newDecision parses d received at now. ok false = the decision is already expired (duration ≤ 0) and is not kept.
func newDecision(d Decision, now time.Time) (*decision, bool) {
	x := &decision{d: d}
	dur, err := time.ParseDuration(strings.TrimSpace(d.Duration))
	if err != nil {
		x.static = SkipInvalidValue
		x.until = now.Add(24 * time.Hour) // shown for a day, then dropped (a missed delete cannot stay forever)
	} else if dur <= 0 {
		return nil, false
	} else {
		x.until = now.Add(dur)
	}
	if !strings.EqualFold(d.Type, "ban") {
		x.static = SkipUnsupportedType
		return x, true
	}
	scope := strings.ToLower(d.Scope)
	if scope != "ip" && scope != "range" {
		x.static = SkipUnsupportedScope
		return x, true
	}
	if x.static != "" {
		return x, true
	}
	p, ok := parseValue(strings.TrimSpace(d.Value), scope == "range")
	switch {
	case !ok:
		x.static = SkipInvalidValue
	case (p.Addr().Is4() && p.Bits() < minV4Bits) || (p.Addr().Is6() && p.Bits() < minV6Bits):
		x.static = SkipRangeTooLarge
	default:
		x.prefix = p
	}
	return x, true
}

// parseValue parses an address or prefix (masked, IPv4-mapped forms unmapped, zones dropped). An ip scope accepts
// only a single address (an address or a /32 or /128 prefix).
func parseValue(v string, isRange bool) (netip.Prefix, bool) {
	var p netip.Prefix
	if a, err := netip.ParseAddr(v); err == nil {
		a = a.WithZone("")
		p = netip.PrefixFrom(a, a.BitLen())
	} else if q, err := netip.ParsePrefix(v); err == nil {
		p = q.Masked()
	} else {
		return netip.Prefix{}, false
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	if !isRange && p.Bits() != p.Addr().BitLen() {
		return netip.Prefix{}, false
	}
	return p, true
}

// each calls fn for every address of p (at most 256 for the accepted prefixes) until fn returns false.
func each(p netip.Prefix, fn func(netip.Addr) bool) {
	a := p.Addr()
	for a.IsValid() && p.Contains(a) {
		if !fn(a) {
			return
		}
		a = a.Next()
	}
}

// builtinProtected are addresses CrowdSec never blocks, whatever the Blocker says.
func builtinProtected(a netip.Addr) bool {
	return !a.IsValid() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast()
}

// table is the decision state of one LAPI: every current decision by ID.
type table struct {
	byID map[int64]*decision
}

func newTable() *table { return &table{byID: map[int64]*decision{}} }

// replace makes the table hold exactly list (a startup answer). Outcomes of kept IDs are carried over.
func (t *table) replace(list []Decision, now time.Time) {
	next := make(map[int64]*decision, len(list))
	for _, d := range list {
		x, ok := newDecision(d, now)
		if !ok {
			continue
		}
		if old := t.byID[d.ID]; old != nil {
			x.skip, x.counted = old.skip, old.counted
		}
		next[d.ID] = x
	}
	t.byID = next
}

// delta applies a stream answer: deleted first, then new (a new decision with a known ID replaces it).
func (t *table) delta(s Stream, now time.Time) {
	for _, d := range s.Deleted {
		delete(t.byID, d.ID)
	}
	for _, d := range s.New {
		x, ok := newDecision(d, now)
		if !ok {
			delete(t.byID, d.ID)
			continue
		}
		if old := t.byID[d.ID]; old != nil {
			x.skip, x.counted = old.skip, old.counted
		}
		t.byID[d.ID] = x
	}
}

// expire drops decisions whose local expiry has passed.
func (t *table) expire(now time.Time) {
	for id, x := range t.byID {
		if !now.Before(x.until) {
			delete(t.byID, id)
		}
	}
}

// apply decides which addresses are blocked: decisions in ID order (older first), every address the blockable
// function allows, at most MaxAddresses. It records each decision's skip reason and returns the blocked addresses
// and the newly skipped decisions by reason (for the counter).
func (t *table) apply(blockable func(netip.Addr) bool) (want map[netip.Addr]struct{}, newlySkipped map[string]int) {
	ids := make([]int64, 0, len(t.byID))
	for id := range t.byID {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	want = make(map[netip.Addr]struct{}, min(len(ids), MaxAddresses))
	newlySkipped = map[string]int{}
	for _, id := range ids {
		x := t.byID[id]
		x.skip = x.static
		if x.static == "" {
			applied, allowed := false, false
			each(x.prefix, func(a netip.Addr) bool {
				if builtinProtected(a) || !blockable(a) {
					return true
				}
				allowed = true
				if _, ok := want[a]; ok {
					applied = true
					return true
				}
				if len(want) >= MaxAddresses {
					return false
				}
				want[a] = struct{}{}
				applied = true
				return true
			})
			switch {
			case applied:
			case allowed:
				x.skip = SkipLimit
			default:
				x.skip = SkipProtected
			}
		}
		if x.skip != x.counted {
			if x.skip != "" {
				newlySkipped[x.skip]++
			}
			x.counted = x.skip
		}
	}
	return want, newlySkipped
}

// skipped returns the current decisions that block nothing, by reason.
func (t *table) skipped() map[string]int {
	out := map[string]int{}
	for _, x := range t.byID {
		if x.skip != "" {
			out[x.skip]++
		}
	}
	return out
}

// scopes returns the current decisions by lowercased scope (ip, range, other).
func (t *table) scopes() map[string]int {
	out := map[string]int{"ip": 0, "range": 0}
	for _, x := range t.byID {
		s := strings.ToLower(x.d.Scope)
		if s != "ip" && s != "range" {
			s = "other"
		}
		out[s]++
	}
	return out
}
