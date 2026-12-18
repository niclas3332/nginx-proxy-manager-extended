package crowdsec

import (
	"cmp"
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

// replaced returns a new table that holds exactly list (a startup answer); outcomes of kept IDs are carried over. t is
// only read, so the work runs outside the service lock.
func (t *table) replaced(list []Decision, now time.Time) *table {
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
	return &table{byID: next}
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

// keepFirst are the origins whose decisions block first when MaxAddresses is reached: the admin's own bans (cscli,
// console) and the local detections (crowdsec) go before community lists.
var keepFirst = []string{"cscli", "crowdsec", "console"}

// plan is the outcome of an apply, computed from the table without changing it.
type plan struct {
	want         map[netip.Addr]struct{} // blocked addresses
	dead         []int64                 // decisions whose local expiry has passed
	changed      map[int64]string        // decisions whose skip reason changes, with the new one ("" = applied)
	newlySkipped map[string]int          // decisions newly skipped, by reason (for the counter)
	skipped      map[string]int          // current decisions that block nothing, by reason
	scopes       map[string]int          // current decisions by lowercased scope (ip, range, other)
	decisions    int
}

// plan decides which addresses are blocked: expired decisions are left out, the others go in order (origins of
// keepFirst first, then lower ID = older first), every address the blockable function allows, at most MaxAddresses.
// It only reads t: the Run goroutine is the only writer of the table, so it runs outside the service lock, and
// commit stores the result under it.
func (t *table) plan(now time.Time, blockable func(netip.Addr) bool) plan {
	type item struct {
		id    int64
		first bool
		x     *decision
	}
	p := plan{changed: map[int64]string{}, newlySkipped: map[string]int{}, skipped: map[string]int{},
		scopes: map[string]int{"ip": 0, "range": 0}}
	items := make([]item, 0, len(t.byID))
	for id, x := range t.byID {
		if !now.Before(x.until) {
			p.dead = append(p.dead, id)
			continue
		}
		first := slices.ContainsFunc(keepFirst, func(o string) bool { return strings.EqualFold(o, x.d.Origin) })
		items = append(items, item{id: id, first: first, x: x})
	}
	slices.SortFunc(items, func(a, b item) int {
		if a.first != b.first {
			if a.first {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.id, b.id)
	})
	p.want = make(map[netip.Addr]struct{}, min(len(items), MaxAddresses))
	for _, it := range items {
		x := it.x
		skip := x.static
		if x.static == "" {
			applied, allowed := false, false
			each(x.prefix, func(a netip.Addr) bool {
				if builtinProtected(a) || !blockable(a) {
					return true
				}
				allowed = true
				if _, ok := p.want[a]; ok {
					applied = true
					return true
				}
				if len(p.want) >= MaxAddresses {
					return false
				}
				p.want[a] = struct{}{}
				applied = true
				return true
			})
			switch {
			case applied:
			case allowed:
				skip = SkipLimit
			default:
				skip = SkipProtected
			}
		}
		if skip != x.skip || skip != x.counted {
			p.changed[it.id] = skip
		}
		if skip != x.counted && skip != "" {
			p.newlySkipped[skip]++
		}
		if skip != "" {
			p.skipped[skip]++
		}
		sc := strings.ToLower(x.d.Scope)
		if sc != "ip" && sc != "range" {
			sc = "other"
		}
		p.scopes[sc]++
	}
	p.decisions = len(items)
	return p
}

// commit stores a plan of t: drops the expired decisions and records the changed skip reasons (also as counted).
func (t *table) commit(p plan) {
	for _, id := range p.dead {
		delete(t.byID, id)
	}
	for id, skip := range p.changed {
		if x := t.byID[id]; x != nil {
			x.skip, x.counted = skip, skip
		}
	}
}
