package crowdsec

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// MaxAddresses is the most addresses CrowdSec blocks at once (Ruling 25); further decisions are skipped as "limit".
// Captcha addresses count too.
const MaxAddresses = 100000

// MaxRanges is the most ranges CrowdSec blocks through the range file (ranges too large to expand, P18 g3a #6).
const MaxRanges = 10000

// Decision types npme applies.
const (
	TypeBan     = "ban"
	TypeCaptcha = "captcha"
)

// Skip reasons of a decision that blocks no address.
const (
	SkipUnsupportedType  = "unsupported_type"  // not a ban (a captcha while no captcha provider is set)
	SkipUnsupportedScope = "unsupported_scope" // not ip or range (country, as, username, …)
	SkipInvalidValue     = "invalid_value"     // value or duration does not parse
	// SkipRangeTooLarge: a ban range shorter than IPv4 /16 or IPv6 /48; a captcha range shorter than IPv4 /24 or IPv6 /120
	SkipRangeTooLarge = "range_too_large"
	SkipProtected     = "protected" // every address is never blocked (loopback, proxy profiles, allow list, private)
	SkipLimit         = "limit"     // MaxAddresses reached
)

// Ranges up to minV4Bits / minV6Bits are expanded into marker files; ban ranges down to netV4Bits / netV6Bits go to
// the range file (an nginx reload), shorter ones are skipped.
const (
	minV4Bits = 24
	minV6Bits = 120
	netV4Bits = 16
	netV6Bits = 48
)

// decision is one stored decision: the LAPI fields, the covered prefix (a single address has the full length), the
// local expiry and the outcome of the last apply.
type decision struct {
	d       Decision
	prefix  netip.Prefix // invalid when static is set
	net     bool         // prefix is too large to expand: a range of the range file (bans only)
	captcha bool         // type captcha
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
	x.captcha = strings.EqualFold(d.Type, TypeCaptcha)
	if !strings.EqualFold(d.Type, TypeBan) && !x.captcha {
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
		if x.captcha || (p.Addr().Is4() && p.Bits() < netV4Bits) || (p.Addr().Is6() && p.Bits() < netV6Bits) {
			x.static = SkipRangeTooLarge
		} else {
			x.prefix, x.net = p, true
		}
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

var builtinNets = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("0.0.0.0/32"), netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("::/128"), netip.MustParsePrefix("ff00::/8"),
}

// builtinProtectedNet reports whether p holds an address of builtinProtected.
func builtinProtectedNet(p netip.Prefix) bool {
	for _, q := range builtinNets {
		if q.Overlaps(p) {
			return true
		}
	}
	return false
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
	captcha      map[netip.Addr]struct{} // addresses of captcha decisions (never one of want)
	nets         []netip.Prefix          // ranges of the range file
	dead         []int64                 // decisions whose local expiry has passed
	changed      map[int64]string        // decisions whose skip reason changes, with the new one ("" = applied)
	newlySkipped map[string]int          // decisions newly skipped, by reason (for the counter)
	skipped      map[string]int          // current decisions that block nothing, by reason
	scopes       map[string]int          // current decisions by lowercased scope (ip, range, other)
	decisions    int
	// protected are the decisions of exactly one address (scope ip) skipped as protected by the never-ban set; ranges
	// are never in it (they are only skipped)
	protected []protectedDecision
}

// planOptions are the inputs of plan besides the table: which addresses and ranges may be blocked and whether
// captcha decisions apply (a captcha provider is set).
type planOptions struct {
	blockable    func(netip.Addr) bool
	blockableNet func(netip.Prefix) bool
	captcha      bool
}

// plan decides which addresses are blocked: expired decisions are left out, the others go in order (origins of
// keepFirst first, then lower ID = older first), every address the blockable function allows, at most MaxAddresses
// (bans and captchas together) and MaxRanges ranges. A ban wins over a captcha of the same address. It only reads t:
// the Run goroutine is the only writer of the table, so it runs outside the service lock, and commit stores the
// result under it.
func (t *table) plan(now time.Time, o planOptions) plan {
	blockable := o.blockable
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
	p.captcha = map[netip.Addr]struct{}{}
	seenNet := map[netip.Prefix]bool{}
	for _, it := range items {
		x := it.x
		skip := x.static
		if skip == "" && x.captcha && !o.captcha {
			skip = SkipUnsupportedType
		}
		switch {
		case skip != "":
		case x.net:
			switch {
			case builtinProtectedNet(x.prefix) || (o.blockableNet != nil && !o.blockableNet(x.prefix)):
				skip = SkipProtected
			case seenNet[x.prefix]:
			case len(p.nets) >= MaxRanges:
				skip = SkipLimit
			default:
				seenNet[x.prefix] = true
				p.nets = append(p.nets, x.prefix)
			}
		default:
			dst := p.want
			if x.captcha {
				dst = p.captcha
			}
			applied, allowed := false, false
			each(x.prefix, func(a netip.Addr) bool {
				if builtinProtected(a) || !blockable(a) {
					return true
				}
				allowed = true
				if _, ok := dst[a]; ok {
					applied = true
					return true
				}
				if len(p.want)+len(p.captcha) >= MaxAddresses {
					return false
				}
				dst[a] = struct{}{}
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
		if skip == SkipProtected && !x.net && strings.EqualFold(x.d.Scope, "ip") && x.prefix.IsSingleIP() && !builtinProtected(x.prefix.Addr()) {
			p.protected = append(p.protected, protectedDecision{id: it.id, addr: x.prefix.Addr(), value: x.d.Value,
				scenario: x.d.Scenario, origin: x.d.Origin})
		}
		sc := strings.ToLower(x.d.Scope)
		if sc != "ip" && sc != "range" {
			sc = "other"
		}
		p.scopes[sc]++
	}
	for a := range p.captcha {
		if _, banned := p.want[a]; banned {
			delete(p.captcha, a)
		}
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
