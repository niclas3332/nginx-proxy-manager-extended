// Package threats answers the Threats page (F6 goal 12): the requests npme refused by reason, the scanner detection,
// the block conversion funnel to CrowdSec, the top lists and the profile of one address. It reads the analytics
// rollups and raw rows, the scanner blocks and the CrowdSec decision history and joins them in Go over bounded sets.
package threats

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

// MaxBlocked is the number of blocks the funnel joins: above it the newest are used (Funnel.Sampled).
const MaxBlocked = 10000

// topLimit is the length of the raw top lists.
const topLimit = 10

// BlockSource reads the scanner blocks (scanner.Service).
type BlockSource interface {
	// BlocksIn returns the blocks created in [from, to), newest first, at most limit; more reports that more exist.
	BlocksIn(ctx context.Context, from, to time.Time, limit int) (list []scanner.Block, more bool, err error)
	// BlocksFor returns every block of an address and every range block containing it, also ended ones.
	BlocksFor(ctx context.Context, a netip.Addr) ([]scanner.Block, error)
}

// SuspectSource is the scanner's watch list (scanner.Service).
type SuspectSource interface {
	Watched() []netip.Addr
}

// Options are the sources of the service. CS may be nil (no CrowdSec history: the CrowdSec steps of the funnel stay
// 0); Blocks and Scanner may be nil (tests: no blocks, nothing watched).
type Options struct {
	Analytics *analytics.Query
	CS        *analytics.CSHistory
	Blocks    BlockSource
	Scanner   SuspectSource
	Now       func() time.Time
}

// Service answers the Threats queries.
type Service struct{ o Options }

// New creates the service; o.Analytics must be set.
func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Service{o: o}
}

// Ranges are the ranges of the Threats page: 24h and 7d in hour buckets, 30d in day buckets, ending now.
var Ranges = []string{"24h", "7d", "30d"}

// window returns the range rng ending now and its step.
func (s *Service) window(rng string) (from, to time.Time, step string, err error) {
	to = s.o.Now().UTC()
	switch rng {
	case "", "24h":
		return to.Add(-24 * time.Hour), to, "hour", nil
	case "7d":
		return to.Add(-7 * 24 * time.Hour), to, "hour", nil
	case "30d":
		return to.Add(-30 * 24 * time.Hour), to, "day", nil
	}
	return time.Time{}, time.Time{}, "", &hosts.ValidationError{Field: "range", Reason: "must be " + strings.Join(Ranges, ", ")}
}

// KPIs are the numbers of the tiles. The pointers are nil when the range starts before the raw retention.
type KPIs struct {
	Rejected          int64
	RejectedShare     float64 // rejected / requests (0..1)
	RejectedAddresses *int64
	// DetectedAddresses are the addresses with a rule hit (raw rows) or a many_404s, host_sweep or rate_limit block.
	DetectedAddresses *int64
	WatchedNow        int64
	// DetectionRate is detected addresses / all distinct full addresses of the range.
	DetectionRate *float64
}

// RuleCount is the number of distinct addresses that hit a rule.
type RuleCount struct {
	Rule      string
	Addresses int64
}

// Summary is the answer of Summary.
type Summary struct {
	Range string
	// Counts are the requests by block class and rule per bucket, with the top hosts and countries (rollups).
	Counts analytics.ThreatCounts
	KPIs   KPIs
	// Raw reports that the range lies inside the raw retention: Detection, Funnel and the raw top lists are set.
	Raw bool
	// Detection maps a rule to its distinct addresses (nil when Raw is false).
	Detection map[string]int64
	Funnel    *Funnel
	// FunnelNote says why Funnel is nil ("" when it is set).
	FunnelNote string
	// ASNs, Paths and UserAgents are the top lists of refused or rule-hit requests (nil when Raw is false).
	ASNs, Paths, UserAgents []analytics.TopItem
	// Rules are the rules by distinct addresses, largest first (empty when Raw is false).
	Rules []RuleCount
	// Hashes are the addresses as keyed hashes (only with a salt; beyond the raw retention only the watched ones).
	Hashes *AddrHashes
}

// AddrHash is one address of the Threats numbers as a keyed hash (addrHash over the stored address text, or over the
// range text of an address-rule range block) with what it did on this instance in the range, so a fleet view that
// sends one salt to every instance counts an address seen on several instances once (owner UX round 2026-12-21, item 29).
type AddrHash struct {
	Hash string
	// Requests, RefusedRequests and RuleHits count its requests (raw rows); LastSeen is its last request (unix ms, 0 = none).
	Requests, RefusedRequests, RuleHits, LastSeen int64
	// Rules are the rules that detected it: request rules from the raw rows, address rules from the blocks.
	Rules []string
	// Watched: on the scanner's watch list now.
	Watched bool
	// Blocks are its npme blocks of the range (the funnel's blocked addresses); Pushed, Banned, CameBack and
	// KnownBefore as in Funnel.
	Blocks                                int64
	Pushed, Banned, CameBack, KnownBefore bool
}

// AddrHashes are the address hashes of a Summary with a salt.
type AddrHashes struct {
	// Addresses are all distinct addresses of the range (the base of the detection rate; 0 beyond the raw retention).
	Addresses int64
	// Items: the refused, detected, watched and blocked addresses first, then the others, at most MaxHashes; More: more
	// addresses exist.
	Items []AddrHash
	More  bool
}

// ruleHitCond is the condition rule:not:none (requests with a rule hit).
var ruleHitCond = func() []analytics.Cond {
	c, err := analytics.ParseConds([]string{"rule:not:none"})
	if err != nil {
		panic(err)
	}
	return c
}()

// addressRules are the rules of an address (never of one request): they come from the blocks with their reason.
var addressRules = []string{scanner.RuleMany404s, scanner.RuleHostSweep, scanner.RuleRateLimit}

// blockRule returns the rule of an automatic block reason (rule:<id>); "" otherwise. Copies of fleet blocks (fleet:*)
// count only on the instance that made the block (its own rule:<id> block), so a fleet view that adds up the
// instances counts each address once and not once per instance that holds a copy (owner UX round 2026-12-21).
func blockRule(reason string) string {
	if r, ok := strings.CutPrefix(reason, scanner.ReasonRulePrefix); ok {
		return r
	}
	return ""
}

// npmeBlock reports whether a block reason is one of npme's own blocks for the funnel: rule:*, auto and honeypot:*.
// Fleet copies (fleet:*) are left out like blockRule does: the instance that made the block counts it.
func npmeBlock(reason string) bool {
	return reason == "auto" || strings.HasPrefix(reason, scanner.ReasonRulePrefix) || strings.HasPrefix(reason, "honeypot:")
}

// Summary answers the Threats page for f (its From and To are replaced by the range rng: 24h, 7d or 30d ending now).
func (s *Service) Summary(ctx context.Context, f analytics.Filter, rng string) (Summary, error) {
	return s.SummaryHashed(ctx, f, rng, nil)
}

// SummaryHashed is Summary with the address hashes under salt (nil = none, else MinSalt to MaxSalt bytes).
func (s *Service) SummaryHashed(ctx context.Context, f analytics.Filter, rng string, salt []byte) (Summary, error) {
	from, to, step, err := s.window(rng)
	if err != nil {
		return Summary{}, err
	}
	if err := checkSalt(salt); err != nil {
		return Summary{}, err
	}
	f.From, f.To = from, to
	out := Summary{Range: cmp.Or(rng, "24h"), Detection: nil}
	if out.Counts, err = s.o.Analytics.ThreatCounts(ctx, f, step); err != nil {
		return Summary{}, err
	}
	c := out.Counts
	out.KPIs.Rejected = c.Rejected
	if c.Requests > 0 {
		out.KPIs.RejectedShare = float64(c.Rejected) / float64(c.Requests)
	}
	var watched []netip.Addr
	if s.o.Scanner != nil {
		watched = s.o.Scanner.Watched()
	}
	out.KPIs.WatchedNow = int64(len(watched))
	out.Rules = []RuleCount{}
	out.Raw = s.o.Analytics.InRaw(from)
	beyond := func() (Summary, error) {
		out.Raw = false
		out.FunnelNote = "The address-level numbers need raw request rows: the range starts before the raw retention (raw_retention_days)."
		if salt != nil {
			out.Hashes = addrHashes(salt, nil, false, 0, nil, watched, nil)
		}
		return out, nil
	}
	if !out.Raw {
		return beyond()
	}
	raw, err := s.o.Analytics.ThreatRaw(ctx, f, topLimit)
	if errors.Is(err, analytics.ErrOutsideRawRetention) { // the retention moved between the two checks
		return beyond()
	}
	if err != nil {
		return Summary{}, err
	}
	var addrs []analytics.ThreatAddr
	addrsMore := false
	if salt != nil {
		addrs, addrsMore, err = s.o.Analytics.ThreatAddrs(ctx, f, MaxHashes)
		if errors.Is(err, analytics.ErrOutsideRawRetention) {
			return beyond()
		}
		if err != nil {
			return Summary{}, err
		}
	}
	out.ASNs, out.Paths, out.UserAgents = raw.ASNs, raw.Paths, raw.UserAgents
	out.KPIs.RejectedAddresses = &raw.RejectedAddresses

	var blocks []scanner.Block
	more := false
	if s.o.Blocks != nil {
		if blocks, more, err = s.o.Blocks.BlocksIn(ctx, from, to, MaxBlocked); err != nil {
			return Summary{}, fmt.Errorf("threats: blocks: %w", err)
		}
	}
	// detection: per-request rules from raw rows, address rules from the blocks
	detected := raw.Detected // address → first rule hit (ms)
	extra := map[string]struct{}{}
	byRule := map[string]map[string]struct{}{}
	for _, b := range blocks {
		r := blockRule(b.Reason)
		if !slices.Contains(addressRules, r) {
			continue
		}
		t := b.Target()
		if byRule[r] == nil {
			byRule[r] = map[string]struct{}{}
		}
		byRule[r][t] = struct{}{}
		if _, ok := detected[t]; !ok {
			extra[t] = struct{}{}
		}
	}
	out.Detection = map[string]int64{}
	for r, n := range raw.DetectedByRule {
		out.Detection[r] = n
	}
	for r, set := range byRule {
		out.Detection[r] += int64(len(set))
	}
	for r, n := range out.Detection {
		out.Rules = append(out.Rules, RuleCount{Rule: r, Addresses: n})
	}
	slices.SortFunc(out.Rules, func(a, b RuleCount) int {
		return cmp.Or(cmp.Compare(b.Addresses, a.Addresses), cmp.Compare(a.Rule, b.Rule))
	})
	extraKeys := func() []string {
		keys := make([]string, 0, len(extra))
		for t := range extra {
			keys = append(keys, t)
		}
		return keys
	}
	if raw.DetectedSampled && len(extra) > 0 {
		// detected holds only the first MaxThreatAddrs addresses with a rule hit: a block target with a rule hit beyond
		// them is counted in raw.DetectedAddresses already, so it is no extra address
		fr := f
		fr.Conds = append(slices.Clone(f.Conds), ruleHitCond...)
		hit, err := s.o.Analytics.LastSeen(ctx, fr, extraKeys())
		if err != nil {
			return Summary{}, err
		}
		for t := range hit {
			delete(extra, t)
		}
	}
	nDetected := raw.DetectedAddresses + int64(len(extra))
	out.KPIs.DetectedAddresses = &nDetected
	// all distinct addresses: an extra target with requests in the range is in raw.Addresses already (owner: never
	// count an address twice)
	seen, err := s.o.Analytics.LastSeen(ctx, f, extraKeys())
	if err != nil {
		return Summary{}, err
	}
	all := raw.Addresses
	for t := range extra {
		if _, ok := seen[t]; !ok {
			all++
		}
	}
	if all > 0 {
		rate := float64(nDetected) / float64(all)
		out.KPIs.DetectionRate = &rate
	}

	fn, outcomes, err := s.funnel(ctx, f, blocks, more, detected, extra, watched)
	if err != nil {
		return Summary{}, err
	}
	fn.Detected = nDetected
	out.Funnel = &fn
	if salt != nil {
		out.Hashes = addrHashes(salt, addrs, addrsMore, all, byRule, watched, outcomes)
	}
	return out, nil
}

// addrHashes joins the raw addresses (more: the query cut them at MaxHashes), the address rules of the blocks (rule →
// targets), the watch list and the funnel outcomes per address into the hashes under salt; all is the number of
// distinct addresses of the range.
func addrHashes(salt []byte, addrs []analytics.ThreatAddr, more bool, all int64, byRule map[string]map[string]struct{},
	watched []netip.Addr, outcomes map[string]blockedOutcome) *AddrHashes {
	by := map[string]*AddrHash{}
	get := func(key string) *AddrHash {
		h := by[key]
		if h == nil {
			h = &AddrHash{}
			by[key] = h
		}
		return h
	}
	for _, a := range addrs {
		h := get(a.IP)
		h.Requests, h.RefusedRequests, h.RuleHits, h.LastSeen = a.Requests, a.Refused, a.RuleHits, a.LastSeen
		h.Rules = append(h.Rules, a.Rules...)
	}
	for r, set := range byRule {
		for t := range set {
			h := get(t)
			h.Rules = append(h.Rules, r)
		}
	}
	for _, a := range watched {
		get(a.String()).Watched = true
	}
	for ip, o := range outcomes {
		h := get(ip)
		h.Blocks, h.Pushed, h.Banned, h.KnownBefore, h.CameBack = o.blocks, o.pushed, o.banned, o.known, o.back
	}
	flagged := func(h *AddrHash) bool {
		return h.RefusedRequests > 0 || h.RuleHits > 0 || len(h.Rules) > 0 || h.Watched || h.Blocks > 0
	}
	keys := make([]string, 0, len(by))
	for k := range by {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		x, y := by[a], by[b]
		if fx, fy := flagged(x), flagged(y); fx != fy {
			if fx {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(y.RefusedRequests+y.RuleHits, x.RefusedRequests+x.RuleHits), cmp.Compare(y.Requests, x.Requests), cmp.Compare(a, b))
	})
	out := &AddrHashes{Addresses: all, Items: []AddrHash{}, More: more}
	if len(keys) > MaxHashes {
		keys, out.More = keys[:MaxHashes], true
	}
	for _, k := range keys {
		h := *by[k]
		h.Hash = addrHash(salt, k)
		slices.Sort(h.Rules)
		h.Rules = slices.Compact(h.Rules)
		out.Items = append(out.Items, h)
	}
	return out
}

// AddressesAnswer is the answer of Addresses: From is the start of the rows read (the range start, or the start of
// the raw retention when that is later).
type AddressesAnswer struct {
	From, To int64
	Items    []analytics.AddrRow
}

// Addresses returns up to limit (1..500, 0 = 100) full addresses of the range that were refused or hit a rule (raw
// rows; a range starting before the raw retention reads from its start).
func (s *Service) Addresses(ctx context.Context, f analytics.Filter, rng string, limit int) (AddressesAnswer, error) {
	from, to, _, err := s.window(rng)
	if err != nil {
		return AddressesAnswer{}, err
	}
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > 500 {
		return AddressesAnswer{}, &hosts.ValidationError{Field: "limit", Reason: "must be between 1 and 500"}
	}
	if start := s.o.Analytics.RawStart(); from.Before(start) {
		from = start.Add(time.Second) // the query takes its own now: stay inside the retention
	}
	f.From, f.To = from, to
	out := AddressesAnswer{From: from.UnixMilli(), To: to.UnixMilli(), Items: []analytics.AddrRow{}}
	if !from.Before(to) {
		return out, nil
	}
	items, err := s.o.Analytics.Addresses(ctx, f, limit)
	if err != nil {
		return AddressesAnswer{}, err
	}
	out.Items = items
	return out, nil
}
