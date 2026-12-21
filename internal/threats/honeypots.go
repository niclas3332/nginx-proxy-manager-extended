package threats

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

// Honeypot statistics (owner UX round 2026-12-21, item 27): how well the honeypot hosts work in a range.

// MaxHoneypotHashes bounds the address hashes of a honeypot statistics answer (HoneypotStats.Hashes).
const MaxHoneypotHashes = 10000

// topCountries is the length of the country lists of the honeypot statistics.
const topCountries = 5

// HoneypotHost is a honeypot host of this instance (hosts of kind honeypot, enabled or not).
type HoneypotHost struct {
	ID        string
	Domains   []string
	Enabled   bool
	CreatedAt time.Time
}

// HoneypotNumbers are the numbers of one honeypot host or of all of them.
type HoneypotNumbers struct {
	// Hits are the requests to the honeypot (not ACME challenges, not 421 answers); Addresses the distinct full
	// addresses among them (caught).
	Hits, Addresses int64
	// Blocked are the addresses a block of the honeypot (reason honeypot:<domain>) covers that was made in the range.
	Blocked int64
	// HitRealBefore are the blocked addresses with a request to a real host (not a honeypot, not the default server) in
	// the range before their block.
	HitRealBefore int64
	// SavedRequests are the refused requests of the blocked addresses to the real hosts at or after their block.
	SavedRequests int64
	// Countries are the countries with the most caught addresses (at most 5).
	Countries []analytics.CountryCount
}

// HoneypotStat is one honeypot host with its numbers and its first hit after its creation.
type HoneypotStat struct {
	HoneypotHost
	HoneypotNumbers
	// FirstHit is the first hit at or after the creation (zero = none known); FirstHitHourly: from the hour rollups.
	FirstHit       time.Time
	FirstHitHourly bool
}

// HoneypotHash is one address of the statistics as a keyed hash (the first 8 bytes of HMAC-SHA256 with the caller's
// salt over the stored address text: the full address, or the /24 or /48 where the privacy level truncated it), so a
// fleet view that sends the same salt to every instance counts an address seen on several instances once, and nobody
// without the salt can reverse it. Caught: it hit a honeypot here;
// Blocked: a honeypot block of this instance covers it; Fleet: only a copy of another instance's honeypot block covers
// it; HitRealBefore: it sent a request to a real host here before that block.
type HoneypotHash struct {
	Hash, Country                         string
	Caught, Blocked, Fleet, HitRealBefore bool
}

// HoneypotStats is the answer of Honeypots.
type HoneypotStats struct {
	Range string
	// From is the start of the rows read: the range start, or the start of the raw retention when that is later
	// (Partial).
	From, To time.Time
	Partial  bool
	Hosts    []HoneypotStat
	// Total are the numbers over all honeypot hosts of this instance (addresses counted once), also blocks of honeypot
	// hosts that no longer exist.
	Total HoneypotNumbers
	// FleetBlocked, FleetHitRealBefore and FleetSavedRequests are the same numbers for the copies of honeypot blocks of
	// other instances (fleet:honeypot:<domain>) for addresses without an own honeypot block.
	FleetBlocked, FleetHitRealBefore, FleetSavedRequests int64
	// Hashes are the caught and blocked addresses (caught ones with the most hits first), at most MaxHoneypotHashes;
	// HashesMore: more exist. Empty without a salt.
	Hashes     []HoneypotHash
	HashesMore bool
	// Sampled: more than analytics.MaxHoneypotPairs (honeypot, address) pairs; BlocksSampled: more than MaxBlocked
	// blocks in the range (the newest were used).
	Sampled, BlocksSampled bool
}

// MinHoneypotSalt is the shortest salt Honeypots takes for the address hashes (bytes).
const MinHoneypotSalt = 16

// addrHash is the hash of a stored address text in HoneypotHash: HMAC-SHA256 with salt, first 8 bytes, hex.
func addrHash(salt []byte, value string) string {
	m := hmac.New(sha256.New, salt)
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil)[:8])
}

// blockedAddr is an address a honeypot block covers: its earliest such block (unix ms), the honeypot host ("" =
// unknown, fleet copy or a host that no longer exists) and whether only a fleet copy covers it.
type blockedAddr struct {
	at    int64
	host  string
	fleet bool
}

// Honeypots answers the honeypot statistics of the range rng (24h, 7d or 30d ending now) for the honeypot hosts hps.
// salt (nil or at least MinHoneypotSalt bytes) keys the address hashes; without it the answer has no hashes.
func (s *Service) Honeypots(ctx context.Context, hps []HoneypotHost, rng string, salt []byte) (HoneypotStats, error) {
	from, to, _, err := s.window(rng)
	if err != nil {
		return HoneypotStats{}, err
	}
	if salt != nil && len(salt) < MinHoneypotSalt {
		return HoneypotStats{}, &hosts.ValidationError{Field: "salt", Reason: fmt.Sprintf("must be at least %d bytes", MinHoneypotSalt)}
	}
	out := HoneypotStats{Range: cmp.Or(rng, "24h"), To: to, Hosts: []HoneypotStat{}, Hashes: []HoneypotHash{}}
	if start := s.o.Analytics.RawStart(); from.Before(start) {
		from, out.Partial = start.Add(time.Second), true // the query takes its own now: stay inside the retention
	}
	out.From = from
	ids := make([]string, len(hps))
	created := map[string]int64{}
	byDomain := map[string]string{}
	for i, h := range hps {
		ids[i] = h.ID
		created[h.ID] = h.CreatedAt.UnixMilli()
		if len(h.Domains) > 0 {
			byDomain[strings.ToLower(h.Domains[0])] = h.ID
		}
	}
	raw, err := s.o.Analytics.HoneypotRaw(ctx, ids, from, to)
	if err != nil {
		return HoneypotStats{}, err
	}
	out.Sampled = raw.Sampled
	first, err := s.o.Analytics.FirstHits(ctx, created)
	if err != nil {
		return HoneypotStats{}, err
	}

	// the blocks of the range: own honeypot blocks by host, copies of other instances' honeypot blocks
	var blocks []scanner.Block
	if s.o.Blocks != nil {
		if blocks, out.BlocksSampled, err = s.o.Blocks.BlocksIn(ctx, from, to, MaxBlocked); err != nil {
			return HoneypotStats{}, fmt.Errorf("threats: blocks: %w", err)
		}
	}
	blocked := map[string]blockedAddr{}
	mark := func(key string, b blockedAddr) {
		cur, ok := blocked[key]
		switch {
		case !ok, cur.fleet && !b.fleet, cur.fleet == b.fleet && b.at < cur.at:
			blocked[key] = b
		}
	}
	for _, b := range blocks {
		domain, own := strings.CutPrefix(b.Reason, scanner.ReasonHoneypotPrefix)
		if !own {
			var ok bool
			if domain, ok = strings.CutPrefix(b.Reason, scanner.ReasonFleetPrefix+scanner.ReasonHoneypotPrefix); !ok {
				continue
			}
		}
		ba := blockedAddr{at: b.CreatedAt.UnixMilli(), fleet: !own}
		if own {
			ba.host = byDomain[strings.ToLower(domain)]
		}
		if !b.Net.IsValid() {
			mark(b.IP.Unmap().String(), ba)
			continue
		}
		// a range block (the /64 of an IPv6 address): the caught addresses inside it, else the range itself
		inside := false
		for ip := range raw.Addrs {
			if a, err := netip.ParseAddr(ip); err == nil && b.Net.Contains(a) {
				mark(ip, ba)
				inside = true
			}
		}
		if !inside {
			mark(b.Net.String(), ba)
		}
	}
	at := map[string]int64{}
	for key, b := range blocked {
		if _, err := netip.ParseAddr(key); err == nil {
			at[key] = b.at
		}
	}
	activity, err := s.o.Analytics.RealActivity(ctx, ids, at, from, to)
	if err != nil {
		return HoneypotStats{}, err
	}

	stats := map[string]*HoneypotStat{}
	for _, h := range hps {
		st := &HoneypotStat{HoneypotHost: h, HoneypotNumbers: HoneypotNumbers{Countries: []analytics.CountryCount{}}}
		if r := raw.Hosts[h.ID]; r != nil {
			st.Hits, st.Addresses = r.Hits, r.Addresses
			st.Countries = r.Countries[:min(len(r.Countries), topCountries)]
		}
		if f, ok := first[h.ID]; ok {
			st.FirstHit, st.FirstHitHourly = time.UnixMilli(f.At).UTC(), f.Hourly
		}
		stats[h.ID] = st
	}
	out.Total.Hits, out.Total.Addresses = raw.Hits, int64(len(raw.Addrs))
	hashes := map[string]*HoneypotHash{}
	countries := map[string]int64{}
	for ip, a := range raw.Addrs {
		countries[a.Country]++
		hashes[ip] = &HoneypotHash{Country: a.Country, Caught: true}
	}
	out.Total.Countries = analytics.SortCountries(countries)
	out.Total.Countries = out.Total.Countries[:min(len(out.Total.Countries), topCountries)]
	for key, b := range blocked {
		act := activity[key]
		before := act.First != 0 && act.First < b.at
		if b.fleet {
			out.FleetBlocked++
			out.FleetSavedRequests += act.Saved
			out.FleetHitRealBefore += b2i(before)
		} else {
			out.Total.Blocked++
			out.Total.SavedRequests += act.Saved
			out.Total.HitRealBefore += b2i(before)
			if st := stats[b.host]; st != nil {
				st.Blocked++
				st.SavedRequests += act.Saved
				st.HitRealBefore += b2i(before)
			}
		}
		if _, err := netip.ParseAddr(key); err != nil {
			continue // a range: no address to hash
		}
		h := hashes[key]
		if h == nil {
			h = &HoneypotHash{}
			hashes[key] = h
		}
		h.Blocked, h.Fleet, h.HitRealBefore = !b.fleet, b.fleet, before
	}
	for _, h := range hps {
		out.Hosts = append(out.Hosts, *stats[h.ID])
	}
	slices.SortFunc(out.Hosts, func(a, b HoneypotStat) int {
		return cmp.Or(cmp.Compare(b.Hits, a.Hits), cmp.Compare(firstDomain(a.Domains), firstDomain(b.Domains)), cmp.Compare(a.ID, b.ID))
	})
	if salt == nil {
		return out, nil
	}
	keys := make([]string, 0, len(hashes))
	for k := range hashes {
		keys = append(keys, k)
	}
	hits := func(ip string) int64 {
		if a := raw.Addrs[ip]; a != nil {
			return a.Hits
		}
		return 0
	}
	slices.SortFunc(keys, func(a, b string) int { return cmp.Or(cmp.Compare(hits(b), hits(a)), cmp.Compare(a, b)) })
	if len(keys) > MaxHoneypotHashes {
		keys, out.HashesMore = keys[:MaxHoneypotHashes], true
	}
	for _, k := range keys {
		h := *hashes[k]
		h.Hash = addrHash(salt, k)
		out.Hashes = append(out.Hashes, h)
	}
	return out, nil
}

func firstDomain(d []string) string {
	if len(d) == 0 {
		return ""
	}
	return d[0]
}
