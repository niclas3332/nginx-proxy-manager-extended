package threats

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

// Funnel is the block conversion of the range at address level (raw retention only): detected → watched → blocked by
// npme → pushed to CrowdSec → banned by CrowdSec → came back after the block ended.
type Funnel struct {
	// Detected are the addresses with a rule hit or an address-rule block; Watched those on the watch list now.
	Detected, Watched int64
	// Blocked are the addresses npme blocked in the range (reasons rule:*, auto, honeypot:*; single addresses; fleet
	// copies count on the instance that made the block).
	Blocked int64
	// Pushed: blocked addresses with a CrowdSec history row of origin class npme that lasted until the block or later.
	Pushed int64
	// Banned: blocked addresses with any CrowdSec history row that lasted until the block or later.
	Banned int64
	// CameBack: blocked addresses with a request after one of their blocks ended.
	CameBack int64
	// KnownBefore: blocked addresses with a CrowdSec history row that started before their first block of the range.
	KnownBefore int64
	// MedianFirstHitToBlockSeconds is the median time from the first rule hit of the range to the first block (nil
	// without such a pair).
	MedianFirstHitToBlockSeconds *int64
	// RepeatOffenders are the addresses blocked at least twice in the range.
	RepeatOffenders int64
	// Sampled: more than MaxBlocked blocks; the newest MaxBlocked were used.
	Sampled bool
}

// blockedOutcome is what the funnel found for one blocked address: its npme blocks of the range and whether it was
// pushed to CrowdSec, banned by CrowdSec, known to CrowdSec before and came back.
type blockedOutcome struct {
	blocks                      int64
	pushed, banned, known, back bool
}

// funnel joins the blocks of the range (newest first, more = cut at MaxBlocked) with the detected addresses (address
// → first rule hit; extra = detected by an address-rule block only), the watch list, the CrowdSec history and the raw
// rows after each block. It also returns the outcome of every blocked address (the address hashes use it).
func (s *Service) funnel(ctx context.Context, f analytics.Filter, blocks []scanner.Block, more bool, detected map[string]int64,
	extra map[string]struct{}, watched []netip.Addr) (Funnel, map[string]blockedOutcome, error) {
	fn := Funnel{Sampled: more}
	outcomes := map[string]blockedOutcome{}
	for _, a := range watched {
		ip := a.String()
		_, d := detected[ip]
		_, e := extra[ip]
		if d || e {
			fn.Watched++
		}
	}
	now := s.o.Now()
	byAddr := map[string][]scanner.Block{}
	var addrs []string
	for _, b := range blocks {
		if b.Net.IsValid() || !npmeBlock(b.Reason) {
			continue
		}
		ip := b.IP.String()
		if byAddr[ip] == nil {
			addrs = append(addrs, ip)
		}
		byAddr[ip] = append(byAddr[ip], b)
	}
	fn.Blocked = int64(len(addrs))
	if len(addrs) == 0 {
		return fn, outcomes, nil
	}
	var rows []analytics.CSItem
	if s.o.CS != nil {
		var err error
		if rows, err = s.o.CS.ForValues(ctx, addrs); err != nil {
			return Funnel{}, nil, fmt.Errorf("threats: crowdsec history: %w", err)
		}
	}
	csBy := map[string][]analytics.CSItem{}
	for _, r := range rows {
		csBy[r.Value] = append(csBy[r.Value], r)
	}
	var ended []string
	for _, ip := range addrs {
		for _, b := range byAddr[ip] {
			if !b.EndedAt(now).IsZero() {
				ended = append(ended, ip)
				break
			}
		}
	}
	last, err := s.o.Analytics.LastSeen(ctx, f, ended)
	if err != nil {
		return Funnel{}, nil, err
	}
	var delays []int64
	for _, ip := range addrs {
		list := byAddr[ip]
		if len(list) >= 2 {
			fn.RepeatOffenders++
		}
		first := list[len(list)-1].CreatedAt // newest first: the last one is the earliest
		pushed, banned, known, back := false, false, false, false
		for _, b := range list {
			created := b.CreatedAt.UnixMilli()
			for _, r := range csBy[ip] {
				end := r.EndedAt
				if end == 0 {
					end = math.MaxInt64
				}
				if end >= created {
					banned = true
					if r.OriginClass == "npme" {
						pushed = true
					}
				}
			}
			if e := b.EndedAt(now); !e.IsZero() && last[ip] > e.UnixMilli() {
				back = true
			}
		}
		for _, r := range csBy[ip] {
			if r.FirstSeen < first.UnixMilli() {
				known = true
			}
		}
		if hit, ok := detected[ip]; ok && hit <= first.UnixMilli() {
			delays = append(delays, (first.UnixMilli()-hit)/int64(time.Second/time.Millisecond))
		}
		fn.Pushed += b2i(pushed)
		fn.Banned += b2i(banned)
		fn.KnownBefore += b2i(known)
		fn.CameBack += b2i(back)
		outcomes[ip] = blockedOutcome{blocks: int64(len(list)), pushed: pushed, banned: banned, known: known, back: back}
	}
	if len(delays) > 0 {
		slices.Sort(delays)
		m := delays[len(delays)/2]
		if len(delays)%2 == 0 {
			m = (delays[len(delays)/2-1] + m) / 2
		}
		fn.MedianFirstHitToBlockSeconds = &m
	}
	return fn, outcomes, nil
}

func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
