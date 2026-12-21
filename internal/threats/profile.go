package threats

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

// NoteUnavailable is the Profile note of an address the analytics store only truncated (privacy level): no rows.
const NoteUnavailable = "profile_unavailable"

// maxReturnBlocks is the number of ended blocks whose returns are counted.
const maxReturnBlocks = 50

// ProfileBlock is a block of the address: Kind scanner (an own block) or fleet (a copy of a fleet block, reason
// fleet:<…>); Returns are the requests after it ended (nil while it is active or for older blocks than the newest 50).
type ProfileBlock struct {
	scanner.Block
	Kind    string
	Returns *int64
}

// Profile is the profile of one address in the range: the raw timeline, the blocks covering it (also ended ones and
// range blocks), the CrowdSec history rows of its value and the requests after its blocks ended.
type Profile struct {
	IP    string
	Range string
	// Note is NoteUnavailable when the range holds only truncated rows of the address; everything else is then empty.
	Note     string
	Timeline analytics.AddrProfile
	Blocks   []ProfileBlock
	CrowdSec []analytics.CSItem
	// Returns are the requests after any of its blocks ended (counted after the latest ended block).
	Returns int64
}

// Profile returns the profile of a in the range rng (24h, 7d, 30d; the timeline reads raw rows from the start of the
// raw retention at the earliest).
func (s *Service) Profile(ctx context.Context, a netip.Addr, rng string) (Profile, error) {
	from, to, step, err := s.window(rng)
	if err != nil {
		return Profile{}, err
	}
	a = a.WithZone("").Unmap()
	out := Profile{IP: a.String(), Range: rng, Blocks: []ProfileBlock{}, CrowdSec: []analytics.CSItem{}}
	if out.Range == "" {
		out.Range = "24h"
	}
	if out.Timeline, err = s.o.Analytics.AddrProfile(ctx, a, from, to, step); err != nil {
		return Profile{}, err
	}
	if out.Timeline.Truncated {
		out.Note = NoteUnavailable
		out.Timeline.Points = []analytics.AddrPoint{}
		return out, nil
	}
	if s.o.Blocks != nil {
		list, err := s.o.Blocks.BlocksFor(ctx, a)
		if err != nil {
			return Profile{}, fmt.Errorf("threats: blocks: %w", err)
		}
		now := s.o.Now()
		var latestEnd int64
		counted := 0
		for _, b := range list {
			pb := ProfileBlock{Block: b, Kind: "scanner"}
			if scanner.IsFleetReason(b.Reason) {
				pb.Kind = "fleet"
			}
			if e := b.EndedAt(now); !e.IsZero() {
				latestEnd = max(latestEnd, e.UnixMilli())
				if counted < maxReturnBlocks {
					counted++
					n, err := s.o.Analytics.CountAfter(ctx, out.IP, e.UnixMilli(), now.UnixMilli())
					if err != nil {
						return Profile{}, err
					}
					pb.Returns = &n
				}
			}
			out.Blocks = append(out.Blocks, pb)
		}
		if latestEnd > 0 {
			if out.Returns, err = s.o.Analytics.CountAfter(ctx, out.IP, latestEnd, now.UnixMilli()); err != nil {
				return Profile{}, err
			}
		}
	}
	if s.o.CS != nil {
		if out.CrowdSec, err = s.o.CS.ForValues(ctx, []string{out.IP}); err != nil {
			return Profile{}, fmt.Errorf("threats: crowdsec history: %w", err)
		}
	}
	return out, nil
}
