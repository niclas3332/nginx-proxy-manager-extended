package scanner

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// Fleet blocks (F6): a block made on one instance of a fleet applies on every instance. The controller keeps the list
// (fleet_blocks); every instance, the controller included, holds a copy as a scanner block whose ID is the fleet
// block's ID and whose reason is fleet:<rule> (fleet:manual for a block an admin made). Each instance applies its own
// never-block set: a copy of a never-blocked address is not applied.
const (
	// ReasonFleetPrefix starts the reason of a fleet copy: fleet:<rule> (the fleet block's rule column).
	ReasonFleetPrefix = "fleet:"
	// releasedByFleet is released_by of a block a fleet copy replaced and of a copy the fleet ended.
	releasedByFleet = "fleet"
)

// IsFleetReason reports whether reason is the reason of a fleet copy (fleet:<…>).
func IsFleetReason(reason string) bool { return strings.HasPrefix(reason, ReasonFleetPrefix) }

// FleetBlockCopy is one fleet block as an instance applies it. Origin (nil = not known) is stored on the copy.
type FleetBlockCopy struct {
	ID, Target, Rule, Note string
	Patterns               []string
	ExpiresAt              time.Time // zero = until unblocked
	Origin                 *BlockOrigin
}

// BlockReport is an automatic block of this instance as the fleet controller gets it (notice blocks): the blocked
// address or range, the rule (the part after rule:, or honeypot:<domain>), the time left in milliseconds and the
// patterns. Forever marks a block without an end (a honeypot that bans forever; ExpiresInMS is 0).
type BlockReport struct {
	Target      string   `json:"target"`
	Rule        string   `json:"rule"`
	ExpiresInMS int64    `json:"expires_in_ms"`
	Patterns    []string `json:"patterns,omitempty"`
	Forever     bool     `json:"forever,omitempty"`
}

// SetFleetManaged sets fn: while it reports true (a managed instance), a fleet copy is read-only here: UnblockWith of
// a fleet:* row and Block of a target a copy covers are ErrFleetManaged. nil = never (the controller ends a fleet
// block through the fleet service). fn is called under opMu and must not call the service.
func (s *Service) SetFleetManaged(fn func() bool) {
	if fn == nil {
		s.fleetManaged.Store(nil)
		return
	}
	s.fleetManaged.Store(&fn)
}

func (s *Service) isFleetManaged() bool {
	fn := s.fleetManaged.Load()
	return fn != nil && (*fn)()
}

// SetOnAutoBlock sets fn, called after every automatic block (reason rule:* or honeypot:*) with its report; the fleet sends it to
// the controller. It runs while opMu is held: fn must not block and must not call the service. nil removes it.
func (s *Service) SetOnAutoBlock(fn func(BlockReport)) {
	if fn == nil {
		s.onAutoBlock.Store(nil)
		return
	}
	s.onAutoBlock.Store(&fn)
}

// fleetCovers reports whether an active fleet copy blocks the target: the address (its own copy or a copy of a range
// that contains it) or the range (its own copy or a wider copy). The caller holds opMu.
func (s *Service) fleetCovers(addr netip.Addr, net netip.Prefix) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !net.IsValid() {
		if a, ok := s.active[addr]; ok && a.fleet {
			return true
		}
	}
	for p, a := range s.nets {
		if !a.fleet {
			continue
		}
		if (!net.IsValid() && p.Contains(addr)) || (net.IsValid() && p.Bits() <= net.Bits() && p.Contains(net.Addr())) {
			return true
		}
	}
	return false
}

// FleetFullSkips returns how many fleet block copies were skipped because this instance already blocks 50000
// addresses (since the start; ApplyFleetBlocks does not count them as not applied).
func (s *Service) FleetFullSkips() int64 { return s.fleetFull.Load() }

// FleetBlockSkipped counts a fleet block the controller did not make because 10000 fleet blocks are active (metric
// npme_fleet_blocks_skipped_total{reason="fleet_full"}).
func (s *Service) FleetBlockSkipped() { s.m.FleetBlockSkipped("fleet_full") }

// FleetCopies returns the fleet copies this instance holds: ID → end of the block in unix ms (0 = until unblocked).
// It is the copy state the instance reports to the controller; a copy past its end that the expiry has not released
// yet is listed too, so the controller's delete releases it at the next sync.
func (s *Service) FleetCopies() map[string]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int64{}
	add := func(a activeBlock) {
		if a.fleet {
			out[a.id] = toMillis(a.expires)
		}
	}
	for _, a := range s.active {
		add(a)
	}
	for _, a := range s.nets {
		add(a)
	}
	return out
}

// ApplyFleetBlocks applies the fleet blocks of controller (its name, for created_by "fleet: <controller>"): every copy
// of upserts is stored as a block with the fleet block's ID and reason fleet:<rule> (an active block of the same
// target that is not this copy, a local one included, is released first with released_by fleet; a copy already held
// gets the new end, note and patterns); every active copy of deleteIDs is released (released_by fleet). Copies that
// are expired, whose target is invalid or never blocked here are not applied: notApplied counts them. Fleet copies are
// never pushed to CrowdSec and never counted in the scanner.blocked event.
func (s *Service) ApplyFleetBlocks(ctx context.Context, upserts []FleetBlockCopy, deleteIDs []string, controller string) (notApplied int, err error) {
	if s.repo == nil {
		return 0, errors.New("scanner: no config store")
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	now := s.now()
	db := s.o.Store.DB
	changed, netsChanged := false, false
	drop := func(ip netip.Addr, net netip.Prefix, id string) {
		s.mu.Lock()
		if net.IsValid() {
			if s.nets[net].id == id {
				delete(s.nets, net)
			}
		} else if s.active[ip].id == id {
			delete(s.active, ip)
		}
		s.mu.Unlock()
		if net.IsValid() {
			netsChanged = true
		} else if err := removeFiles(s.o.BlockDir, ip); err != nil {
			s.logError("scanner: removing block files failed", err)
		}
		changed = true
	}
	for _, id := range deleteIDs {
		b, err := s.repo.Get(ctx, db, id)
		if errors.Is(err, hosts.ErrNotFound) {
			continue
		}
		if err != nil {
			return notApplied, err
		}
		// also a row whose reason is no longer fleet:*: on the controller a local block of the address took over the
		// copy's row (Block updates the active row), and ending the fleet block must release it too
		if !b.ReleasedAt.IsZero() {
			continue
		}
		if err := s.repo.Release(ctx, db, b.ID, now, releasedByFleet); err != nil && !errors.Is(err, hosts.ErrNotFound) {
			return notApplied, err
		}
		drop(b.IP, b.Net, b.ID)
	}
	allow := s.cfg.Load().allow
	by := "fleet: " + controller
	for _, u := range upserts {
		addr, net, perr := ParseTarget(u.Target)
		if perr != nil || u.ID == "" || (!u.ExpiresAt.IsZero() && !now.Before(u.ExpiresAt)) ||
			(net.IsValid() && allow.overlaps(net)) || (!net.IsValid() && allow.contains(addr)) {
			notApplied++
			continue
		}
		s.mu.Lock()
		cur, has := s.active[addr]
		if net.IsValid() {
			cur, has = s.nets[net]
		}
		n := len(s.active) + len(s.nets)
		s.mu.Unlock()
		b := Block{ID: u.ID, IP: addr, Net: net, Reason: ReasonFleetPrefix + u.Rule, Note: u.Note, Patterns: slices.Clone(u.Patterns),
			HostIDs: []string{}, CreatedAt: now, CreatedBy: by, ExpiresAt: u.ExpiresAt}
		if u.Origin != nil {
			o := *u.Origin
			b.Origin = &o
		}
		if b.Patterns == nil {
			b.Patterns = []string{}
		}
		if has && cur.id == u.ID {
			old, err := s.repo.Get(ctx, db, u.ID)
			if err != nil {
				return notApplied, err
			}
			b.CreatedAt, b.Hits = old.CreatedAt, old.Hits
			if err := s.repo.Update(ctx, db, b); err != nil {
				return notApplied, err
			}
		} else {
			if has {
				if err := s.repo.Release(ctx, db, cur.id, now, releasedByFleet); err != nil && !errors.Is(err, hosts.ErrNotFound) {
					return notApplied, err
				}
				drop(addr, net, cur.id)
			} else if n >= maxActive {
				if s.once(&s.lastCapWarn, time.Hour) {
					s.log.Warn("scanner: 50000 addresses are blocked; fleet blocks are skipped")
				}
				s.fleetFull.Add(1)
				s.m.FleetBlockSkipped("instance_full")
				continue
			}
			err := s.repo.Reactivate(ctx, db, b)
			if errors.Is(err, hosts.ErrNotFound) {
				err = s.repo.Insert(ctx, db, &b)
			}
			if err != nil {
				return notApplied, err
			}
			if !net.IsValid() {
				if err := addFiles(s.o.BlockDir, addr); err != nil {
					s.logError("scanner: creating block files failed", err)
				}
			}
			s.m.ScannerBlock("fleet")
		}
		s.mu.Lock()
		if net.IsValid() {
			s.nets[net] = activeBlock{id: b.ID, expires: b.ExpiresAt, fleet: true}
			netsChanged = true
		} else {
			s.active[addr] = activeBlock{id: b.ID, expires: b.ExpiresAt, fleet: true}
			s.forgetLocked(addr)
			delete(s.queued, addr)
		}
		s.mu.Unlock()
		changed = true
	}
	if netsChanged {
		s.pushNets(false)
	}
	if changed {
		s.changed()
	}
	return notApplied, nil
}

// SetOnRecheck sets fn, called by Run after every re-check of the never-block set (a settings save, a change of the
// shared or automatic allow entries, a hostname that resolves anew, new trusted proxies). The fleet controller then
// withdraws fleet blocks its never-block set covers. fn must not block and must not call the service. nil removes it.
func (s *Service) SetOnRecheck(fn func()) {
	if fn == nil {
		s.onRecheck.Store(nil)
		return
	}
	s.onRecheck.Store(&fn)
}
