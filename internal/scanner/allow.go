package scanner

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/adminnet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// loopbackCIDRs are never blocked, whatever the settings say.
var loopbackCIDRs = []string{"127.0.0.0/8", "::1/128"}

// privateCIDRs are never blocked while never_block_private is on: adminnet.DefaultCIDRs (loopback,
// private and IPv6 link-local), IPv4 link-local and CGNAT (Tailscale).
var privateCIDRs = append(append([]string{}, adminnet.DefaultCIDRs...), "169.254.0.0/16", "100.64.0.0/10")

// allowSet holds the addresses that are never blocked (automatically or manually).
type allowSet struct {
	prefixes []netip.Prefix
	// own are the entries that are the owner's or the fleet's own addresses (allow_cidrs, shared entries, resolved
	// hostnames, automatic fleet addresses): no loopback, proxy profiles or private ranges (OwnPrefixes).
	own []netip.Prefix
	// proxy are the CIDRs of the enabled proxy profiles (never "own", see ownAddr)
	proxy []netip.Prefix
}

// allowExtra are the never-block entries that do not come from the stored settings: the fleet's shared entries, the
// automatic fleet addresses and the resolved addresses of the local and shared hostname entries.
type allowExtra struct {
	Shared, Auto []string
	Resolved     []netip.Addr
}

// newAllowSet builds the never-block set: loopback, the CIDRs of every enabled proxy profile (a
// blocked proxy address would block everyone behind it), allow_cidrs, the shared entries of the fleet
// (SetSharedAllow), the resolved addresses of the hostname entries (local and shared), the automatic fleet addresses
// (SetFleetAuto) and, while never_block_private is on, the private ranges. Entries that do not parse are skipped.
func newAllowSet(st hosts.State, set Settings, extra ...allowExtra) *allowSet {
	a := &allowSet{}
	parse := func(cidrs []string) []netip.Prefix {
		var out []netip.Prefix
		for _, c := range cidrs {
			if p, err := netip.ParsePrefix(c); err == nil {
				c = p.Masked().String() // host bits widen the range instead of dropping it
			}
			if p, err := canonicalPrefix(c); err == nil {
				out = append(out, p)
			}
		}
		return out
	}
	add := func(cidrs []string) { a.prefixes = append(a.prefixes, parse(cidrs)...) }
	own := func(l []netip.Prefix) {
		a.prefixes = append(a.prefixes, l...)
		a.own = append(a.own, l...)
	}
	add(loopbackCIDRs)
	for _, p := range st.Profiles {
		if p.Enabled {
			l := parse(p.CIDRs)
			a.prefixes = append(a.prefixes, l...)
			a.proxy = append(a.proxy, l...)
		}
	}
	own(parse(set.AllowCIDRs))
	for _, ex := range extra {
		own(parse(ex.Shared))
		own(parse(ex.Auto))
		for _, ip := range ex.Resolved {
			if ip.IsValid() {
				ip = ip.WithZone("").Unmap()
				own([]netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())})
			}
		}
	}
	if set.NeverBlockPrivate {
		add(privateCIDRs)
	}
	return a
}

// contains reports whether ip must never be blocked. IPv4-mapped IPv6 addresses are unmapped and
// zones dropped first; an invalid address is reported as contained (it can never be blocked).
func (a *allowSet) contains(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.WithZone("").Unmap()
	for _, p := range a.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// privateNets are the private ranges of never_block_private (privateCIDRs), parsed once.
var privateNets = func() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(privateCIDRs))
	for _, c := range privateCIDRs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

// ownAddr reports whether ip is one of the owner's or the fleet's own addresses (an own entry covers it) and is neither
// loopback, private (privateCIDRs) nor inside an enabled proxy profile.
func (a *allowSet) ownAddr(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.WithZone("").Unmap()
	if ip.IsLoopback() {
		return false
	}
	in := func(l []netip.Prefix) bool {
		for _, p := range l {
			if p.Contains(ip) {
				return true
			}
		}
		return false
	}
	return in(a.own) && !in(a.proxy) && !in(privateNets)
}

// overlaps reports whether any address of p must never be blocked (a range block is refused or released then).
func (a *allowSet) overlaps(p netip.Prefix) bool {
	if !p.IsValid() {
		return true
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	p = p.Masked()
	for _, q := range a.prefixes {
		if q.Overlaps(p) {
			return true
		}
	}
	return false
}

// storedInvalidError is the error of an allow-list change while the stored settings cannot be read: saving would
// replace them with the defaults (blocker off), so the settings must be saved as a whole first.
func storedInvalidError() error {
	return &hosts.ValidationError{Field: "allow_cidrs", Reason: "the stored scanner settings cannot be read: save the scanner settings first"}
}

// SetSharedAllow sets the extra never-block entries of the fleet (the fleet allow list on the controller, its copy on a
// managed instance). Entries that do not parse are skipped. The never-block set becomes loopback ∪ proxy profiles ∪
// allow_cidrs ∪ shared ∪ private; Run releases the blocks inside it. Safe before Load (Load uses what is set).
func (s *Service) SetSharedAllow(cidrs []string) {
	s.cfgMu.Lock()
	if slices.Equal(s.shared, cidrs) {
		s.cfgMu.Unlock()
		return
	}
	s.shared = slices.Clone(cidrs)
	c := s.cfg.Load()
	s.storeLocked(s.buildLocked(c.set, c.invalid))
	s.cfgMu.Unlock()
	s.signalRecheck()
	s.settingsSaved() // CrowdSec re-applies the never-block set
}

// SharedAllow returns the entries set with SetSharedAllow.
func (s *Service) SharedAllow() []string {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return slices.Clone(s.shared)
}

// AllowEntry returns the canonical form of an allow-list entry (an address becomes /32 or /128). Errors are
// *hosts.ValidationError for field cidr.
func AllowEntry(cidr string) (netip.Prefix, error) {
	p, err := canonicalPrefix(strings.TrimSpace(cidr))
	if err != nil {
		return netip.Prefix{}, &hosts.ValidationError{Field: "cidr", Reason: err.Error()}
	}
	return p, nil
}

// AddAllow adds one entry to allow_cidrs; see AddAllowWith.
func (s *Service) AddAllow(ctx context.Context, actor authz.Principal, ip, cidr string, dryRun bool) (canonical string, added bool, err error) {
	canonical, added, _, err = s.AddAllowWith(ctx, actor, ip, cidr, dryRun, nil)
	return canonical, added, err
}

// AddAllowWith adds one address or CIDR to allow_cidrs (read-modify-write under cfgMu, stored like UpdateSettings) and
// releases the active blocks inside the new never-block set at once. added is false when the entry is already in
// allow_cidrs (nothing is stored). released is the number of released blocks (dry run: the active blocks inside the
// entry). More than 100 entries is a *hosts.ValidationError for field allow_cidrs. after (nil = none) runs once the entry
// is in the list, also when it was already there (added tells which), outside the scanner locks, never on a dry run or
// an error; its result is added to the audit entry scanner.allow_added. That entry is recorded when the entry was added,
// and for an entry already in the list (with added false) only when after returned details (it changed something).
// ip is the address of the requester (audit).
func (s *Service) AddAllowWith(ctx context.Context, actor authz.Principal, ip, cidr string, dryRun bool,
	after func(target netip.Prefix, added bool) map[string]any) (canonical string, added bool, released int, err error) {
	p, err := AllowEntry(cidr)
	if err != nil {
		return "", false, 0, err
	}
	canonical = p.String()
	if s.o.Store == nil {
		return "", false, 0, errors.New("scanner: no config store")
	}
	s.cfgMu.Lock()
	c := s.cfg.Load()
	if c.invalid {
		s.cfgMu.Unlock()
		return "", false, 0, storedInvalidError()
	}
	added = !slices.Contains(c.set.AllowCIDRs, canonical)
	if added && len(c.set.AllowCIDRs) >= maxAllowCIDRs {
		s.cfgMu.Unlock()
		return "", false, 0, &hosts.ValidationError{Field: "allow_cidrs", Reason: fmt.Sprintf("at most %d entries", maxAllowCIDRs)}
	}
	if dryRun {
		s.cfgMu.Unlock()
		if added {
			released = s.covered(p)
		}
		return canonical, added, released, nil
	}
	if added {
		set := c.set
		set.AllowCIDRs = append(slices.Clone(c.set.AllowCIDRs), canonical)
		if err := SaveSettings(ctx, s.o.Store, set); err != nil {
			s.cfgMu.Unlock()
			return "", false, 0, err
		}
		s.storeLocked(s.buildLocked(set, false))
	}
	s.cfgMu.Unlock()
	if added {
		inside := s.covered(p)
		_, ok := s.releaseAllowedN(context.WithoutCancel(ctx))
		released = max(inside-s.covered(p), 0) // only the blocks inside the entry, not other releases of the same pass
		if !ok {
			s.signalRecheck() // Run tries the failed releases again
		}
		s.settingsSaved()
	}
	details := map[string]any{"cidr": canonical, "fleet": false}
	var extra map[string]any
	if after != nil {
		extra = after(p, added)
	}
	for k, v := range extra {
		details[k] = v
	}
	if !added {
		details["added"] = false
	}
	if added || len(extra) > 0 {
		s.record(ctx, actor, ip, "scanner.allow_added", "scanner_settings", "", details)
	}
	return canonical, added, released, nil
}

// RemoveAllow removes one entry from allow_cidrs (stored like UpdateSettings); hosts.ErrNotFound when it is not in
// the list. Blocks are not restored. With dryRun it only checks. ip is the address of the requester (audit
// scanner.allow_removed).
func (s *Service) RemoveAllow(ctx context.Context, actor authz.Principal, ip, cidr string, dryRun bool) error {
	p, err := AllowEntry(cidr)
	if err != nil {
		return err
	}
	if s.o.Store == nil {
		return errors.New("scanner: no config store")
	}
	canonical := p.String()
	s.cfgMu.Lock()
	c := s.cfg.Load()
	if c.invalid {
		s.cfgMu.Unlock()
		return storedInvalidError()
	}
	i := slices.Index(c.set.AllowCIDRs, canonical)
	if i < 0 {
		s.cfgMu.Unlock()
		return hosts.ErrNotFound
	}
	if dryRun {
		s.cfgMu.Unlock()
		return nil
	}
	set := c.set
	set.AllowCIDRs = slices.Delete(slices.Clone(c.set.AllowCIDRs), i, i+1)
	if err := SaveSettings(ctx, s.o.Store, set); err != nil {
		s.cfgMu.Unlock()
		return err
	}
	s.storeLocked(s.buildLocked(set, false))
	s.cfgMu.Unlock()
	s.settingsSaved()
	s.record(ctx, actor, ip, "scanner.allow_removed", "scanner_settings", "", map[string]any{"cidr": canonical, "fleet": false})
	return nil
}

// MergeAllow adds entries to allow_cidrs (canonical, entries already in the list skipped) up to 100 and returns the
// entries that did not fit. Used when a fleet copy of the allow list becomes local. A change is recorded in the audit
// log as settings.scanner_updated. ip is the address of the requester (audit).
func (s *Service) MergeAllow(ctx context.Context, actor authz.Principal, ip string, cidrs []string) (dropped []string, err error) {
	if s.o.Store == nil {
		return nil, errors.New("scanner: no config store")
	}
	list := make([]string, 0, len(cidrs))
	for _, c := range cidrs {
		p, err := AllowEntry(c)
		if err != nil {
			return nil, err
		}
		list = append(list, p.String())
	}
	s.cfgMu.Lock()
	c := s.cfg.Load()
	if c.invalid {
		s.cfgMu.Unlock()
		return nil, storedInvalidError()
	}
	before := c.set
	cur := slices.Clone(c.set.AllowCIDRs)
	for _, v := range list {
		switch {
		case slices.Contains(cur, v):
		case len(cur) >= maxAllowCIDRs:
			if !slices.Contains(dropped, v) {
				dropped = append(dropped, v)
			}
		default:
			cur = append(cur, v)
		}
	}
	if len(cur) == len(c.set.AllowCIDRs) {
		s.cfgMu.Unlock()
		return dropped, nil
	}
	set := c.set
	set.AllowCIDRs = cur
	if err := SaveSettings(ctx, s.o.Store, set); err != nil {
		s.cfgMu.Unlock()
		return nil, err
	}
	s.storeLocked(s.buildLocked(set, false))
	s.cfgMu.Unlock()
	s.signalRecheck()
	s.settingsSaved()
	s.record(ctx, actor, ip, "settings.scanner_updated", "scanner_settings", "", map[string]any{"before": before, "after": set})
	return dropped, nil
}

// covered returns the number of active blocks inside p (address blocks it contains, range blocks it overlaps).
func (s *Service) covered(p netip.Prefix) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for ip := range s.active {
		if p.Contains(ip) {
			n++
		}
	}
	for q := range s.nets {
		if p.Overlaps(q) {
			n++
		}
	}
	return n
}
