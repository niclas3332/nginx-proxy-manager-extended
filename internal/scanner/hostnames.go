package scanner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hostwatch"
)

// Owners of the scanner's names in the host watcher.
const (
	WatchLocal  = "scanner.local"
	WatchShared = "scanner.shared"
)

// SetWatcher sets the host watcher that resolves the hostname entries (allow_hosts and the fleet's shared hostnames).
// Call it once, before Load. Load and every later change hand the names to the watcher; a change of a resolved address
// rebuilds the never-block set, lets Run release the blocks inside it and calls the settings-saved hooks (CrowdSec).
func (s *Service) SetWatcher(w *hostwatch.Watcher) {
	if w == nil {
		return
	}
	s.cfgMu.Lock()
	s.watcher = w
	c := s.cfg.Load()
	s.storeLocked(s.buildLocked(c.set, c.invalid))
	s.cfgMu.Unlock()
	w.OnChange(s.resolvedChanged)
}

// resolvedChanged rebuilds the never-block set after the host watcher got new answers.
func (s *Service) resolvedChanged() {
	s.cfgMu.Lock()
	c := s.cfg.Load()
	s.storeLocked(s.buildLocked(c.set, c.invalid))
	s.cfgMu.Unlock()
	s.signalRecheck()
	s.settingsSaved()
}

// SetSharedHosts sets the hostname entries of the fleet allow list (the list on the controller, its copy on a managed
// instance). Invalid names are skipped. Safe before Load.
func (s *Service) SetSharedHosts(names []string) {
	clean := make([]string, 0, len(names))
	for _, n := range names {
		if v, err := NormalizeHostname(n); err == nil && !slices.Contains(clean, v) {
			clean = append(clean, v)
		}
	}
	s.cfgMu.Lock()
	if slices.Equal(s.sharedHosts, clean) {
		s.cfgMu.Unlock()
		return
	}
	s.sharedHosts = clean
	c := s.cfg.Load()
	s.storeLocked(s.buildLocked(c.set, c.invalid))
	s.cfgMu.Unlock()
	s.signalRecheck()
	s.settingsSaved()
}

// SharedHosts returns the names set with SetSharedHosts.
func (s *Service) SharedHosts() []string {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return slices.Clone(s.sharedHosts)
}

// SetFleetAuto sets the automatic fleet addresses (the instances' addresses on a controller; the controller's list
// and the controller address on a managed instance). They are never blocked. Entries that do not parse are skipped
// when the set is built. Safe before Load.
func (s *Service) SetFleetAuto(addrs []string) {
	s.cfgMu.Lock()
	if slices.Equal(s.auto, addrs) {
		s.cfgMu.Unlock()
		return
	}
	s.auto = slices.Clone(addrs)
	c := s.cfg.Load()
	s.storeLocked(s.buildLocked(c.set, c.invalid))
	s.cfgMu.Unlock()
	s.signalRecheck()
	s.settingsSaved()
}

// FleetAuto returns the addresses set with SetFleetAuto.
func (s *Service) FleetAuto() []string {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return slices.Clone(s.auto)
}

// OwnPrefixes returns the owner's and the fleet's own addresses of the never-block set: allow_cidrs, the shared
// entries, the resolved hostname entries and the automatic fleet addresses (no loopback, proxy profiles or private
// ranges).
func (s *Service) OwnPrefixes() []netip.Prefix {
	return slices.Clone(s.cfg.Load().allow.own)
}

// OwnAddr reports whether a is an own address of the never-block set (OwnPrefixes): allow_cidrs, the shared entries,
// the resolved hostname entries or the automatic fleet addresses, and neither loopback, a private address nor inside an
// enabled proxy profile. CrowdSec deletes LAPI decisions only for such addresses (F6 Task 28).
func (s *Service) OwnAddr(a netip.Addr) bool {
	return s.cfg.Load().allow.ownAddr(a)
}

// HostResult returns the host watcher's state of a hostname entry (zero without a watcher).
func (s *Service) HostResult(name string) hostwatch.Result {
	s.cfgMu.Lock()
	w := s.watcher
	s.cfgMu.Unlock()
	if w == nil {
		return hostwatch.Result{}
	}
	return w.Get(name)
}

// AllowHost returns the canonical form of a hostname entry. Errors are *hosts.ValidationError for field hostname.
func AllowHost(name string) (string, error) {
	n, err := NormalizeHostname(name)
	if err != nil {
		return "", &hosts.ValidationError{Field: "hostname", Reason: err.Error()}
	}
	return n, nil
}

// AddAllowHost adds a hostname to allow_hosts (at most 20; more is a *hosts.ValidationError for field allow_hosts),
// resolves it at once (5 s) and releases the active blocks of its addresses. added is false when the name is already in
// the list (nothing is stored). resolved are the addresses of the name (the last good answer when the lookup failed);
// released is the number of released blocks (dry run: active blocks of the addresses). Recorded in the audit log as
// scanner.allow_added {hostname, fleet: false} when added. ip is the address of the requester (audit).
func (s *Service) AddAllowHost(ctx context.Context, actor authz.Principal, ip, name string, dryRun bool) (canonical string, added bool, resolved hostwatch.Result, released int, err error) {
	canonical, err = AllowHost(name)
	if err != nil {
		return "", false, hostwatch.Result{}, 0, err
	}
	if s.o.Store == nil {
		return "", false, hostwatch.Result{}, 0, errors.New("scanner: no config store")
	}
	s.cfgMu.Lock()
	c := s.cfg.Load()
	w := s.watcher
	if c.invalid {
		s.cfgMu.Unlock()
		return "", false, hostwatch.Result{}, 0, storedInvalidError()
	}
	added = !slices.Contains(c.set.AllowHosts, canonical)
	if added && len(c.set.AllowHosts) >= maxAllowHosts {
		s.cfgMu.Unlock()
		return "", false, hostwatch.Result{}, 0, &hosts.ValidationError{Field: "allow_hosts", Reason: fmt.Sprintf("at most %d hostname entries", maxAllowHosts)}
	}
	if !dryRun && added {
		set := c.set
		set.AllowHosts = append(slices.Clone(c.set.AllowHosts), canonical)
		if err := SaveSettings(ctx, s.o.Store, set); err != nil {
			s.cfgMu.Unlock()
			return "", false, hostwatch.Result{}, 0, err
		}
		s.storeLocked(s.buildLocked(set, false))
	}
	s.cfgMu.Unlock()
	if w != nil {
		// outside cfgMu: a changed answer calls resolvedChanged, which rebuilds the never-block set
		resolved = w.ResolveNow(context.WithoutCancel(ctx), []string{canonical})[canonical]
	}
	inside := 0
	for _, a := range resolved.Addrs {
		inside += s.covered(netip.PrefixFrom(a, a.BitLen()))
	}
	if dryRun {
		return canonical, added, resolved, inside, nil
	}
	if added {
		s.cfgMu.Lock() // the answer may have been the same as a stored one: no change hook ran, so build once more
		c := s.cfg.Load()
		s.storeLocked(s.buildLocked(c.set, c.invalid))
		s.cfgMu.Unlock()
		_, ok := s.releaseAllowedN(context.WithoutCancel(ctx))
		left := 0
		for _, a := range resolved.Addrs {
			left += s.covered(netip.PrefixFrom(a, a.BitLen()))
		}
		released = max(inside-left, 0)
		if !ok {
			s.signalRecheck()
		}
		s.settingsSaved()
		s.record(ctx, actor, ip, "scanner.allow_added", "scanner_settings", "", map[string]any{"hostname": canonical, "fleet": false})
	}
	return canonical, added, resolved, released, nil
}

// RemoveAllowHost removes a hostname from allow_hosts; hosts.ErrNotFound when it is not in the list. Blocks are not
// restored. With dryRun it only checks. Recorded in the audit log as scanner.allow_removed {hostname, fleet: false}.
func (s *Service) RemoveAllowHost(ctx context.Context, actor authz.Principal, ip, name string, dryRun bool) error {
	canonical, err := AllowHost(name)
	if err != nil {
		return err
	}
	if s.o.Store == nil {
		return errors.New("scanner: no config store")
	}
	s.cfgMu.Lock()
	c := s.cfg.Load()
	if c.invalid {
		s.cfgMu.Unlock()
		return storedInvalidError()
	}
	i := slices.Index(c.set.AllowHosts, canonical)
	if i < 0 {
		s.cfgMu.Unlock()
		return hosts.ErrNotFound
	}
	if dryRun {
		s.cfgMu.Unlock()
		return nil
	}
	set := c.set
	set.AllowHosts = slices.Delete(slices.Clone(c.set.AllowHosts), i, i+1)
	if err := SaveSettings(ctx, s.o.Store, set); err != nil {
		s.cfgMu.Unlock()
		return err
	}
	s.storeLocked(s.buildLocked(set, false))
	s.cfgMu.Unlock()
	s.settingsSaved()
	s.record(ctx, actor, ip, "scanner.allow_removed", "scanner_settings", "", map[string]any{"hostname": canonical, "fleet": false})
	return nil
}

// MergeAllowHosts adds hostnames to allow_hosts (canonical, names already in the list skipped) up to 20 and returns the
// names that did not fit. Invalid names are skipped. Used when a fleet copy of the allow list becomes local. A change is
// recorded in the audit log as settings.scanner_updated. ip is the address of the requester (audit).
func (s *Service) MergeAllowHosts(ctx context.Context, actor authz.Principal, ip string, names []string) (dropped []string, err error) {
	if s.o.Store == nil {
		return nil, errors.New("scanner: no config store")
	}
	s.cfgMu.Lock()
	c := s.cfg.Load()
	if c.invalid {
		s.cfgMu.Unlock()
		return nil, storedInvalidError()
	}
	before := c.set
	cur := slices.Clone(c.set.AllowHosts)
	cur, dropped = mergeHosts(cur, names, s.log)
	if len(cur) == len(c.set.AllowHosts) {
		s.cfgMu.Unlock()
		return dropped, nil
	}
	set := c.set
	set.AllowHosts = cur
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

// mergeHosts appends the valid names of add to cur up to 20 and returns the new list and the names that did not fit.
func mergeHosts(cur, add []string, log *slog.Logger) (out, dropped []string) {
	for _, n := range add {
		v, err := NormalizeHostname(n)
		if err != nil {
			log.Warn("scanner: an invalid hostname entry is not kept", "error", err)
			continue
		}
		switch {
		case slices.Contains(cur, v):
		case len(cur) >= maxAllowHosts:
			if !slices.Contains(dropped, v) {
				dropped = append(dropped, v)
			}
		default:
			cur = append(cur, v)
		}
	}
	return cur, dropped
}

// MergeHostsInto is MergeAllowHosts for stored settings without a running scanner (npme fleet-reset): it returns the
// new allow_hosts and the names that did not fit.
func MergeHostsInto(cur, add []string) (out, dropped []string) {
	return mergeHosts(slices.Clone(cur), add, slog.New(slog.DiscardHandler))
}

// ResolveHost resolves name at once with the host watcher (5 s; a failed lookup keeps the last good answer) and
// returns its state; zero without a watcher. The fleet list's hostnames use it for the answer of an add.
func (s *Service) ResolveHost(ctx context.Context, name string) hostwatch.Result {
	s.cfgMu.Lock()
	w := s.watcher
	s.cfgMu.Unlock()
	if w == nil {
		return hostwatch.Result{}
	}
	return w.ResolveNow(ctx, []string{name})[name]
}
