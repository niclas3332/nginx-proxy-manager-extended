package fleet

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

// The fleet allow list of the scanner: the controller keeps one list (kv fleet.allow_list) that never-blocks its
// entries on the controller itself and, by its share choice, on the managed instances, which hold a read-only copy
// (kv fleet.allow_list_copy). When the fleet ends the entries move into the local allow_cidrs (KeepAllow).
const (
	// AllowListObject is the object ID of the allow list in share choices and copy states (there is only one).
	AllowListObject = "allow_list"
	// AllowListName is the name of the allow list on the Fleet page.
	AllowListName = "Scanner allow list"

	allowListKey = "fleet.allow_list"
	allowCopyKey = "fleet.allow_list_copy"
)

// allowDoc is kv fleet.allow_list on the controller.
type allowDoc struct {
	CIDRs []string `json:"cidrs"`
}

// allowCopyDoc is kv fleet.allow_list_copy on a managed instance.
type allowCopyDoc struct {
	CIDRs      []string `json:"cidrs"`
	Hash       string   `json:"hash"`
	Controller string   `json:"controller"`
}

// SharedAllow is the fleet allow list of the controller (canonical entries, at most 100).
type SharedAllow struct {
	CIDRs []string `json:"cidrs"`
	Hash  string   `json:"hash"`
}

func (a SharedAllow) hash(key []byte) string { a.Hash = ""; return hashKeyed(key, a) }

func readAllowList(ctx context.Context, repo *fleetstore.Repo) ([]string, error) {
	var d allowDoc
	if _, err := repo.GetJSON(ctx, allowListKey, &d); err != nil {
		return nil, err
	}
	return d.CIDRs, nil
}

// allowFor returns the allow-list entries that apply in role: the fleet list on a controller, the copy on a managed
// instance, none otherwise.
func allowFor(ctx context.Context, repo *fleetstore.Repo, role string) ([]string, error) {
	switch role {
	case RoleController:
		return readAllowList(ctx, repo)
	case RoleManaged:
		var d allowCopyDoc
		if _, err := repo.GetJSON(ctx, allowCopyKey, &d); err != nil {
			return nil, err
		}
		return d.CIDRs, nil
	}
	return nil, nil
}

// AllowAtStart returns the fleet entries of the scanner allow list for the start (before scanner.Load): the fleet list
// on a controller, the copy on a managed instance, nil with role off.
func AllowAtStart(ctx context.Context, repo *fleetstore.Repo) ([]string, error) {
	role, err := repo.Role(ctx)
	if err != nil {
		return nil, err
	}
	return allowFor(ctx, repo, role)
}

// KeepAllow moves the fleet entries of the allow list (the fleet list or the copy) into the local allow_cidrs with
// merge (scanner.MergeAllow) before the fleet state is reset: entries up to 100 are kept, the rest is dropped, logged and
// returned. Invalid entries are skipped (merge stops at the first invalid entry). A merge error is logged and returned;
// the callers go on with the reset (the entries then no longer apply).
func KeepAllow(ctx context.Context, list []string, merge func(ctx context.Context, cidrs []string) ([]string, error), log *slog.Logger) ([]string, error) {
	if log == nil {
		log = slog.Default()
	}
	if len(list) == 0 {
		return nil, nil
	}
	if merge == nil {
		log.Warn("fleet: the fleet allow list entries are not kept (no scanner)", "count", len(list))
		return nil, nil
	}
	clean, err := scanner.NormalizeAllowList(list)
	if err != nil { // more than 100 entries or an invalid one: keep every valid entry, merge drops what does not fit
		clean = clean[:0]
		for _, c := range list {
			p, perr := scanner.AllowEntry(c)
			if perr != nil {
				log.Warn("fleet: an invalid fleet allow list entry is not kept", "error", perr)
				continue
			}
			if v := p.String(); !slices.Contains(clean, v) {
				clean = append(clean, v)
			}
		}
	}
	dropped, err := merge(ctx, clean)
	if err != nil {
		log.Error("fleet: the fleet allow list could not be moved into the local allow list; its entries no longer apply",
			"count", len(clean), "error", err)
		return nil, err
	}
	if len(dropped) > 0 {
		log.Warn("fleet: the local allow list is full (100 entries); these fleet allow list entries were dropped",
			"count", len(dropped), "cidrs", dropped)
	}
	log.Info("fleet: moved the fleet allow list into the local allow list", "kept", len(clean)-len(dropped), "dropped", len(dropped))
	return dropped, nil
}

// ---- controller ----

// allow returns the fleet allow list when its share choice includes the instance (always with an empty list, so the
// instance reports a copy); nil when it is not shared with it or the source has no repo.
func (s *shareSource) allow(ctx context.Context, instanceID string, rows map[string]*fleetstore.Share) (*SharedAllow, error) {
	repo := s.notify.shares
	if repo == nil || !SharedWith(rows[AllowListObject], KindAllowList, instanceID) {
		return nil, nil
	}
	list, err := readAllowList(ctx, repo)
	if err != nil {
		return nil, err
	}
	sa := &SharedAllow{CIDRs: orEmpty(list)}
	sa.Hash = sa.hash(s.notify.hashKey)
	return sa, nil
}

// FleetAllowList returns the fleet allow list of this controller (empty on other roles).
func (s *Service) FleetAllowList(ctx context.Context) ([]string, error) {
	return readAllowList(ctx, s.o.Repo)
}

// AddFleetAllow adds an address or CIDR to the fleet allow list (controller role only, else ErrWrongRole; at most 100
// entries). added is false when the entry is already in the list. Errors of the entry are *hosts.ValidationError.
// Audited as scanner.allow_added {cidr, fleet: true}; after a change the list applies here at once (OnAllowChanged)
// and the instances it is shared with get it at the next sync.
func (s *Service) AddFleetAllow(ctx context.Context, actor authz.Principal, cidr string, dry bool) (canonical string, added bool, err error) {
	p, err := scanner.AllowEntry(cidr)
	if err != nil {
		return "", false, err
	}
	canonical = p.String()
	s.mu.Lock() // a role change (Reset) must not run between the check and the write
	defer s.mu.Unlock()
	if _, err := s.needController(ctx); err != nil {
		return "", false, err
	}
	list, err := readAllowList(ctx, s.o.Repo)
	if err != nil {
		return "", false, err
	}
	if slices.Contains(list, canonical) {
		return canonical, false, nil
	}
	if len(list) >= scanner.MaxAllowCIDRs {
		return "", false, &hosts.ValidationError{Field: "cidr", Reason: fmt.Sprintf("the fleet allow list holds at most %d entries", scanner.MaxAllowCIDRs)}
	}
	if dry {
		return canonical, true, nil
	}
	list = append(slices.Clone(list), canonical)
	if err := s.o.Repo.PutJSON(ctx, allowListKey, allowDoc{CIDRs: list}); err != nil {
		return "", false, err
	}
	s.allowAudit(ctx, actor, "scanner.allow_added", canonical)
	s.allowChanged(list)
	return canonical, true, nil
}

// RemoveFleetAllow removes an entry from the fleet allow list (controller role only, else ErrWrongRole);
// hosts.ErrNotFound when it is not in the list. Audited as scanner.allow_removed {cidr, fleet: true}.
func (s *Service) RemoveFleetAllow(ctx context.Context, actor authz.Principal, cidr string, dry bool) error {
	p, err := scanner.AllowEntry(cidr)
	if err != nil {
		return err
	}
	canonical := p.String()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.needController(ctx); err != nil {
		return err
	}
	list, err := readAllowList(ctx, s.o.Repo)
	if err != nil {
		return err
	}
	i := slices.Index(list, canonical)
	if i < 0 {
		return hosts.ErrNotFound
	}
	if dry {
		return nil
	}
	list = slices.Delete(slices.Clone(list), i, i+1)
	if err := s.o.Repo.PutJSON(ctx, allowListKey, allowDoc{CIDRs: list}); err != nil {
		return err
	}
	s.allowAudit(ctx, actor, "scanner.allow_removed", canonical)
	s.allowChanged(list)
	return nil
}

func (s *Service) allowAudit(ctx context.Context, actor authz.Principal, action, cidr string) {
	if s.o.Audit == nil {
		return
	}
	if err := s.o.Audit.Record(ctx, actor, auditIP(ctx), action, "scanner_settings", "", map[string]any{"cidr": cidr, "fleet": true}); err != nil {
		s.o.Log.Error("fleet: audit", "action", action, "error", err)
	}
}

// allowChanged applies the fleet list on this controller and starts a sync of the instances.
func (s *Service) allowChanged(list []string) {
	if s.o.OnAllowChanged != nil {
		s.o.OnAllowChanged(list)
	}
	s.SharesChanged()
}

// keepAllowLocked moves the fleet entries of role into the local allow list before a Reset (see KeepAllow).
func (s *Service) keepAllowLocked(ctx context.Context, role string) error {
	list, err := allowFor(ctx, s.o.Repo, role)
	if err != nil {
		return err
	}
	_, _ = KeepAllow(ctx, list, s.o.MergeAllow, s.o.Log)
	return nil
}

// allowReset drops the fleet entries from the scanner after a Reset from role.
func (s *Service) allowReset(role string) {
	switch role {
	case RoleController:
		if s.o.OnAllowChanged != nil {
			s.o.OnAllowChanged(nil)
		}
	case RoleManaged:
		if s.o.Shares != nil {
			s.o.Shares.setAllowMem(nil)
		}
	}
}

// AllowSources is api.Deps.AllowSources: the fleet list on a controller, the copy with its controller's name on a
// managed instance. A read error gives no fleet entries.
func (s *Service) AllowSources(ctx context.Context) (fleetList, shared []string, controller string) {
	role, err := s.o.Repo.Role(ctx)
	if err != nil {
		s.o.Log.Warn("fleet: read the role for the allow list", "error", err)
		return nil, nil, ""
	}
	switch role {
	case RoleController:
		list, err := s.FleetAllowList(ctx)
		if err != nil {
			s.o.Log.Warn("fleet: read the fleet allow list", "error", err)
		}
		return list, nil, ""
	case RoleManaged:
		if s.o.Member != nil {
			shared, controller = s.o.Member.AllowCopy()
		}
	}
	return nil, shared, controller
}

// ---- managed instance ----

func (a *ShareApplier) setController(name func() string) {
	a.stateMu.Lock()
	a.ctrlName = name
	a.stateMu.Unlock()
}

func (a *ShareApplier) readAllowCopy(ctx context.Context) (allowCopyDoc, bool, error) {
	var d allowCopyDoc
	ok, err := a.o.Repo.GetJSON(ctx, allowCopyKey, &d)
	return d, ok, err
}

// applyAllow stores the allow list copy (with the controller's name) and hands its entries to the scanner. An invalid
// list is not applied (the old copy stays); skip is its text for the Fleet page.
func (a *ShareApplier) applyAllow(ctx context.Context, sa SharedAllow) (skip string, err error) {
	cidrs, verr := scanner.NormalizeAllowList(sa.CIDRs)
	if verr != nil {
		return fmt.Sprintf("%s %q: the allow list is invalid: %s", skipLabel(KindAllowList), AllowListName, cut(verr.Error(), 200)), nil
	}
	a.stateMu.Lock()
	nameFn := a.ctrlName
	a.stateMu.Unlock()
	name := ""
	if nameFn != nil {
		name = nameFn()
	}
	d := allowCopyDoc{CIDRs: cidrs, Hash: sa.Hash, Controller: name}
	if err := a.o.Repo.PutJSON(ctx, allowCopyKey, d); err != nil {
		return "", err
	}
	a.setAllowMem(&d)
	return "", nil
}

// deleteAllow removes the allow list copy (the controller no longer shares it with this instance).
func (a *ShareApplier) deleteAllow(ctx context.Context) error {
	if err := a.o.Repo.DeleteKey(ctx, allowCopyKey); err != nil {
		return err
	}
	a.setAllowMem(nil)
	return nil
}

// setAllowMem keeps d in memory and hands its entries to the Allow hook (nil when d is nil). Callers hold the member's
// opMu (Apply through putShares, removal), so the hook calls keep their order.
func (a *ShareApplier) setAllowMem(d *allowCopyDoc) {
	a.allowMu.Lock()
	a.allowCopy = d
	a.allowMu.Unlock()
	if a.o.Allow == nil {
		return
	}
	if d == nil {
		a.o.Allow(nil)
		return
	}
	a.o.Allow(slices.Clone(d.CIDRs))
}

// loadAllow reads the copy into memory without calling the hook (the server applied it at start with AllowAtStart;
// this instance may also be a controller, whose list the hook must not replace).
func (a *ShareApplier) loadAllow(ctx context.Context) error {
	d, ok, err := a.readAllowCopy(ctx)
	if err != nil {
		return err
	}
	a.allowMu.Lock()
	defer a.allowMu.Unlock()
	if ok {
		a.allowCopy = &d
	} else {
		a.allowCopy = nil
	}
	return nil
}

func (a *ShareApplier) allowMem() ([]string, string) {
	a.allowMu.Lock()
	defer a.allowMu.Unlock()
	if a.allowCopy == nil {
		return nil, ""
	}
	return slices.Clone(a.allowCopy.CIDRs), a.allowCopy.Controller
}

// AllowCopy returns the allow list copy this managed instance holds and the name of the controller that shares it
// (nil, "" without a copy).
func (m *Member) AllowCopy() (cidrs []string, controller string) {
	if m.o.Shares == nil {
		return nil, ""
	}
	m.ensureLoaded()
	return m.o.Shares.allowMem()
}

// controllerName is the name of the controller (empty while not managed).
func (m *Member) controllerName() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mem == nil {
		return ""
	}
	return m.mem.ControllerName
}

// keepAllow moves the allow list copy into the local allow list before the removal resets the fleet state. Only a read
// error of the copy stops the removal (a retry runs it again; MergeAllow skips entries already there).
func (m *Member) keepAllow(ctx context.Context) error {
	var d allowCopyDoc
	if _, err := m.o.Repo.GetJSON(ctx, allowCopyKey, &d); err != nil {
		return err
	}
	_, _ = KeepAllow(ctx, d.CIDRs, m.o.MergeAllow, m.o.Log)
	return nil
}
