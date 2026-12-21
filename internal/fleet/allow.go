package fleet

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"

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
	// autoAddrsKey holds the controller's automatic fleet addresses ({"addrs":[…]}).
	autoAddrsKey = "fleet.auto_addrs"
	// controllerAddrKey holds the controller's address as a managed instance saw it at the last connect ({"addr":"…"}).
	controllerAddrKey = "fleet.controller_addr"
	// selfAddrKey holds, on the controller, its own public address as its instances see it ({"addr":"…"}; MajorityAddr,
	// ControllerOptions.OnSelfAddr), so a restart applies it before the instances report again.
	selfAddrKey = "fleet.self_addr"
	// maxAutoAddrs bounds the automatic fleet addresses (instances × (peer + 16 URL addresses)).
	maxAutoAddrs = 4096
)

// allowDoc is kv fleet.allow_list on the controller.
type allowDoc struct {
	CIDRs []string `json:"cidrs"`
	Hosts []string `json:"hosts"`
}

// allowCopyDoc is kv fleet.allow_list_copy on a managed instance.
type allowCopyDoc struct {
	CIDRs      []string `json:"cidrs"`
	Hosts      []string `json:"hosts"`
	Auto       []string `json:"auto"`
	Hash       string   `json:"hash"`
	Controller string   `json:"controller"`
	// NoAuto: the automatic addresses were dropped because the fleet token lacks settings:write; recheckAllow removes
	// the copy once the right is back, so the next reconcile sends them again (the hash alone would not differ)
	NoAuto bool `json:"no_auto,omitempty"`
}

// SharedAllow is the fleet allow list of the controller (canonical entries, at most 100; hostnames at most 20) with
// the controller's automatic fleet addresses (Ruling R2: the instances never ban each other).
type SharedAllow struct {
	CIDRs []string `json:"cidrs"`
	Hosts []string `json:"hosts"`
	Auto  []string `json:"auto"`
	Hash  string   `json:"hash"`
}

func (a SharedAllow) hash(key []byte) string { a.Hash = ""; return hashKeyed(key, a) }

// AllowLists are the fleet entries of the scanner allow list that apply on this instance.
type AllowLists struct {
	CIDRs, Hosts, Auto []string
}

// empty reports whether the lists widen nothing.
func (l AllowLists) empty() bool { return len(l.CIDRs)+len(l.Hosts)+len(l.Auto) == 0 }

func readAllowDoc(ctx context.Context, repo *fleetstore.Repo) (allowDoc, error) {
	var d allowDoc
	if _, err := repo.GetJSON(ctx, allowListKey, &d); err != nil {
		return allowDoc{}, err
	}
	return d, nil
}

func readAllowList(ctx context.Context, repo *fleetstore.Repo) ([]string, error) {
	d, err := readAllowDoc(ctx, repo)
	return d.CIDRs, err
}

// readAutoAddrs returns the controller's automatic fleet addresses (kv fleet.auto_addrs).
func readAutoAddrs(ctx context.Context, repo *fleetstore.Repo) ([]string, error) {
	var d struct {
		Addrs []string `json:"addrs"`
	}
	if _, err := repo.GetJSON(ctx, autoAddrsKey, &d); err != nil {
		return nil, err
	}
	return d.Addrs, nil
}

// ControllerAddr returns the controller's address as this managed instance saw it at the last connect (kv
// fleet.controller_addr); empty when unknown or on a read error.
func ControllerAddr(ctx context.Context, repo *fleetstore.Repo) string {
	if repo == nil {
		return ""
	}
	var d struct {
		Addr string `json:"addr"`
	}
	if _, err := repo.GetJSON(ctx, controllerAddrKey, &d); err != nil {
		return ""
	}
	return d.Addr
}

// errAllowUndecodable: the stored fleet allow list or its copy is not valid JSON.
var errAllowUndecodable = errors.New("fleet: the stored allow list cannot be decoded")

// allowFor returns the allow-list entries that apply in role: the fleet list (with the automatic addresses) on a
// controller, the copy on a managed instance, none otherwise. A stored value that cannot be decoded is
// errAllowUndecodable.
func allowFor(ctx context.Context, repo *fleetstore.Repo, role string) (AllowLists, error) {
	key := ""
	switch role {
	case RoleController:
		key = allowListKey
	case RoleManaged:
		key = allowCopyKey
	default:
		return AllowLists{}, nil
	}
	var d allowCopyDoc // also decodes allowDoc
	ok, err := repo.GetJSON(ctx, key, &d)
	if ok && err != nil {
		return AllowLists{}, fmt.Errorf("%w: %w", errAllowUndecodable, err)
	}
	if err != nil {
		return AllowLists{}, err
	}
	l := AllowLists{CIDRs: d.CIDRs, Hosts: d.Hosts, Auto: d.Auto}
	if role == RoleController {
		if l.Auto, err = readAutoAddrs(ctx, repo); err != nil {
			return AllowLists{}, err
		}
	}
	return l, nil
}

// AllowAtStart returns the fleet entries of the scanner allow list for the start (before scanner.Load): the fleet list
// and the automatic addresses on a controller, the copy on a managed instance, none with role off.
func AllowAtStart(ctx context.Context, repo *fleetstore.Repo) (AllowLists, error) {
	role, err := repo.Role(ctx)
	if err != nil {
		return AllowLists{}, err
	}
	return allowFor(ctx, repo, role)
}

// AutoAtStart returns the automatic fleet addresses for the start (before scanner.Load): the controller's own list on a
// controller; on a managed instance the copy's list with the controller address this instance saw (kv
// fleet.controller_addr), which applies whatever the controller's rights are. A read error gives what could be read.
func AutoAtStart(ctx context.Context, repo *fleetstore.Repo) []string {
	role, err := repo.Role(ctx)
	if err != nil {
		return nil
	}
	l, _ := allowFor(ctx, repo, role)
	out := slices.Clone(l.Auto)
	if role == RoleManaged {
		out = UnionAddrs(out, []string{ControllerAddr(ctx, repo)})
	}
	return out
}

// UnionAddrs returns the distinct non-empty entries of the lists, sorted.
func UnionAddrs(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		for _, v := range l {
			if v != "" && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
	}
	slices.Sort(out)
	return out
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

// KeepAllowHosts moves the hostname entries of the fleet allow list (the fleet list or the copy) into the local
// allow_hosts (scanner.MergeAllowHosts) before the fleet state is reset: names up to 20 are kept, the rest is dropped,
// logged and returned. The automatic fleet addresses are never kept.
func KeepAllowHosts(ctx context.Context, names []string, merge func(ctx context.Context, names []string) ([]string, error), log *slog.Logger) ([]string, error) {
	if log == nil {
		log = slog.Default()
	}
	if len(names) == 0 {
		return nil, nil
	}
	if merge == nil {
		log.Warn("fleet: the fleet allow list hostnames are not kept (no scanner)", "count", len(names))
		return nil, nil
	}
	dropped, err := merge(ctx, names)
	if err != nil {
		log.Error("fleet: the fleet allow list hostnames could not be moved into the local allow list; they no longer apply",
			"count", len(names), "error", err)
		return nil, err
	}
	if len(dropped) > 0 {
		log.Warn("fleet: the local allow list holds at most 20 hostnames; these fleet hostnames were dropped",
			"count", len(dropped), "hostnames", dropped)
	}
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
	d, err := readAllowDoc(ctx, repo)
	if err != nil {
		return nil, err
	}
	auto, err := readAutoAddrs(ctx, repo)
	if err != nil {
		return nil, err
	}
	sa := &SharedAllow{CIDRs: orEmpty(d.CIDRs), Hosts: orEmpty(d.Hosts), Auto: orEmpty(auto)}
	sa.Hash = sa.hash(s.notify.hashKey)
	return sa, nil
}

// FleetAllowList returns the fleet allow list of this controller (empty on other roles).
func (s *Service) FleetAllowList(ctx context.Context) ([]string, error) {
	return readAllowList(ctx, s.o.Repo)
}

// AddFleetAllow adds an address or CIDR to the fleet allow list (controller role only, else ErrWrongRole; at most 100
// entries). added is false when the entry is already in the list. Errors of the entry are *hosts.ValidationError.
// After a change the list applies here at once (OnAllowChanged) and the instances it is shared with get it at the next
// sync. after (nil = none) runs once the entry is in the list, also when it was already there (added tells which),
// outside the fleet lock, never on a dry run or an error (the API removes the CrowdSec decisions of the entry there); its
// result is added to the audit entry scanner.allow_added {cidr, fleet: true}. Like scanner.AddAllowWith, that entry is
// recorded when the entry was added, and for an entry already in the list (with added false) only when after returned
// details.
func (s *Service) AddFleetAllow(ctx context.Context, actor authz.Principal, cidr string, dry bool,
	after func(target netip.Prefix, added bool) map[string]any) (canonical string, added bool, err error) {
	p, err := scanner.AllowEntry(cidr)
	if err != nil {
		return "", false, err
	}
	canonical = p.String()
	added, err = s.addFleetAllowLocked(ctx, canonical, dry)
	if err != nil || dry {
		if err != nil {
			return "", false, err
		}
		return canonical, added, nil
	}
	details := map[string]any{"cidr": canonical, "fleet": true}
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
		s.allowAudit(ctx, actor, "scanner.allow_added", details)
	}
	return canonical, added, nil
}

// addFleetAllowLocked checks the role and writes the entry under s.mu (a role change must not run between the check and
// the write). added is false when the entry is already in the list.
func (s *Service) addFleetAllowLocked(ctx context.Context, canonical string, dry bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.needController(ctx); err != nil {
		return false, err
	}
	list, err := readAllowList(ctx, s.o.Repo)
	if err != nil {
		return false, err
	}
	if slices.Contains(list, canonical) {
		return false, nil
	}
	if len(list) >= scanner.MaxAllowCIDRs {
		return false, &hosts.ValidationError{Field: "cidr", Reason: fmt.Sprintf("the fleet allow list holds at most %d entries", scanner.MaxAllowCIDRs)}
	}
	if dry {
		return true, nil
	}
	d, err := readAllowDoc(ctx, s.o.Repo)
	if err != nil {
		return false, err
	}
	d.CIDRs = append(slices.Clone(list), canonical)
	if err := s.o.Repo.PutJSON(ctx, allowListKey, d); err != nil {
		return false, err
	}
	s.allowChanged(d)
	return true, nil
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
	d, err := readAllowDoc(ctx, s.o.Repo)
	if err != nil {
		return err
	}
	d.CIDRs = slices.Delete(slices.Clone(list), i, i+1)
	if err := s.o.Repo.PutJSON(ctx, allowListKey, d); err != nil {
		return err
	}
	s.allowAudit(ctx, actor, "scanner.allow_removed", map[string]any{"cidr": canonical, "fleet": true})
	s.allowChanged(d)
	return nil
}

// FleetAllowHosts returns the hostname entries of the fleet allow list of this controller (empty on other roles).
func (s *Service) FleetAllowHosts(ctx context.Context) ([]string, error) {
	d, err := readAllowDoc(ctx, s.o.Repo)
	return d.Hosts, err
}

// AddFleetAllowHost adds a hostname to the fleet allow list (controller role only, else ErrWrongRole; at most 20
// hostnames, more is a *hosts.ValidationError). added is false when it is already in the list. It applies here at once
// (OnAllowHostsChanged; the scanner resolves it) and on the instances it is shared with at the next sync, where they
// resolve it themselves. Audited as scanner.allow_added {hostname, fleet: true} when added.
func (s *Service) AddFleetAllowHost(ctx context.Context, actor authz.Principal, name string, dry bool) (canonical string, added bool, err error) {
	canonical, err = scanner.AllowHost(name)
	if err != nil {
		return "", false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.needController(ctx); err != nil {
		return "", false, err
	}
	d, err := readAllowDoc(ctx, s.o.Repo)
	if err != nil {
		return "", false, err
	}
	if slices.Contains(d.Hosts, canonical) {
		return canonical, false, nil
	}
	if len(d.Hosts) >= scanner.MaxAllowHosts {
		return "", false, &hosts.ValidationError{Field: "hostname", Reason: fmt.Sprintf("the fleet allow list holds at most %d hostnames", scanner.MaxAllowHosts)}
	}
	if dry {
		return canonical, true, nil
	}
	d.Hosts = append(slices.Clone(d.Hosts), canonical)
	if err := s.o.Repo.PutJSON(ctx, allowListKey, d); err != nil {
		return "", false, err
	}
	s.allowAudit(ctx, actor, "scanner.allow_added", map[string]any{"hostname": canonical, "fleet": true})
	s.allowChanged(d)
	return canonical, true, nil
}

// RemoveFleetAllowHost removes a hostname from the fleet allow list (controller role only, else ErrWrongRole);
// hosts.ErrNotFound when it is not in the list. Audited as scanner.allow_removed {hostname, fleet: true}.
func (s *Service) RemoveFleetAllowHost(ctx context.Context, actor authz.Principal, name string, dry bool) error {
	canonical, err := scanner.AllowHost(name)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.needController(ctx); err != nil {
		return err
	}
	d, err := readAllowDoc(ctx, s.o.Repo)
	if err != nil {
		return err
	}
	i := slices.Index(d.Hosts, canonical)
	if i < 0 {
		return hosts.ErrNotFound
	}
	if dry {
		return nil
	}
	d.Hosts = slices.Delete(slices.Clone(d.Hosts), i, i+1)
	if err := s.o.Repo.PutJSON(ctx, allowListKey, d); err != nil {
		return err
	}
	s.allowAudit(ctx, actor, "scanner.allow_removed", map[string]any{"hostname": canonical, "fleet": true})
	s.allowChanged(d)
	return nil
}

func (s *Service) allowAudit(ctx context.Context, actor authz.Principal, action string, details map[string]any) {
	if s.o.Audit == nil {
		return
	}
	if err := s.o.Audit.Record(ctx, actor, auditIP(ctx), action, "scanner_settings", "", details); err != nil {
		s.o.Log.Error("fleet: audit", "action", action, "error", err)
	}
}

// allowChanged applies the fleet list on this controller and starts a sync of the instances.
func (s *Service) allowChanged(d allowDoc) {
	if s.o.OnAllowChanged != nil {
		s.o.OnAllowChanged(d.CIDRs)
	}
	if s.o.OnAllowHostsChanged != nil {
		s.o.OnAllowHostsChanged(d.Hosts)
	}
	s.SharesChanged()
}

// keepAllowLocked moves the fleet entries of role into the local allow list before a Reset (see KeepAllow) and returns
// the audit details of that (nil without entries). A stored list that cannot be decoded is logged and dropped; only a
// read error stops the reset.
func (s *Service) keepAllowLocked(ctx context.Context, role string) (map[string]any, error) {
	list, err := allowFor(ctx, s.o.Repo, role)
	if err != nil && !errors.Is(err, errAllowUndecodable) {
		return nil, err
	}
	return keepDetails(ctx, list, err, s.o.MergeAllow, s.o.MergeAllowHosts, s.o.Log), nil
}

// keepDetails runs KeepAllow and KeepAllowHosts for list (readErr: the stored list could not be decoded) and returns
// the audit details allow_entries, allow_dropped, allow_hosts, allow_hosts_dropped and allow_error (nil when there was
// nothing to keep). The automatic addresses are not kept.
func keepDetails(ctx context.Context, list AllowLists, readErr error, merge func(ctx context.Context, cidrs []string) ([]string, error),
	mergeHosts func(ctx context.Context, names []string) ([]string, error), log *slog.Logger) map[string]any {
	if readErr != nil {
		log.Error("fleet: the stored fleet allow list cannot be read; its entries no longer apply", "error", readErr)
		return map[string]any{"allow_error": "the stored fleet allow list cannot be read"}
	}
	if len(list.CIDRs)+len(list.Hosts) == 0 {
		return nil
	}
	d := map[string]any{}
	if len(list.CIDRs) > 0 {
		dropped, err := KeepAllow(ctx, list.CIDRs, merge, log)
		d["allow_entries"], d["allow_dropped"] = len(list.CIDRs), len(dropped)
		if err != nil {
			d["allow_error"] = cut(err.Error(), 200)
		}
	}
	if len(list.Hosts) > 0 {
		dropped, err := KeepAllowHosts(ctx, list.Hosts, mergeHosts, log)
		d["allow_hosts"], d["allow_hosts_dropped"] = len(list.Hosts), len(dropped)
		if err != nil {
			d["allow_hosts_error"] = cut(err.Error(), 200)
		}
	}
	return d
}

// allowReset drops the fleet entries from the scanner after a Reset from role.
func (s *Service) allowReset(role string) {
	switch role {
	case RoleController:
		if s.o.OnAllowChanged != nil {
			s.o.OnAllowChanged(nil)
		}
		if s.o.OnAllowHostsChanged != nil {
			s.o.OnAllowHostsChanged(nil)
		}
		if s.o.Controller != nil {
			s.o.Controller.autoReset()
		}
	case RoleManaged:
		if s.o.Shares != nil {
			s.o.Shares.setAllowMem(nil)
		}
	}
}

// AllowHostSources is api.Deps.AllowHostSources: the hostname entries of the fleet list on a controller, of the copy on
// a managed instance. A read error gives none.
func (s *Service) AllowHostSources(ctx context.Context) (fleetHosts, sharedHosts []string) {
	role, err := s.o.Repo.Role(ctx)
	if err != nil {
		return nil, nil
	}
	switch role {
	case RoleController:
		h, err := s.FleetAllowHosts(ctx)
		if err != nil {
			s.o.Log.Warn("fleet: read the fleet allow list", "error", err)
		}
		return h, nil
	case RoleManaged:
		if s.o.Shares != nil {
			l := s.o.Shares.allowLists()
			return nil, l.Hosts
		}
	}
	return nil, nil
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

// The allow list widens the never-block set of the scanner and of CrowdSec, so an instance takes a list with entries
// only while the fleet token holds settings:write on all resources (the right to edit allow_cidrs here); else it holds
// no copy. An empty list widens nothing and is taken with any rights (the Fleet page then shows it as copied).
const (
	noAllowRight = "The controller's rights on this instance do not include settings:write."
	// allowRightSkip is the skip text of an instance whose fleet token lacks the right; allowUnknownSkip the one while
	// the rights were never read (the copy stays as it is until they can be read).
	allowRightSkip   = `Allow list "` + AllowListName + `": ` + noAllowRight
	allowUnknownSkip = `Allow list "` + AllowListName + `": The controller's rights on this instance could not be read; trying again at the next sync.`
)

// setCanAllow sets the rights check of the allow list (NewMember: the fleet token).
func (a *ShareApplier) setCanAllow(fn func(ctx context.Context) (bool, error)) {
	a.allowMu.Lock()
	if a.canAllow == nil {
		a.canAllow = fn
	}
	a.allowMu.Unlock()
}

// allowRight returns whether the allow list may apply. Without a check nothing applies; when the rights cannot be read
// (a database error) it keeps the last decision (unknown when there is none yet).
func (a *ShareApplier) allowRight(ctx context.Context) (allowed, known bool) {
	a.allowMu.Lock()
	fn := a.canAllow
	a.allowMu.Unlock()
	if fn == nil {
		return false, true
	}
	ok, err := fn(ctx)
	a.allowMu.Lock()
	defer a.allowMu.Unlock()
	if err != nil {
		a.o.Log.Warn("fleet: read the rights of the controller for the allow list; keeping the last decision", "error", err)
		return a.allowOK, a.allowKnown
	}
	a.allowOK, a.allowKnown = ok, true
	return ok, true
}

// applyAllow stores the allow list copy (with the controller's name) and hands its entries to the scanner. An invalid
// list is not applied (the old copy stays); a list with entries without settings:write removes the copy; skip is the
// text for the Fleet page.
func (a *ShareApplier) applyAllow(ctx context.Context, sa SharedAllow) (skip string, err error) {
	cidrs, verr := scanner.NormalizeAllowList(sa.CIDRs)
	var names, auto []string
	if verr == nil {
		names, verr = normalizeHosts(sa.Hosts)
	}
	if verr == nil {
		auto, verr = normalizeAuto(sa.Auto)
	}
	if verr != nil {
		return fmt.Sprintf("%s %q: the allow list is invalid: %s", skipLabel(KindAllowList), AllowListName, cut(verr.Error(), 200)), nil
	}
	allowed, known := true, true
	widen := len(cidrs)+len(names) > 0
	if widen || len(auto) > 0 {
		allowed, known = a.allowRight(ctx)
	}
	noAuto := false
	if (!allowed || !known) && !widen {
		// only automatic addresses (the owner shares no entries): they are dropped without a skip text
		if !known {
			return "", nil // rights unreadable: nothing stored, the next reconcile sends the list again
		}
		auto, allowed, noAuto = nil, true, true
	}
	switch {
	case !known:
		return allowUnknownSkip, nil
	case !allowed:
		if err := a.dropAllowCopy(ctx); err != nil {
			return "", err
		}
		return allowRightSkip, nil
	}
	a.stateMu.Lock()
	nameFn := a.ctrlName
	a.stateMu.Unlock()
	name := ""
	if nameFn != nil {
		name = nameFn()
	}
	d := allowCopyDoc{CIDRs: cidrs, Hosts: names, Auto: auto, Hash: sa.Hash, Controller: name, NoAuto: noAuto}
	if err := a.o.Repo.PutJSON(ctx, allowCopyKey, d); err != nil {
		return "", err
	}
	a.setAllowMem(&d)
	return "", nil
}

// dropAllowCopy removes the allow list copy when there is one (stored or in memory).
func (a *ShareApplier) dropAllowCopy(ctx context.Context) error {
	_, ok, err := a.readAllowCopy(ctx)
	if err != nil {
		return err
	}
	a.allowMu.Lock()
	held := a.allowCopy != nil
	a.allowMu.Unlock()
	if !ok && !held {
		return nil
	}
	return a.deleteAllow(ctx)
}

// recheckAllow removes the allow list copy when the fleet token no longer holds settings:write (new rights, or a
// start after the token changed); the skip text names the reason until the next apply. A preset that holds the right
// again gets the list at the next reconcile of the controller. Callers hold the member's opMu.
func (a *ShareApplier) recheckAllow(ctx context.Context) {
	a.allowMu.Lock()
	noAuto := a.allowCopy != nil && a.allowCopy.NoAuto
	held := a.allowCopy != nil && len(a.allowCopy.CIDRs)+len(a.allowCopy.Hosts)+len(a.allowCopy.Auto) > 0 // an empty copy widens nothing
	widen := held && len(a.allowCopy.CIDRs)+len(a.allowCopy.Hosts) > 0
	a.allowMu.Unlock()
	if noAuto {
		// the copy holds no entries; with settings:write back it goes, so the next reconcile sends the automatic addresses
		if ok, known := a.allowRight(ctx); ok && known {
			if err := a.deleteAllow(ctx); err != nil {
				a.o.Log.Error("fleet: remove the allow list copy after a rights change", "error", err)
			}
		}
		return
	}
	if !held {
		return
	}
	if ok, known := a.allowRight(ctx); ok || !known {
		return
	}
	if !widen {
		// only automatic addresses (the owner shares no entries): keep the copy without them, without a skip text
		a.allowMu.Lock()
		d := *a.allowCopy
		a.allowMu.Unlock()
		d.Auto, d.NoAuto = nil, true
		if err := a.o.Repo.PutJSON(ctx, allowCopyKey, d); err != nil {
			a.o.Log.Error("fleet: drop the automatic addresses after a rights change", "error", err)
			return
		}
		a.setAllowMem(&d)
		return
	}
	if err := a.dropAllowCopy(ctx); err != nil {
		a.o.Log.Error("fleet: remove the allow list copy after a rights change", "error", err)
		return
	}
	a.o.Log.Info("fleet: the allow list copy was removed; the controller's rights on this instance do not include settings:write")
	a.stateMu.Lock()
	if !slices.Contains(a.skipped, allowRightSkip) {
		a.skipped = append(slices.Clone(a.skipped), allowRightSkip)
	}
	a.stateMu.Unlock()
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
		a.o.Allow(nil, nil, nil)
		return
	}
	a.o.Allow(slices.Clone(d.CIDRs), slices.Clone(d.Hosts), slices.Clone(d.Auto))
}

// allowLists returns the lists of the copy in memory (none without a copy).
func (a *ShareApplier) allowLists() AllowLists {
	a.allowMu.Lock()
	defer a.allowMu.Unlock()
	if a.allowCopy == nil {
		return AllowLists{}
	}
	return AllowLists{CIDRs: slices.Clone(a.allowCopy.CIDRs), Hosts: slices.Clone(a.allowCopy.Hosts), Auto: slices.Clone(a.allowCopy.Auto)}
}

// normalizeHosts canonicalizes the hostname entries of a shared list (at most 20, duplicates dropped).
func normalizeHosts(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	for i, h := range in {
		n, err := scanner.NormalizeHostname(h)
		if err != nil {
			return nil, &hosts.ValidationError{Field: fmt.Sprintf("hosts[%d]", i), Reason: err.Error()}
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	if len(out) > scanner.MaxAllowHosts {
		return nil, &hosts.ValidationError{Field: "hosts", Reason: fmt.Sprintf("at most %d entries", scanner.MaxAllowHosts)}
	}
	return out, nil
}

// normalizeAuto canonicalizes the automatic addresses of a shared list (addresses only, at most 4096).
func normalizeAuto(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	for i, v := range in {
		ip, err := netip.ParseAddr(v)
		if err != nil {
			return nil, &hosts.ValidationError{Field: fmt.Sprintf("auto[%d]", i), Reason: "must be an IP address"}
		}
		if s := ip.WithZone("").Unmap().String(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if len(out) > maxAutoAddrs {
		return nil, &hosts.ValidationError{Field: "auto", Reason: fmt.Sprintf("at most %d entries", maxAutoAddrs)}
	}
	return out, nil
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
	cidrs, controller = m.o.Shares.allowMem()
	if live := m.controllerName(); live != "" && cidrs != nil {
		controller = live // the controller may have been renamed since the copy was stored
	}
	return cidrs, controller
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

// keepAllow moves the allow list copy into the local allow list before the removal resets the fleet state and returns
// the audit details (see keepDetails). Only a read error of the copy stops the removal (a retry runs it again;
// MergeAllow skips entries already there); a copy that cannot be decoded is logged and dropped.
func (m *Member) keepAllow(ctx context.Context) (map[string]any, error) {
	list, err := allowFor(ctx, m.o.Repo, RoleManaged)
	if err != nil && !errors.Is(err, errAllowUndecodable) {
		return nil, err
	}
	return keepDetails(ctx, list, err, m.o.MergeAllow, m.o.MergeAllowHosts, m.o.Log), nil
}

// AutoSet merges the automatic fleet addresses of this instance and hands the union to apply (scanner.SetFleetAuto):
// the controller's own list (SetOwn, OnAutoAddrs), the list in the allow-list copy (SetShared, the Allow hook), on
// a managed instance the controller address it saw at the last connect (kv fleet.controller_addr; Refresh after the
// socket stored a new one) and the addresses of the other instances as this instance sees them on their fleet peer
// connections (SetPeers, MemberOptions.OnPeerAddrs); on the controller also its own public address as its instances see
// it (SetSelf, ControllerOptions.OnSelfAddr: at least two and more than half of the reports, public only), so the
// owner's requests from the controller's network are own traffic and never blocked on the controller too. The
// controller address, the self address and the peer addresses apply whatever the
// controller's rights and share choices are: they are addresses of the fleet's own instances that this instance saw
// itself on a connection authenticated by the instance's fleet key, not shared entries (Ruling R2).
type AutoSet struct {
	repo  *fleetstore.Repo
	apply func(addrs []string)

	mu                 sync.Mutex
	own, shared, peers []string
	self               string
}

// NewAutoSet returns an AutoSet; Init reads the start state.
func NewAutoSet(repo *fleetstore.Repo, apply func(addrs []string)) *AutoSet {
	return &AutoSet{repo: repo, apply: apply}
}

// Init reads the stored lists of the role (the controller's list or the copy's) and applies the union.
func (a *AutoSet) Init(ctx context.Context) {
	role, err := a.repo.Role(ctx)
	if err == nil {
		l, _ := allowFor(ctx, a.repo, role)
		a.mu.Lock()
		switch role {
		case RoleController:
			a.own = l.Auto
		case RoleManaged:
			a.shared = l.Auto
		}
		a.mu.Unlock()
	}
	a.Refresh()
}

// SetOwn sets the controller's own list.
func (a *AutoSet) SetOwn(addrs []string) {
	a.mu.Lock()
	a.own = slices.Clone(addrs)
	a.mu.Unlock()
	a.Refresh()
}

// SetShared sets the list of the allow-list copy.
func (a *AutoSet) SetShared(addrs []string) {
	a.mu.Lock()
	a.shared = slices.Clone(addrs)
	a.mu.Unlock()
	a.Refresh()
}

// SetPeers sets the addresses of the other instances seen on their peer connections.
func (a *AutoSet) SetPeers(addrs []string) {
	a.mu.Lock()
	a.peers = slices.Clone(addrs)
	a.mu.Unlock()
	a.Refresh()
}

// SetSelf sets the controller's own public address as its instances see it ("" = none).
func (a *AutoSet) SetSelf(addr string) {
	a.mu.Lock()
	a.self = addr
	a.mu.Unlock()
	a.Refresh()
}

// Refresh applies the union again with the stored controller address (gone after the fleet reset).
func (a *AutoSet) Refresh() {
	addr := ControllerAddr(context.Background(), a.repo)
	a.mu.Lock()
	defer a.mu.Unlock() // apply in order
	if a.apply != nil {
		a.apply(UnionAddrs(a.own, a.shared, a.peers, []string{addr, a.self}))
	}
}
