package security

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/osv"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	hookQueueSize   = 1024
	debounce        = 10 * time.Second // Ruling 10: a hook makes the target due after this delay
	tickInterval    = time.Minute
	firstPassDelay  = 2 * time.Minute
	pruneInterval   = 24 * time.Hour
	drainBudget     = 5 * time.Second // Ruling 23: hook queue drained into inventories on stop
	scanNowLimit    = 10              // instance-wide per scanNowWindow
	scanNowLimitOne = 5               // per principal (P18): one token or user cannot use the whole instance limit
	scanNowWindow   = time.Minute
	staleAfter      = 3 * 24 * time.Hour
	defaultPkgLimit = 500
)

var (
	ErrDisabled    = errors.New("security scanning is turned off")
	ErrRateLimited = errors.New("too many scan requests, wait a minute")
)

// OSV is the part of the OSV.dev client the service uses (osv.Client).
type OSV interface {
	QueryBatch(ctx context.Context, qs []osv.Query) ([][]osv.Ref, error)
	Vuln(ctx context.Context, id string) (osv.Vuln, error)
}

// Actor is the caller of a change (preflight R15).
type Actor struct {
	Principal authz.Principal
	IP        string
}

type Options struct {
	Store     *store.Store
	Audit     *audit.Logger    // nil in tests
	Events    events.Publisher // nil = events.Nop
	Metrics   *metrics.Metrics // nil in tests
	OSV       OSV
	Targets   Targets
	ForcedOff bool // NPME_SECURITY_SCAN=off
	Now       func() time.Time
	Rand      func() float64 // [0, 1): jitter of the daily scan
	Log       *slog.Logger
}

// scanReq is one ScanNow call: when and by which principal (principalKey).
type scanReq struct {
	at  time.Time
	key string
}

// principalKey identifies a principal for the per-principal scan limit, like the other per-principal limits (live
// streams, upload URLs): one root token (tokens created by tokens share it), or one user's sessions.
func principalKey(p authz.Principal) string {
	return string(p.Kind) + "\x00" + p.UserID + "\x00" + cmp.Or(p.RootTokenID, p.TokenID)
}

// hookOp is one queued hook call: version set = VersionReady, else TargetChanged(kind, id).
type hookOp struct {
	version  *lockfile.VersionInfo
	kind, id string
}

// Service scans the live versions of sites and apps against OSV.dev (P15). One worker (Run) owns every write of
// target states, findings and inventories; the hooks only enqueue.
type Service struct {
	st        *store.Store
	repo      *Repo
	audit     *audit.Logger
	events    events.Publisher
	metrics   *metrics.Metrics
	osv       OSV
	targets   Targets
	forcedOff bool
	now       func() time.Time
	rand      func() float64
	log       *slog.Logger

	hooks chan hookOp
	wake  chan struct{}

	mu          sync.Mutex
	scanReqs    []scanReq       // ScanNow calls of the last minute
	forced      map[string]bool // "<kind>:<id>" marked due by ScanNow
	forceAll    bool            // ScanNow for all targets or a settings change
	sevCounts   map[string]int  // open findings by severity (metrics)
	lastSuccess time.Time       // newest successful scan (metrics)
}

func New(o Options) *Service {
	s := &Service{
		st: o.Store, audit: o.Audit, events: o.Events, metrics: o.Metrics, osv: o.OSV, targets: o.Targets,
		forcedOff: o.ForcedOff, now: o.Now, rand: o.Rand, log: o.Log,
		hooks:  make(chan hookOp, hookQueueSize),
		wake:   make(chan struct{}, 1),
		forced: map[string]bool{}, sevCounts: map[string]int{},
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.rand == nil {
		s.rand = rand.Float64
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.events == nil {
		s.events = events.Nop{}
	}
	s.repo = NewRepo(o.Store, s.now)
	return s
}

// ---- hooks (lockfile.Hook): never block, never touch the database ----

// VersionReady queues the recording of the inventory of a new version (production or preview).
func (s *Service) VersionReady(v lockfile.VersionInfo) {
	s.enqueue(hookOp{version: &v, kind: v.TargetKind, id: PreviewKey(v.TargetID, v.Preview)})
}

// TargetChanged queues a rescan (active version changed) or the removal (target deleted) of a target.
func (s *Service) TargetChanged(kind, id string) {
	s.enqueue(hookOp{kind: kind, id: id})
}

func (s *Service) enqueue(op hookOp) {
	select {
	case s.hooks <- op:
	default:
		s.log.Warn("security hook queue full, operation dropped", "target_kind", op.kind, "target_id", op.id)
	}
}

func (s *Service) wakeUp() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// ---- worker ----

// Run is the worker: it handles the hooks, ticks every minute (first pass 2 minutes after start), runs the passes and
// prunes once a day. On stop it drains queued VersionReady hooks into inventories within 5 s; a running pass is
// cancelled and stores nothing. Start it in the producers group (preflight R4).
func (s *Service) Run(ctx context.Context) {
	s.refreshStats(ctx)
	timer := time.NewTimer(firstPassDelay)
	defer timer.Stop()
	next := time.Now().Add(firstPassDelay) // wall clock of the timer; s.now is the data clock
	schedule := func(d time.Duration) {
		at := time.Now().Add(d)
		if at.Before(next) {
			next = at
			timer.Reset(d)
		}
	}
	var lastPrune time.Time
	run := func() {
		if err := s.tick(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("security scan failed", "error", err)
		}
		if ctx.Err() == nil && s.now().Sub(lastPrune) >= pruneInterval {
			lastPrune = s.now()
			if err := s.prune(ctx); err != nil && ctx.Err() == nil {
				s.log.Error("pruning security data failed", "error", err)
			}
		}
		next = time.Now().Add(tickInterval)
		timer.Reset(tickInterval)
	}
	// hook handles one queued op; false: npme stops (the drain has recorded the rest).
	hook := func(op hookOp) bool {
		if ctx.Err() == nil {
			err := s.handleHook(ctx, op)
			if err == nil || ctx.Err() == nil {
				if err != nil {
					s.log.Error("security hook failed", "target_kind", op.kind, "target_id", op.id, "error", err)
				}
				schedule(debounce)
				return true
			}
		}
		// taken (select picks a ready case at random) or interrupted after the stop: the drain records it
		s.drain(ctx, &op)
		return false
	}
	// queued handles the queued ops before a tick: a tick must not build a files inventory for a version whose
	// VersionReady (with the build's lockfiles) is still waiting.
	queued := func() bool {
		for {
			select {
			case op := <-s.hooks:
				if !hook(op) {
					return false
				}
			default:
				return true
			}
		}
	}
	for {
		select {
		case <-ctx.Done():
			s.drain(ctx, nil)
			return
		case op := <-s.hooks:
			if !hook(op) {
				return
			}
		case <-s.wake:
			if !queued() {
				return
			}
			run()
		case <-timer.C:
			if !queued() {
				return
			}
			run()
		}
	}
}

// drain records the inventories of queued VersionReady hooks (Ruling 23), first (when set) the op the worker took
// after the stop; TargetChanged ops are left to the version comparison of the next start (R18 removes deleted
// targets).
func (s *Service) drain(ctx context.Context, first *hookOp) {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainBudget)
	defer cancel()
	record := func(op hookOp) bool { // false: the budget is over
		if op.version == nil {
			return true
		}
		if err := s.handleHook(dctx, op); err != nil {
			s.log.Warn("recording an inventory on stop failed", "target_kind", op.kind, "target_id", op.id, "error", err)
			return dctx.Err() == nil
		}
		return true
	}
	if first != nil && !record(*first) {
		return
	}
	for {
		select {
		case op := <-s.hooks:
			if !record(op) {
				return
			}
		default:
			return
		}
	}
}

// ScanOnce runs one tick: list the targets, compare versions and scan the due ones (preflight R8).
func (s *Service) ScanOnce(ctx context.Context) error { return s.tick(ctx) }

// prune removes old findings, cached records and the inventories of deleted versions (Ruling 5, 7, 9).
func (s *Service) prune(ctx context.Context) error {
	if err := s.repo.Prune(ctx, s.now()); err != nil {
		return err
	}
	_, err := s.repo.PruneInventories(ctx, s.st.DB)
	return err
}

// refreshStats reloads the in-memory numbers of the metrics (previews are not counted).
func (s *Service) refreshStats(ctx context.Context) {
	counts, err := s.repo.OpenCounts(ctx, s.st.DB)
	if err != nil {
		return
	}
	states, err := s.repo.TargetStates(ctx, s.st.DB)
	if err != nil {
		return
	}
	sev := map[string]int{}
	for key, m := range counts {
		if _, id, _ := strings.Cut(key, ":"); strings.Contains(id, ":") { // "<kind>:<id>:<slug>" = a preview
			continue
		}
		for k, n := range m {
			sev[k] += n
		}
	}
	var last time.Time
	for _, st := range states {
		if _, slug := SplitKey(st.ID); slug == "" && st.LastSuccessAt.After(last) {
			last = st.LastSuccessAt
		}
	}
	s.mu.Lock()
	s.sevCounts, s.lastSuccess = sev, last
	s.mu.Unlock()
}

// FindingCounts returns the open findings of all targets by severity (memory only; metrics).
func (s *Service) FindingCounts() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return copyCounts(s.sevCounts)
}

// LastSuccessSeconds returns the unix time of the newest successful scan, 0 = never (memory only; metrics).
func (s *Service) LastSuccessSeconds() float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastSuccess.IsZero() {
		return 0
	}
	return float64(s.lastSuccess.UnixMilli()) / 1000
}

func copyCounts(m map[string]int) map[string]int {
	out := make(map[string]int, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// ---- reading ----

type TargetRef struct{ Kind, ID string }

type TargetView struct {
	Target
	State     TargetState
	Lockfiles []lockfile.Info
	Counts    map[string]int // open findings by severity
}

type Overview struct {
	Enabled, ForcedOff bool
	StoredInvalid      bool // the stored settings are unreadable: scanning is off until valid settings are saved
	Counts             map[string]int
	LastSuccessAt      time.Time
	Stale              bool // a target's last success is older than 3 days
	Targets            []TargetView
}

// Overview lists the targets allow accepts (nil = all) with their state, lockfiles of the live version and counts.
// Previews are listed after their site or app, but the totals, the last success and stale count production only.
func (s *Service) Overview(ctx context.Context, allow func(kind, id string) bool) (Overview, error) {
	set, invalid, err := s.loadSettings(ctx)
	if err != nil {
		return Overview{}, err
	}
	list, err := s.targets.ListTargets(ctx)
	if err != nil {
		return Overview{}, err
	}
	states, err := s.repo.TargetStates(ctx, s.st.DB)
	if err != nil {
		return Overview{}, err
	}
	counts, err := s.repo.OpenCounts(ctx, s.st.DB)
	if err != nil {
		return Overview{}, err
	}
	sums, err := s.repo.ListInventorySummaries(ctx, s.st.DB)
	if err != nil {
		return Overview{}, err
	}
	byKey := map[string]TargetState{}
	for _, st := range states {
		byKey[st.Kind+":"+st.ID] = st
	}
	ov := Overview{Enabled: set.Enabled && !s.forcedOff, ForcedOff: s.forcedOff, StoredInvalid: invalid, Counts: map[string]int{}, Targets: []TargetView{}}
	now := s.now()
	for _, t := range list {
		if allow != nil && !allow(t.Kind, t.ID) {
			continue
		}
		key := t.Kind + ":" + t.storeID()
		st, ok := byKey[key]
		if !ok {
			st = TargetState{Kind: t.Kind, ID: t.storeID(), Status: StatusPending}
		}
		v := TargetView{Target: t, State: st, Lockfiles: []lockfile.Info{}, Counts: copyCounts(counts[key])}
		if sum, ok := sums[t.Kind+":"+t.VersionID]; ok && t.VersionID != "" && sum.Lockfiles != nil {
			v.Lockfiles = sum.Lockfiles
		}
		ov.Targets = append(ov.Targets, v)
		if t.Preview != "" {
			continue
		}
		for sev, n := range v.Counts {
			ov.Counts[sev] += n
		}
		if st.LastSuccessAt.After(ov.LastSuccessAt) {
			ov.LastSuccessAt = st.LastSuccessAt
		}
		if !st.LastSuccessAt.IsZero() && now.Sub(st.LastSuccessAt) > staleAfter {
			ov.Stale = true
		}
	}
	sort.SliceStable(ov.Targets, func(i, j int) bool {
		a, b := ov.Targets[i], ov.Targets[j]
		if a.Kind != b.Kind {
			return a.Kind > b.Kind // sites first
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Preview < b.Preview // production first
	})
	return ov, nil
}

func (s *Service) Findings(ctx context.Context, f FindingFilter) ([]Finding, bool, error) {
	usage, uerr := s.usageOf(ctx)
	f.UsageOf = usage
	list, more, err := s.repo.ListFindings(ctx, s.st.DB, f)
	if err == nil {
		err = *uerr
	}
	return list, more, err
}

// usageOf returns the lookup of a finding's usage: the Usage of its package in the inventory of the version its
// target (or preview) was last scanned with; unknown when the package or the inventory is not there. Each inventory
// is read once; the first read error is kept in *err (the lookup then answers unknown).
func (s *Service) usageOf(ctx context.Context) (func(Finding) string, *error) {
	var (
		firstErr error
		versions map[string]string                // "<kind>:<stored target id>" -> version of the last scan
		byTarget = map[string]map[string]string{} // same key -> "<ecosystem>\x00<name>" -> usage
	)
	return func(f Finding) string {
		if firstErr != nil {
			return lockfile.UsageUnknown
		}
		if versions == nil {
			states, err := s.repo.TargetStates(ctx, s.st.DB)
			if err != nil {
				firstErr = err
				return lockfile.UsageUnknown
			}
			versions = make(map[string]string, len(states))
			for _, st := range states {
				versions[targetKey(st.Kind, st.ID)] = st.VersionID
			}
		}
		key := targetKey(f.TargetKind, PreviewKey(f.TargetID, f.Preview))
		m, ok := byTarget[key]
		if !ok {
			m = map[string]string{}
			if vid := versions[key]; vid != "" {
				inv, found, err := s.repo.Inventory(ctx, s.st.DB, f.TargetKind, vid)
				if err != nil {
					firstErr = err
					return lockfile.UsageUnknown
				}
				if found {
					for _, p := range inv.Packages {
						if p.Usage != "" {
							m[string(p.Ecosystem)+"\x00"+p.Name] = p.Usage
						}
					}
				}
			}
			byTarget[key] = m
		}
		if u, ok := m[f.Ecosystem+"\x00"+f.Package]; ok {
			return u
		}
		return lockfile.UsageUnknown
	}, &firstErr
}

// Finding returns one finding and its OSV record from the cache (nil when not cached).
func (s *Service) Finding(ctx context.Context, id string) (Finding, *osv.Vuln, error) {
	f, err := s.repo.GetFinding(ctx, s.st.DB, id)
	if err != nil {
		return Finding{}, nil, err
	}
	usage, uerr := s.usageOf(ctx)
	if f.Usage = usage(f); *uerr != nil {
		return Finding{}, nil, *uerr
	}
	cached, err := s.repo.CachedVulns(ctx, s.st.DB, []string{f.VulnID})
	if err != nil {
		return Finding{}, nil, err
	}
	if c, ok := cached[f.VulnID]; ok {
		v := c.Vuln
		return f, &v, nil
	}
	return f, nil, nil
}

// Packages returns the inventory of the live version of a target (preview = slug of one of its previews, "" =
// production) with the packages whose name contains query (case-insensitive), at most limit (default 500). The bool is
// true when more packages matched. A target without a live version or without a recorded inventory gives an empty
// inventory.
func (s *Service) Packages(ctx context.Context, kind, id, preview, query string, limit int) (StoredInventory, bool, error) {
	list, err := s.targets.ListTargets(ctx)
	if err != nil {
		return StoredInventory{}, false, err
	}
	empty := StoredInventory{Kind: kind, TargetID: id, Inventory: lockfile.Inventory{Lockfiles: []lockfile.Info{}, Packages: []lockfile.Package{}}}
	i := slices.IndexFunc(list, func(t Target) bool { return t.Kind == kind && t.ID == id && t.Preview == preview })
	if i < 0 || list[i].VersionID == "" {
		return empty, false, nil
	}
	inv, ok, err := s.repo.Inventory(ctx, s.st.DB, kind, list[i].VersionID)
	if err != nil || !ok {
		empty.VersionID = list[i].VersionID
		return empty, false, err
	}
	if limit <= 0 {
		limit = defaultPkgLimit
	}
	q := strings.ToLower(query)
	pkgs := make([]lockfile.Package, 0, min(limit, len(inv.Packages)))
	more := false
	for _, p := range inv.Packages {
		if q != "" && !strings.Contains(strings.ToLower(p.Name), q) {
			continue
		}
		if len(pkgs) == limit {
			more = true
			break
		}
		pkgs = append(pkgs, p)
	}
	inv.Packages = pkgs
	if inv.Lockfiles == nil {
		inv.Lockfiles = []lockfile.Info{}
	}
	return inv, more, nil
}

// ---- changes ----

func (s *Service) enabled(ctx context.Context) (bool, error) {
	if s.forcedOff {
		return false, nil
	}
	set, _, err := s.loadSettings(ctx)
	if err != nil {
		return false, err
	}
	return set.Enabled, nil
}

// loadSettings returns the stored settings. Unreadable or invalid stored settings give the defaults with scanning
// off and invalid = true (P11 convention, like scanner.settings: off is the safe side, because the stored
// exclude_packages are unknown and excluded names must never be sent).
func (s *Service) loadSettings(ctx context.Context) (Settings, bool, error) {
	set, err := s.repo.LoadSettings(ctx)
	if errors.Is(err, errSettingsInvalid) {
		set = DefaultSettings()
		set.Enabled = false
		return set, true, nil
	}
	return set, false, err
}

// ScanNow marks the targets due (all when refs is empty) and wakes the worker (Ruling 10). ErrDisabled when scanning
// is off; ErrRateLimited above 10 calls per minute on the instance or 5 calls per minute of one principal. dryRun
// checks only the switch and takes no slot of the limit.
func (s *Service) ScanNow(ctx context.Context, a Actor, refs []TargetRef, dryRun bool) error {
	on, err := s.enabled(ctx)
	if err != nil {
		return err
	}
	if !on {
		return ErrDisabled
	}
	if dryRun {
		return nil
	}
	s.mu.Lock()
	now := s.now()
	s.scanReqs = slices.DeleteFunc(s.scanReqs, func(r scanReq) bool { return now.Sub(r.at) >= scanNowWindow })
	key := principalKey(a.Principal)
	own := 0
	for _, r := range s.scanReqs {
		if r.key == key {
			own++
		}
	}
	if len(s.scanReqs) >= scanNowLimit || own >= scanNowLimitOne {
		s.mu.Unlock()
		return ErrRateLimited
	}
	s.scanReqs = append(s.scanReqs, scanReq{at: now, key: key})
	var targets any = "all"
	if len(refs) == 0 {
		s.forceAll = true
	} else {
		list := make([]string, 0, len(refs))
		for _, r := range refs {
			k := r.Kind + ":" + r.ID
			s.forced[k] = true
			list = append(list, k)
		}
		targets = list
	}
	s.mu.Unlock()
	s.wakeUp()
	if s.audit != nil {
		if err := s.audit.Record(context.WithoutCancel(ctx), a.Principal, a.IP, "security.scan_requested", "security", "",
			map[string]any{"targets": targets}); err != nil {
			s.log.Error("writing audit entry failed", "action", "security.scan_requested", "error", err)
		}
	}
	return nil
}

// ForcedOff reports whether NPME_SECURITY_SCAN=off turned scanning off.
func (s *Service) ForcedOff() bool { return s.forcedOff }

// Settings returns the stored settings; invalid is true when they are unreadable (defaults with scanning off are
// returned, stored_invalid).
func (s *Service) Settings(ctx context.Context) (set Settings, invalid bool, err error) {
	return s.loadSettings(ctx)
}

// UpdateSettings validates and stores the settings (audit settings.security_updated). A change of exclude_packages
// or turning scanning on makes all targets due.
func (s *Service) UpdateSettings(ctx context.Context, a Actor, in Settings, dryRun bool) (Settings, error) {
	if in.ExcludePackages == nil {
		in.ExcludePackages = []string{}
	}
	if err := in.Validate(); err != nil {
		return Settings{}, err
	}
	if dryRun {
		return in, nil
	}
	before, _, err := s.loadSettings(ctx)
	if err != nil {
		return Settings{}, err
	}
	if err := s.repo.SaveSettings(ctx, in); err != nil {
		return Settings{}, err
	}
	if !slices.Equal(before.ExcludePackages, in.ExcludePackages) || (in.Enabled && !before.Enabled) {
		s.mu.Lock()
		s.forceAll = true
		s.mu.Unlock()
		s.wakeUp()
	}
	if s.audit != nil {
		if err := s.audit.Record(context.WithoutCancel(ctx), a.Principal, a.IP, "settings.security_updated", "settings", "security",
			map[string]any{"before": before, "after": in}); err != nil {
			s.log.Error("writing audit entry failed", "action", "settings.security_updated", "error", err)
		}
	}
	return in, nil
}
