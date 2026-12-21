package scanner

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/blocknet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hostwatch"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	queueSize        = 1024
	maxActive        = 50000
	maxBlockMinutes  = 43200  // 30 days: cap of an automatic block
	maxManualMinutes = 525600 // 365 days
	maxNoteChars     = 200
	escalateWindow   = 30 * 24 * time.Hour
	keepReleased     = 90 * 24 * time.Hour
	aggregatePeriod  = time.Hour
	maxEventHosts    = 20
	maxEventPatterns = 3
	maxSuspects      = 20
	expiryEvery      = 30 * time.Second
	syncEvery        = time.Minute
	pruneEvery       = 24 * time.Hour
	blockedPath      = "/blocked-ips"

	// releasedByAllowList is released_by of a block released because the never-block set grew to contain its address.
	releasedByAllowList = "allow_list"
)

// ErrBlockDir is wrapped by Load when the block directory cannot be created, read or written.
var ErrBlockDir = errors.New("block directory")

// ErrNotBlockable is returned by Block for an address that is never blocked (Ruling 15).
var ErrNotBlockable = errors.New("this address is never blocked")

type Options struct {
	Store    *store.Store
	Audit    *audit.Logger    // nil: manual blocks and settings updates are not audited
	Events   events.Publisher // nil = events.Nop{}
	Metrics  *metrics.Metrics // nil in tests
	BlockDir string           // absolute
	// Nets takes the blocked ranges (source scanner); nil = range blocks are stored but not enforced (tests).
	Nets blocknet.Sink
	// Alerts gets every automatic block (CrowdSec alert push); nil = none. PushBlock must not block.
	Alerts AlertSink
	Now    func() time.Time
	Log    *slog.Logger
}

// AlertSink gets every automatic block: the blocked address or range, the end of the block and its patterns.
type AlertSink interface {
	PushBlock(target netip.Prefix, until time.Time, patterns []string)
}

// Range block limits of manual CIDR blocks (P18 g3a #6): at most a /16 of IPv4 and a /48 of IPv6.
const (
	minV4Bits = 16
	minV6Bits = 48
)

// config is the immutable part of the state Observe reads: the settings and what is built from them.
type config struct {
	// set are this instance's stored settings; eff are the settings in use (set with the fleet's rules and the
	// overrides, see effective). The never-block set comes from set, the scoring from eff.
	set     Settings
	eff     Settings
	invalid bool
	match   *matcher
	allow   *allowSet
	// ident is the host sweep identity of hosts that do not count by request domain (hostIdent).
	ident map[string]string
	// honeypots are the enabled honeypot hosts by host ID.
	honeypots map[string]honeypotInfo
}

// activeBlock is the in-memory entry of one active block.
type activeBlock struct {
	id      string
	expires time.Time // zero = until unblocked
	fleet   bool      // a fleet copy (reason fleet:<…>)
}

// aggregate is the open period of the scanner.blocked event (Ruling 20).
type aggregate struct {
	start    time.Time // zero = no open period
	count    int
	hosts    []string // ≤ maxEventHosts
	patterns map[string]int
}

// Service scores the request stream, blocks scanners through marker files and releases expired blocks.
type Service struct {
	o    Options
	repo *Repo
	m    *metrics.Metrics
	now  func() time.Time
	log  *slog.Logger

	cfg   atomic.Pointer[config]
	cfgMu sync.Mutex // serializes SetHosts, SetSharedAllow and every settings change
	state hosts.State
	// shared are the extra never-block entries of the fleet (SetSharedAllow), sharedHosts its hostname entries
	// (SetSharedHosts) and auto the automatic fleet addresses (SetFleetAuto); watcher resolves the hostname entries
	// (SetWatcher, nil = hostname entries protect nothing). Guarded by cfgMu.
	shared      []string
	sharedHosts []string
	auto        []string
	watcher     *hostwatch.Watcher
	// fleet is the copy of the fleet's rules (nil = this instance's own rules), fleetController the name of the
	// controller that shares them and off the rules turned off on this instance (SetRuleOverrides); guarded by cfgMu.
	fleet           *Rules
	fleetController string
	off             []string
	// onUA gets the effective user-agent patterns (SetOnUserAgents); uaSent is the list it got last (nil = none yet).
	// Guarded by cfgMu.
	onUA   func(patterns []string)
	uaSent []string
	// onNever gets the never-block prefixes (SetOnNeverBlock) and onLimits the request rate rule in use (SetOnLimits);
	// neverSent and limitsSent are what they got last (nil = nothing yet). Guarded by cfgMu.
	onNever    func([]netip.Prefix)
	neverSent  []netip.Prefix
	onLimits   func(RateRule)
	limitsSent *RateRule

	// opMu serializes every change of a block (database row, in-memory entry and marker files) and the file sync.
	opMu sync.Mutex

	// onSettings are called after a stored settings change (never under a lock; they must not block). Added before
	// Run and the API start (AddOnSettingsSaved); guarded by hooksMu.
	hooksMu    sync.Mutex
	onSettings []func()
	// started is when the service was created: the rule hit counters start here.
	started time.Time
	// onChange is called after a block was added or released (SetOnChange)
	onChange atomic.Pointer[func()]
	// fleetManaged reports whether fleet copies are read-only here (SetFleetManaged); onAutoBlock gets every rule:*
	// auto block (SetOnAutoBlock).
	fleetManaged atomic.Pointer[func() bool]
	onAutoBlock  atomic.Pointer[func(BlockReport)]
	// fleetBlocker makes the fleet blocks of the controller's union host sweep (SetFleetBlocker; nil = blocked here).
	fleetBlocker atomic.Pointer[FleetBlocker]
	// onRecheck is called after every re-check of the never-block set (SetOnRecheck); fleetFull counts fleet copies
	// skipped at the block cap (FleetFullSkips).
	onRecheck atomic.Pointer[func()]
	fleetFull atomic.Int64

	queue chan Suspect
	// recheck (capacity 1) tells Run that the never-block set changed: SetHosts and UpdateSettings send without waiting.
	recheck chan struct{}

	mu      sync.Mutex // the hot state below; held only for short in-memory work
	tr      tracker
	sw      sweepTracker // distinct hosts per address of this instance's requests
	fleetSw sweepTracker // the union of the fleet's sweep reports (controller)
	active  map[netip.Addr]activeBlock
	nets    map[netip.Prefix]activeBlock // range blocks (enforced through blocknet, not marker files)
	queued  map[netip.Addr]struct{}
	agg     aggregate
	refused uint64 // tracker.refused at the last tracker sweep
	// swRefused are the refused addresses and names of both sweep trackers at the last tracker sweep.
	swRefused uint64
	stats     ruleStats
	// rates counts the 429s of the request rate per address (flood ban), limited the limited requests per host.
	rates   rateTracker
	limited limitedStats
	// hp are the hits per honeypot host; wouldBan the addresses whose "would have banned" line was logged (≤ 1000).
	hp       map[string]*honeypotStats
	wouldBan map[netip.Addr]time.Time

	lastQueueWarn atomic.Int64
	lastCapWarn   atomic.Int64
	lastErrLog    atomic.Int64
	lastDirWarn   atomic.Int64
}

// New creates the service. The blocker is off until Load reads the settings.
func New(o Options) *Service {
	if o.Events == nil {
		o.Events = events.Nop{}
	}
	if o.Metrics == nil {
		o.Metrics = metrics.New()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	s := &Service{o: o, m: o.Metrics, now: o.Now, log: o.Log, queue: make(chan Suspect, queueSize), off: []string{}, started: o.Now(),
		recheck: make(chan struct{}, 1), active: map[netip.Addr]activeBlock{}, nets: map[netip.Prefix]activeBlock{}, queued: map[netip.Addr]struct{}{}}
	if o.Store != nil {
		s.repo = NewRepo(o.Store, o.Now)
	}
	s.cfg.Store(buildConfig(disabledDefaults(), false, hosts.State{}, nil))
	return s
}

// buildConfig builds the config of this instance's own rules (no fleet rules).
func buildConfig(set Settings, invalid bool, st hosts.State, shared []string) *config {
	return buildConfigWith(set, invalid, st, allowExtra{Shared: shared}, nil, nil)
}

// buildConfigWith builds the config: the effective settings (fleet rules and overrides applied; the blocker stays off
// while the stored settings are invalid, so an unreadable allow list never starts blocking), their matcher and the
// never-block set of set and ex.
func buildConfigWith(set Settings, invalid bool, st hosts.State, ex allowExtra, fleet *Rules, off []string) *config {
	eff := effective(set, fleet, off)
	if invalid {
		eff.Enabled = false
	}
	var patterns []string
	if eff.BuiltinPatterns {
		patterns = append(patterns, Builtin...)
	}
	patterns = append(patterns, eff.CustomPatterns...)
	return &config{set: set, eff: eff, invalid: invalid, match: compile(patterns), allow: newAllowSet(st, set, ex), ident: hostIdent(st),
		honeypots: honeypotsOf(st)}
}

// buildLocked builds the config of set with the current hosts, shared entries, resolved hostname entries, automatic
// fleet addresses, fleet rules and overrides. The caller holds cfgMu.
func (s *Service) buildLocked(set Settings, invalid bool) *config {
	ex := allowExtra{Shared: s.shared, Auto: s.auto}
	if s.watcher != nil {
		for _, l := range [][]string{set.AllowHosts, s.sharedHosts} {
			for _, n := range l {
				ex.Resolved = append(ex.Resolved, s.watcher.Get(n).Addrs...)
			}
		}
	}
	return buildConfigWith(set, invalid, s.state, ex, s.fleet, s.off)
}

// Load reads the settings and the active blocks, releases expired blocks and blocks of addresses the never-block
// set contains, and syncs the block directory (created with mode 0700). Call it before nginx starts.
func (s *Service) Load(ctx context.Context) error {
	if s.repo == nil {
		return errors.New("scanner: no config store")
	}
	if !filepath.IsAbs(s.o.BlockDir) {
		return errors.New("scanner: the block directory must be an absolute path")
	}
	set, invalid, err := LoadSettings(ctx, s.o.Store)
	if err != nil {
		return err
	}
	if invalid {
		s.log.Error("scanner: stored scanner settings are invalid; the blocker is off until the scanner settings are saved again")
	}
	off, err := s.loadOverrides(ctx)
	if err != nil {
		return fmt.Errorf("read scanner rule overrides: %w", err)
	}
	s.cfgMu.Lock()
	s.off = off
	c := s.buildLocked(set, invalid)
	s.storeLocked(c)
	s.cfgMu.Unlock()

	s.opMu.Lock()
	defer s.opMu.Unlock()
	blocks, err := s.repo.Active(ctx, s.o.Store.DB)
	if err != nil {
		return fmt.Errorf("load scanner blocks: %w", err)
	}
	now := s.now()
	active := make(map[netip.Addr]activeBlock, len(blocks))
	nets := map[netip.Prefix]activeBlock{}
	for _, b := range blocks {
		if !b.Active(now) {
			if err := s.repo.Release(ctx, s.o.Store.DB, b.ID, now, "expired"); err != nil && !errors.Is(err, hosts.ErrNotFound) {
				return fmt.Errorf("release expired scanner block: %w", err)
			}
			continue
		}
		if (b.Net.IsValid() && c.allow.overlaps(b.Net)) || (!b.Net.IsValid() && c.allow.contains(b.IP)) {
			if err := s.repo.Release(ctx, s.o.Store.DB, b.ID, now, releasedByAllowList); err != nil && !errors.Is(err, hosts.ErrNotFound) {
				return fmt.Errorf("release never-blocked scanner block: %w", err)
			}
			continue
		}
		if b.Net.IsValid() {
			nets[b.Net] = activeBlock{id: b.ID, expires: b.ExpiresAt, fleet: IsFleetReason(b.Reason)}
			continue
		}
		active[b.IP] = activeBlock{id: b.ID, expires: b.ExpiresAt, fleet: IsFleetReason(b.Reason)}
	}
	s.mu.Lock()
	s.active, s.nets = active, nets
	addrs := s.activeAddrs()
	s.mu.Unlock()
	s.pushNets(false)
	if err := syncFiles(s.o.BlockDir, addrs); err != nil {
		return fmt.Errorf("sync block files: %w: %w", ErrBlockDir, err)
	}
	return nil
}

// activeAddrs returns the actively blocked addresses. The caller holds s.mu.
func (s *Service) activeAddrs() []netip.Addr {
	out := make([]netip.Addr, 0, len(s.active))
	for ip := range s.active {
		out = append(out, ip)
	}
	return out
}

// pushNets hands the current range blocks to the range file; manual (a change of an admin) skips the reload gap. The
// caller holds opMu (or runs in Load).
func (s *Service) pushNets(manual bool) {
	if s.o.Nets == nil {
		return
	}
	s.mu.Lock()
	l := make([]netip.Prefix, 0, len(s.nets))
	for p := range s.nets {
		l = append(l, p)
	}
	s.mu.Unlock()
	if manual {
		s.o.Nets.SetNow(blocknet.SourceScanner, l)
		return
	}
	s.o.Nets.Set(blocknet.SourceScanner, l)
}

// coveredLocked reports whether ip is blocked by an address or a range block. The caller holds s.mu.
func (s *Service) coveredLocked(ip netip.Addr) bool {
	if _, ok := s.active[ip]; ok {
		return true
	}
	for p := range s.nets {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// SetHosts rebuilds the never-block set from the enabled proxy profiles and the host sweep identities of the hosts
// and tells Run to release blocks inside the set. It does not block: it is part of the proxy's onApplied hook.
func (s *Service) SetHosts(st hosts.State) {
	s.cfgMu.Lock()
	s.state = st
	c := s.cfg.Load()
	s.storeLocked(s.buildLocked(c.set, c.invalid))
	s.cfgMu.Unlock()
	s.signalRecheck()
}

// SetOnSettingsSaved adds f like AddOnSettingsSaved (the name of the time when there was one hook).
func (s *Service) SetOnSettingsSaved(f func()) { s.AddOnSettingsSaved(f) }

// AddOnSettingsSaved adds f, called after every stored settings change, a change of the shared allow entries and of
// the fleet's rules, without a lock held (CrowdSec re-applies the never-block set with it). f must not block. Add it
// before Run and before the API serves requests.
func (s *Service) AddOnSettingsSaved(f func()) {
	if f == nil {
		return
	}
	s.hooksMu.Lock()
	s.onSettings = append(s.onSettings, f)
	s.hooksMu.Unlock()
}

// settingsSaved calls the settings-saved hooks.
func (s *Service) settingsSaved() {
	s.hooksMu.Lock()
	hooks := slices.Clone(s.onSettings)
	s.hooksMu.Unlock()
	for _, f := range hooks {
		f()
	}
}

// SetOnChange sets fn, called after a block was added or released. It may run while opMu is held, so fn must not
// block and must not call the service. nil removes it.
func (s *Service) SetOnChange(fn func()) {
	if fn == nil {
		s.onChange.Store(nil)
		return
	}
	s.onChange.Store(&fn)
}

func (s *Service) changed() {
	if fn := s.onChange.Load(); fn != nil {
		(*fn)()
	}
}

// signalRecheck tells Run to release the active blocks inside the never-block set. It never waits.
func (s *Service) signalRecheck() {
	select {
	case s.recheck <- struct{}{}:
	default: // a recheck is already pending
	}
}

// Observe scores one request (Rulings 13–15). It runs on the analytics pipeline worker: it takes the short
// mutex, never touches the database or the file system and never blocks; block decisions go to the worker queue.
//
// Hit sources: a 444 of the user-agent check (blk "ua") is one hit ua:<pattern> while user_agents is on (a pattern
// with ban queues the block at once); other 444s are only counted. Otherwise a path pattern of a 401/403/404
// (attack_paths), a request to the default server except 421 and ACME challenges (rule:default_server), a request
// without User-Agent (rule:no_user_agent) are one hit each, and a 404 counts for many_404s. Every other request of a
// host counts for host_sweep (sweepName). A request with a hit from an address outside the never-block set gets the
// rule of its hits in r.Rule (rowRule), which the analytics row stores. A request to a honeypot host only counts for
// the rule honeypot (observeHoneypot).
func (s *Service) Observe(r *analytics.Request) {
	c := s.cfg.Load()
	if hp, ok := c.honeypots[r.HostID]; ok && r.HostID != "" {
		s.observeHoneypot(c, r, hp) // a honeypot is the only hit source of its requests
		return
	}
	if r.Blocked == analytics.BlockedRate || r.Blocked == analytics.BlockedConn {
		s.observeLimited(c, r) // limited by nginx: nothing else to score
		return
	}
	eff := &c.eff
	var (
		hits     []string
		notFound bool
		ban      bool
		sweep    string
	)
	if r.Status == 444 || analytics.RefusedByBlock(r.Blocked) {
		// a request the block checks (scanner, CrowdSec, user agents) refused: 444 or the block response; a 444 of a
		// network restriction comes here too. Counted also while the blocker is off
		s.m.ScannerBlockedRequest()
		if !eff.Enabled || r.Blocked != analytics.BlockedUA || !eff.UserAgents.Enabled || r.UAHit == "" {
			return
		}
		known, b := eff.UserAgents.lookup(r.UAHit)
		if !known {
			return
		}
		hits, ban = []string{hitUAPrefix + r.UAHit}, b
	} else {
		if !eff.Enabled {
			return
		}
		if r.Status == 401 || r.Status == 403 || r.Status == 404 {
			if pattern, ok := c.match.match(strings.ToLower(r.Path)); ok {
				hits = append(hits, pattern)
			}
		}
		if eff.DefaultServer.Enabled && r.HostID == "" && r.Status != 421 && !isACME(r.Path) {
			hits = append(hits, hitRulePrefix+RuleDefaultServer)
		}
		if eff.NoUserAgent.Enabled && r.UA == "" {
			hits = append(hits, hitRulePrefix+RuleNoUserAgent)
		}
		notFound = r.Status == 404 && eff.NotFoundThreshold > 0
		sweep = c.sweepName(r)
		if len(hits) == 0 && !notFound && sweep == "" {
			return // cannot score
		}
	}
	ip := r.IP.WithZone("").Unmap()
	if !ip.IsValid() || c.allow.contains(ip) {
		return
	}
	if len(hits) > 0 {
		s.m.ScannerHit()
		r.Rule = rowRule(hits) // stored with the row: observers run before the analytics writer
	}
	at := s.now()
	if r.TS > 0 {
		at = time.UnixMilli(r.TS)
	}
	full := false
	s.mu.Lock()
	for _, h := range hits {
		s.stats.add(hitRule(h), at)
	}
	if notFound {
		s.stats.add(RuleMany404s, at)
	}
	var blocked bool
	if len(hits) > 0 || notFound {
		blocked = s.coveredLocked(ip)
	} else {
		// a request that only counts for the host sweep: an address inside a blocked range gets 444 from nginx and
		// never reaches this point, so the range scan (O(ranges)) is left out of the path every request takes
		_, blocked = s.active[ip]
	}
	_, queued := s.queued[ip]
	if !blocked && !queued {
		sus, reached := s.tr.observeHits(ip, at, hits, r.HostID, notFound, *eff)
		swept := false // the host sweep reached: counted once the block is queued
		if sweep != "" {
			window := sweepWindow(*eff)
			if n, ok := s.sw.observe(ip, sweep, at, window, eff.HostSweep.Hosts); ok && !reached {
				sus, reached = s.sw.sweepSuspect(ip, n, at, window), true
				sus.HostIDs = []string{r.HostID}
				swept = true
			}
		}
		if ban {
			swept = false
			sus, reached = s.tr.snapshotOf(ip, at, *eff), true
			sus.Rule = RuleUserAgents
			if !slices.Contains(sus.Patterns, hits[0]) { // not tracked (full table) or below the top 5
				sus.Patterns = append([]string{hits[0]}, sus.Patterns...)[:min(len(sus.Patterns)+1, maxSuspectPatterns)]
				sus.Hits = max(sus.Hits, 1)
			}
		}
		if reached {
			select {
			case s.queue <- sus:
				s.queued[ip] = struct{}{}
				if swept {
					s.stats.add(RuleHostSweep, at)
				}
			default:
				full = true // the score stays: the next hit tries again
			}
		}
	}
	s.mu.Unlock()
	if full && s.once(&s.lastQueueWarn, time.Minute) {
		s.log.Warn("scanner: the block queue is full; blocks are delayed")
	}
}

// rowOrder is the order in which a rule marks a request row when it hit several (analytics rule codes).
var rowOrder = []int{analytics.RuleHoneypot, analytics.RuleUserAgents, analytics.RuleAttackPaths, analytics.RuleDefaultServer,
	analytics.RuleNoUserAgent}

// rowRule returns the analytics rule code of the hits of one request: the first rule of rowOrder that one hit belongs
// to. many_404s, host_sweep and rate_limit are rules of an address, never of a request (Ruling R35).
func rowRule(hits []string) int {
	for _, code := range rowOrder {
		for _, h := range hits {
			if hitRule(h) == analytics.RuleName(code) {
				return code
			}
		}
	}
	return analytics.RuleNone
}

// once reports whether at least every has passed since the last true answer for last.
func (s *Service) once(last *atomic.Int64, every time.Duration) bool {
	now := s.now().UnixMilli()
	prev := last.Load()
	return (prev == 0 || now-prev >= every.Milliseconds()) && last.CompareAndSwap(prev, now)
}

// isACME reports whether the request path is an ACME HTTP-01 challenge, after percent-decoding and cleaning it like
// nginx does before it matches locations (so /.well-known/acme-challenge/../x is not one).
func isACME(p string) bool {
	if strings.Contains(p, "%") {
		if u, err := url.PathUnescape(p); err == nil {
			p = u
		}
	}
	return strings.HasPrefix(path.Clean(p), acmePathPrefix)
}

// logError logs at most once per minute.
func (s *Service) logError(msg string, err error) {
	if s.once(&s.lastErrLog, time.Minute) {
		s.log.Error(msg, "error", err)
	}
}

// Run is the block worker: it blocks queued suspects, releases expired blocks every 30 s, syncs the files and
// sweeps the tracker every 60 s, publishes the aggregated event at the end of a period and prunes released blocks
// older than 90 days once a day. When ctx ends it publishes an open period before it returns.
func (s *Service) Run(ctx context.Context) {
	defer s.publishAggregate(true)
	if s.repo == nil {
		<-ctx.Done()
		return
	}
	expiry := time.NewTicker(expiryEvery)
	defer expiry.Stop()
	resync := time.NewTicker(syncEvery)
	defer resync.Stop()
	var lastPrune time.Time
	retry := false // a release of releaseAllowed failed: try again at the next resync
	for {
		if ctx.Err() != nil {
			return
		}
		if now := s.now(); now.Sub(lastPrune) >= pruneEvery {
			lastPrune = now
			if _, err := s.repo.Prune(ctx, now.Add(-keepReleased)); err != nil && ctx.Err() == nil {
				s.log.Error("scanner: pruning released blocks failed", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case sus := <-s.queue:
			s.autoBlock(ctx, sus)
		case <-s.recheck:
			retry = !s.releaseAllowed(ctx)
			if fn := s.onRecheck.Load(); fn != nil {
				(*fn)()
			}
		case <-expiry.C:
			s.sweep(ctx)
			s.flushAggregate(ctx)
		case <-resync.C:
			s.syncNow()
			s.sweepTracker()
			if retry {
				retry = !s.releaseAllowed(ctx)
			}
		}
	}
}

// processQueue blocks every queued suspect without waiting.
func (s *Service) processQueue(ctx context.Context) {
	for {
		select {
		case sus := <-s.queue:
			s.autoBlock(ctx, sus)
		default:
			return
		}
	}
}

// autoBlock re-checks a suspect and blocks it (Ruling 18) with reason rule:<the suspect's rule>: block_minutes,
// doubled for every automatic block of the address in the last 30 days while escalate is on, at most 30 days. A
// suspect of the controller's union host sweep (Fleet) becomes a fleet block through the fleet blocker instead (after
// opMu is released: the fleet applies its copy here); without a blocker, or when it fails, it is blocked here.
func (s *Service) autoBlock(ctx context.Context, sus Suspect) {
	if req, fb := s.autoBlockLocked(ctx, sus); fb != nil {
		s.fleetBlock(ctx, sus, fb, req)
	}
}

// autoBlockLocked is autoBlock under opMu. For a Fleet suspect while a fleet blocker is set it stores nothing and
// returns the fleet block to make (the suspect stays queued).
func (s *Service) autoBlockLocked(ctx context.Context, sus Suspect) (FleetBlockRequest, FleetBlocker) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	ip := sus.IP
	s.mu.Lock()
	_, queued := s.queued[ip]
	s.mu.Unlock()
	if !queued {
		return FleetBlockRequest{}, nil // forgotten (Forget) while it waited in the queue
	}
	done := func(forget bool) {
		s.mu.Lock()
		delete(s.queued, ip)
		if forget {
			s.forgetLocked(ip)
		}
		s.mu.Unlock()
	}
	c := s.cfg.Load()
	s.mu.Lock()
	blocked := s.coveredLocked(ip)
	n := len(s.active) + len(s.nets)
	s.mu.Unlock()
	if !c.eff.Enabled || blocked || c.allow.contains(ip) || (sus.Honeypot != "" && !c.eff.Honeypot.Enabled) {
		done(true)
		return FleetBlockRequest{}, nil
	}
	if n >= maxActive {
		if s.once(&s.lastCapWarn, time.Hour) {
			s.log.Warn("scanner: 50000 addresses are blocked; more automatic blocks are skipped")
		}
		done(false)
		return FleetBlockRequest{}, nil
	}
	now := s.now()
	db := s.o.Store.DB
	// ipv6_prefix_block 64: the /64 of an IPv6 address, unless it holds a never-blocked address (then the address only)
	var net netip.Prefix
	if c.eff.IPv6PrefixBlock == IPv6Prefix64 && ip.Is6() {
		if p := netip.PrefixFrom(ip, 64).Masked(); !c.allow.overlaps(p) {
			net = p
		}
	}
	target := ip.String()
	if net.IsValid() {
		target = net.String()
	}
	recent, err := s.repo.RecentAuto(ctx, db, target, now.Add(-escalateWindow))
	if err != nil {
		s.logError("scanner: reading earlier blocks failed", err)
		done(false)
		return FleetBlockRequest{}, nil
	}
	until := now.Add(time.Duration(blockMinutes(c.eff, recent)) * time.Minute)
	if sus.Forever {
		until = time.Time{}
	}
	if fb := s.fleetBlocker.Load(); sus.Fleet && fb != nil {
		return FleetBlockRequest{Target: target, Rule: cmp.Or(sus.Rule, RuleHostSweep), Patterns: slices.Clone(sus.Patterns), Until: until}, *fb
	}
	reason := ReasonRulePrefix + cmp.Or(sus.Rule, RuleAttackPaths)
	if sus.Honeypot != "" {
		reason = ReasonHoneypotPrefix + sus.Honeypot
	}
	b := Block{
		IP: ip, Net: net, Reason: reason, Patterns: sus.Patterns, HostIDs: sus.HostIDs,
		Hits: max(sus.Hits, sus.NotFound), CreatedAt: now, CreatedBy: "auto",
		ExpiresAt: until,
	}
	if err := s.repo.Insert(ctx, db, &b); err != nil {
		s.logError("scanner: storing a block failed", err)
		done(false)
		return FleetBlockRequest{}, nil
	}
	if net.IsValid() {
		b.IP = net.Addr()
	}
	s.mu.Lock()
	if net.IsValid() {
		s.nets[net] = activeBlock{id: b.ID, expires: b.ExpiresAt}
	} else {
		s.active[ip] = activeBlock{id: b.ID, expires: b.ExpiresAt}
	}
	delete(s.queued, ip)
	s.forgetLocked(ip)
	s.addAggregate(b, now)
	s.mu.Unlock()
	if net.IsValid() {
		s.pushNets(false)
	} else if err := addFiles(s.o.BlockDir, ip); err != nil {
		s.logError("scanner: creating block files failed", err)
	}
	s.m.ScannerBlock("auto")
	s.changed()
	t := net
	if !t.IsValid() {
		t = netip.PrefixFrom(ip, ip.BitLen())
	}
	s.pushAlert(t, b.ExpiresAt, b.Patterns, sus.Honeypot)
	if fn := s.onAutoBlock.Load(); fn != nil {
		// the rule of a honeypot block is honeypot:<domain>; a block without an end is reported with Forever
		rep := BlockReport{Target: b.Target(), Rule: strings.TrimPrefix(b.Reason, ReasonRulePrefix), Patterns: slices.Clone(b.Patterns)}
		if b.ExpiresAt.IsZero() {
			rep.Forever = true
		} else {
			rep.ExpiresInMS = b.ExpiresAt.Sub(now).Milliseconds()
		}
		(*fn)(rep)
	}
	return FleetBlockRequest{}, nil
}

// blockMinutes returns the duration of an automatic block after recent earlier automatic blocks.
func blockMinutes(set Settings, recent int) int {
	m := set.BlockMinutes
	if set.Escalate {
		for range recent {
			if m >= maxBlockMinutes {
				break
			}
			m *= 2
		}
	}
	return min(m, maxBlockMinutes)
}

// addAggregate counts an automatic block into the open period (a new period starts at now). The caller holds s.mu.
func (s *Service) addAggregate(b Block, now time.Time) {
	a := &s.agg
	if a.start.IsZero() {
		*a = aggregate{start: now, patterns: map[string]int{}}
	}
	a.count++
	for _, h := range b.HostIDs {
		if len(a.hosts) < maxEventHosts && !slices.Contains(a.hosts, h) {
			a.hosts = append(a.hosts, h)
		}
	}
	for _, p := range b.Patterns {
		a.patterns[p]++
	}
	if strings.HasPrefix(b.Reason, ReasonHoneypotPrefix) {
		a.patterns[RuleHoneypot]++
	}
}

// flushAggregate publishes the open period when it is 60 minutes old.
func (s *Service) flushAggregate(context.Context) { s.publishAggregate(false) }

// publishAggregate publishes scanner.blocked for the open period: when it is due, or at once with force
// (shutdown). The event never contains an address.
func (s *Service) publishAggregate(force bool) {
	now := s.now()
	s.mu.Lock()
	a := s.agg
	if a.start.IsZero() || (!force && now.Before(a.start.Add(aggregatePeriod))) {
		s.mu.Unlock()
		return
	}
	s.agg = aggregate{}
	activeN := len(s.active)
	s.mu.Unlock()

	end := a.start.Add(aggregatePeriod)
	if now.Before(end) {
		end = now
	}
	patterns := make([]string, 0, len(a.patterns))
	for p := range a.patterns {
		patterns = append(patterns, p)
	}
	slices.SortFunc(patterns, func(x, y string) int { return cmp.Or(cmp.Compare(a.patterns[y], a.patterns[x]), cmp.Compare(x, y)) })
	if len(patterns) > maxEventPatterns {
		patterns = patterns[:maxEventPatterns]
	}
	top := strings.Join(patterns, ", ")
	most := cmp.Or(top, "404 responses")
	s.o.Events.Publish(events.Event{
		Type:  events.ScannerBlocked,
		Key:   "scanner:" + strconv.FormatInt(a.start.Unix(), 10),
		Title: fmt.Sprintf("Scanner blocker: %d addresses blocked", a.count),
		Message: fmt.Sprintf("%d IP addresses were blocked for scanning in the last hour (most hits: %s). Active blocks: %d.",
			a.count, most, activeN),
		HostIDs: a.hosts,
		Fields: map[string]string{
			"count": strconv.Itoa(a.count), "active_blocks": strconv.Itoa(activeN), "top_patterns": top,
			"period_start": a.start.UTC().Format(time.RFC3339), "period_end": end.UTC().Format(time.RFC3339),
		},
		Path: blockedPath,
		Time: now,
	})
}

// sweep releases expired blocks (released_by "expired") and removes their files.
func (s *Service) sweep(ctx context.Context) {
	if s.repo == nil {
		return
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	now := s.now()
	var due []rel
	s.mu.Lock()
	for ip, a := range s.active {
		if !a.expires.IsZero() && !now.Before(a.expires) {
			due = append(due, rel{ip: ip, id: a.id})
		}
	}
	for p, a := range s.nets {
		if !a.expires.IsZero() && !now.Before(a.expires) {
			due = append(due, rel{net: p, id: a.id})
		}
	}
	s.mu.Unlock()
	s.release(ctx, due, now, "expired", "scanner: releasing an expired block failed")
}

// rel is one active block to release: an address or a range.
type rel struct {
	ip  netip.Addr
	net netip.Prefix
	id  string
}

// release releases blocks with released_by by and removes their files or ranges. The caller holds opMu. It reports
// how many were released and whether every release worked.
func (s *Service) release(ctx context.Context, due []rel, now time.Time, by, errMsg string) (int, bool) {
	n, ok, nets := 0, true, false
	for _, d := range due {
		if err := s.repo.Release(ctx, s.o.Store.DB, d.id, now, by); err != nil && !errors.Is(err, hosts.ErrNotFound) {
			s.logError(errMsg, err)
			ok = false
			continue
		}
		n++
		s.mu.Lock()
		if d.net.IsValid() {
			delete(s.nets, d.net)
		} else {
			delete(s.active, d.ip)
		}
		s.mu.Unlock()
		if d.net.IsValid() {
			nets = true
		} else if err := removeFiles(s.o.BlockDir, d.ip); err != nil {
			s.logError("scanner: removing block files failed", err)
		}
	}
	if nets {
		// an allow-list change is an admin's change: apply it without the reload gap; expiries can wait
		s.pushNets(by == releasedByAllowList)
	}
	if n > 0 {
		s.changed()
	}
	return n, ok
}

// releaseAllowed releases the active blocks of addresses the never-block set contains (released_by "allow_list")
// and removes their files: never_block_private, allow_cidrs or a proxy profile can widen the set after a block.
// It reports false when a release failed.
func (s *Service) releaseAllowed(ctx context.Context) bool {
	_, ok := s.releaseAllowedN(ctx)
	return ok
}

// releaseAllowedN is releaseAllowed and also returns the number of released blocks.
func (s *Service) releaseAllowedN(ctx context.Context) (int, bool) {
	if s.repo == nil {
		return 0, true
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	allow := s.cfg.Load().allow
	// copy under the Observe mutex, check outside it: the set can hold 50 000 addresses
	s.mu.Lock()
	all := make([]rel, 0, len(s.active)+len(s.nets))
	for ip, a := range s.active {
		all = append(all, rel{ip: ip, id: a.id})
	}
	for p, a := range s.nets {
		all = append(all, rel{net: p, id: a.id})
	}
	s.mu.Unlock()
	due := slices.DeleteFunc(all, func(r rel) bool {
		if r.net.IsValid() {
			return !allow.overlaps(r.net)
		}
		return !allow.contains(r.ip)
	})
	n, ok := s.release(ctx, due, s.now(), releasedByAllowList, "scanner: releasing a block inside the never-block set failed")
	if n > 0 {
		s.log.Info("scanner: released blocks of addresses that are never blocked", "count", n)
	}
	return n, ok
}

// syncNow makes the block directory match the active blocks.
func (s *Service) syncNow() {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	addrs := s.activeAddrs()
	s.mu.Unlock()
	if err := syncFiles(s.o.BlockDir, addrs); err != nil && s.once(&s.lastDirWarn, 10*time.Minute) {
		s.log.Warn("scanner: the block directory cannot be read or written; blocks may not be enforced (check NPME_RUN_DIR)",
			"dir", s.o.BlockDir, "error", err)
	}
}

// sweepTracker drops scores without a hit in the window and warns when addresses were not scored because the
// tracker was full.
func (s *Service) sweepTracker() {
	c := s.cfg.Load()
	now := s.now()
	s.mu.Lock()
	s.tr.sweep(now, time.Duration(clampWindow(c.eff.WindowMinutes))*time.Minute)
	refused := s.tr.refused - s.refused
	s.refused = s.tr.refused
	s.sw.sweep(now, sweepWindow(c.eff))
	s.fleetSw.sweep(now, sweepWindow(c.eff))
	swAll := s.sw.refused + s.sw.namesRefused + s.fleetSw.refused + s.fleetSw.namesRefused
	swRefused := swAll - s.swRefused
	s.swRefused = swAll
	s.mu.Unlock()
	if refused > 0 {
		s.m.ScannerTrackerFull(refused)
		s.log.Warn("scanner: addresses were not scored because 50000 addresses are tracked", "refused", refused)
	}
	if swRefused > 0 {
		s.log.Warn("scanner: requests were not counted for the host sweep because its tables are full", "refused", swRefused)
	}
}

// forgetLocked drops the scores and host sweep entries of ip. The caller holds s.mu.
func (s *Service) forgetLocked(ip netip.Addr) {
	s.tr.forget(ip)
	s.sw.forget(ip)
	s.fleetSw.forget(ip)
	s.rates.forget(ip)
}

// Settings returns this instance's stored settings (without the fleet's rules; see EffectiveSettings) and whether
// the stored settings were invalid at Load (until a save).
func (s *Service) Settings() (Settings, bool) {
	c := s.cfg.Load()
	return c.set, c.invalid
}

// UpdateSettings validates and stores in, records the audit entry settings.scanner_updated and applies the
// settings at once (patterns and never-block set; Run releases blocks inside the new set). Validation errors are
// *hosts.ValidationError. While the fleet's rules are used, a change of a rule field is ErrFleetManaged (the allow
// fields stay editable). With dryRun it only validates and returns the normalized settings.
func (s *Service) UpdateSettings(ctx context.Context, actor authz.Principal, ip string, in Settings, dryRun bool) (Settings, error) {
	if err := in.Normalize(); err != nil {
		return Settings{}, err
	}
	s.cfgMu.Lock()
	before, _ := s.Settings()
	if s.fleet != nil && !sameRules(before.Rules(), in.Rules()) {
		s.cfgMu.Unlock()
		return Settings{}, ErrFleetManaged
	}
	if err := s.checkRatesLocked("request_rate.rate", effective(in, s.fleet, s.off).RequestRate); err != nil {
		s.cfgMu.Unlock()
		return Settings{}, err
	}
	if dryRun {
		s.cfgMu.Unlock()
		return in, nil
	}
	if s.o.Store == nil {
		s.cfgMu.Unlock()
		return Settings{}, errors.New("scanner: no config store")
	}
	if err := SaveSettings(ctx, s.o.Store, in); err != nil {
		s.cfgMu.Unlock()
		return Settings{}, err
	}
	s.storeLocked(s.buildLocked(in, false))
	s.cfgMu.Unlock()
	s.signalRecheck()
	s.settingsSaved()
	if s.o.Audit != nil {
		if err := s.o.Audit.Record(context.WithoutCancel(ctx), actor, ip, "settings.scanner_updated", "scanner_settings", "",
			map[string]any{"before": before, "after": in}); err != nil {
			s.log.Error("writing audit entry failed", "action", "settings.scanner_updated", "error", err)
		}
	}
	return in, nil
}

// Status is the state of the blocker for the status endpoint.
type Status struct {
	Enabled                             bool
	ActiveBlocks, Blocks24h, TrackedIPs int
	Suspects                            []Suspect // ≤ 20, below the threshold
}

// Status returns the blocker state with up to 20 scored addresses below the threshold.
func (s *Service) Status(ctx context.Context) (Status, error) {
	if s.repo == nil {
		return Status{}, errors.New("scanner: no config store")
	}
	now := s.now()
	n24, err := s.repo.Count(ctx, s.o.Store.DB, now.Add(-24*time.Hour))
	if err != nil {
		return Status{}, err
	}
	c := s.cfg.Load()
	window := time.Duration(clampWindow(c.eff.WindowMinutes)) * time.Minute
	below := func(hits, notFound int) bool {
		return hits < c.eff.Threshold && (c.eff.NotFoundThreshold <= 0 || notFound < c.eff.NotFoundThreshold)
	}
	s.mu.Lock()
	st := Status{Enabled: c.eff.Enabled, ActiveBlocks: len(s.active), Blocks24h: n24, TrackedIPs: s.tr.len()}
	st.Suspects = s.tr.best(maxSuspects, now, window, below)
	s.mu.Unlock()
	sortSuspects(st.Suspects)
	return st, nil
}

// ListBlocks lists blocks (created_at DESC, id DESC). An IP filter is compared in its canonical form.
func (s *Service) ListBlocks(ctx context.Context, f BlockFilter) ([]Block, error) {
	if s.repo == nil {
		return nil, errors.New("scanner: no config store")
	}
	if a, err := netip.ParseAddr(f.IP); err == nil {
		f.IP = a.WithZone("").Unmap().String()
	} else if p, err := canonicalPrefix(f.IP); err == nil {
		f.IP = p.String()
		if p.Bits() == p.Addr().BitLen() {
			f.IP = p.Addr().String()
		}
	}
	return s.repo.List(ctx, s.o.Store.DB, f)
}

// BlockInput is a manual block of an address or a CIDR range (IPv4 /16 or longer, IPv6 /48 or longer; a /32 or /128
// is the address): DurationMinutes 0 = until unblocked, else 1–525 600; Note ≤ 200 characters.
type BlockInput struct {
	IP              string
	DurationMinutes int
	Note            string
}

// validate returns the address, or for a range the range (then the address is its first address).
func (in BlockInput) validate() (netip.Addr, netip.Prefix, error) {
	a, net, err := ParseTarget(in.IP)
	if err != nil {
		return netip.Addr{}, netip.Prefix{}, err
	}
	if in.DurationMinutes < 0 || in.DurationMinutes > maxManualMinutes {
		return netip.Addr{}, netip.Prefix{}, &hosts.ValidationError{Field: "duration_minutes", Reason: "must be 0 (until unblocked) or between 1 and 525600"}
	}
	if !utf8.ValidString(in.Note) || strings.ContainsRune(in.Note, 0) {
		return netip.Addr{}, netip.Prefix{}, &hosts.ValidationError{Field: "note", Reason: "must be valid text"}
	}
	if utf8.RuneCountInString(in.Note) > maxNoteChars {
		return netip.Addr{}, netip.Prefix{}, &hosts.ValidationError{Field: "note", Reason: "at most 200 characters"}
	}
	return a, net, nil
}

// ParseTarget parses an address or a CIDR range to block (IPv4 /16 or longer, IPv6 /48 or longer, no host bits). A
// /32 or /128 is the address (net invalid). IPv4-mapped forms are unmapped, zones dropped. Errors are
// *hosts.ValidationError for field ip.
func ParseTarget(v string) (netip.Addr, netip.Prefix, error) {
	v = strings.TrimSpace(v)
	if a, err := netip.ParseAddr(v); err == nil {
		return a.WithZone("").Unmap(), netip.Prefix{}, nil
	}
	if !strings.Contains(v, "/") {
		return netip.Addr{}, netip.Prefix{}, &hosts.ValidationError{Field: "ip", Reason: "must be an IP address or a CIDR range"}
	}
	p, err := canonicalPrefix(v)
	if err != nil {
		return netip.Addr{}, netip.Prefix{}, &hosts.ValidationError{Field: "ip", Reason: err.Error()}
	}
	if p.Bits() == p.Addr().BitLen() {
		return p.Addr(), netip.Prefix{}, nil
	}
	if (p.Addr().Is4() && p.Bits() < minV4Bits) || (p.Addr().Is6() && p.Bits() < minV6Bits) {
		return netip.Addr{}, netip.Prefix{}, &hosts.ValidationError{Field: "ip", Reason: "a range must be at most an IPv4 /16 or an IPv6 /48"}
	}
	return p.Addr(), p, nil
}

// Block blocks an address manually. A manual block of an actively blocked address updates that block (same ID,
// reason manual, new expiry and note) and reports replaced. Addresses that are never blocked give ErrNotBlockable;
// a target a fleet copy covers gives ErrFleetManaged while fleet copies are read-only here (SetFleetManaged).
// With dryRun it validates and returns the block it would store. ip is the address of the requester (audit).
func (s *Service) Block(ctx context.Context, actor authz.Principal, ip string, in BlockInput, dryRun bool) (b Block, replaced bool, err error) {
	addr, net, err := in.validate()
	if err != nil {
		return Block{}, false, err
	}
	if s.repo == nil {
		return Block{}, false, errors.New("scanner: no config store")
	}
	by := cmp.Or(actor.Label, string(actor.Kind))
	s.opMu.Lock()
	if s.isFleetManaged() && s.fleetCovers(addr, net) {
		s.opMu.Unlock()
		return Block{}, false, ErrFleetManaged
	}
	// under opMu: a releaseAllowed for a wider never-block set cannot run between this check and the insert
	if allow := s.cfg.Load().allow; (net.IsValid() && allow.overlaps(net)) || (!net.IsValid() && allow.contains(addr)) {
		s.opMu.Unlock()
		return Block{}, false, ErrNotBlockable
	}
	now := s.now()
	var expires time.Time
	if in.DurationMinutes > 0 {
		expires = now.Add(time.Duration(in.DurationMinutes) * time.Minute)
	}
	db := s.o.Store.DB
	s.mu.Lock()
	cur, replaced := s.active[addr]
	if net.IsValid() {
		cur, replaced = s.nets[net]
	}
	s.mu.Unlock()
	if replaced {
		if b, err = s.repo.Get(ctx, db, cur.id); err != nil {
			s.opMu.Unlock()
			return Block{}, false, err
		}
		b.Reason, b.Note, b.ExpiresAt, b.CreatedBy, b.Origin = "manual", in.Note, expires, by, nil
		if !dryRun {
			err = s.repo.Update(ctx, db, b)
		}
	} else {
		b = Block{IP: addr, Net: net, Reason: "manual", Note: in.Note, Patterns: []string{}, HostIDs: []string{}, CreatedAt: now, CreatedBy: by, ExpiresAt: expires}
		if !dryRun {
			err = s.repo.Insert(ctx, db, &b)
		}
	}
	if err != nil || dryRun {
		s.opMu.Unlock()
		return b, replaced, err
	}
	s.mu.Lock()
	if net.IsValid() {
		s.nets[net] = activeBlock{id: b.ID, expires: b.ExpiresAt}
	} else {
		s.active[addr] = activeBlock{id: b.ID, expires: b.ExpiresAt}
		s.forgetLocked(addr)
	}
	s.mu.Unlock()
	if net.IsValid() {
		s.pushNets(true)
	} else if err := addFiles(s.o.BlockDir, addr); err != nil {
		s.logError("scanner: creating block files failed", err)
	}
	if !replaced {
		s.m.ScannerBlock("manual")
	}
	s.opMu.Unlock()
	s.changed()
	s.audit(ctx, actor, ip, "scanner.ip_blocked", b.ID, map[string]any{
		"ip": b.Target(), "duration_minutes": in.DurationMinutes, "note": in.Note, "replaced": replaced,
	})
	return b, replaced, nil
}

// Unblock releases an active block; hosts.ErrNotFound for an unknown or released block. With dryRun it only
// returns the block. ip is the address of the requester (audit).
func (s *Service) Unblock(ctx context.Context, actor authz.Principal, ip, id string, dryRun bool) (Block, error) {
	return s.UnblockWith(ctx, actor, ip, id, dryRun, nil)
}

// UnblockWith is Unblock; after (nil = none) runs once the block is released, outside the scanner locks, and its
// result is added to the details of the audit entry scanner.ip_unblocked. It never runs on a dry run or an error. A
// fleet copy (reason fleet:*) is ErrFleetManaged while fleet copies are read-only here (SetFleetManaged), also on a
// dry run.
func (s *Service) UnblockWith(ctx context.Context, actor authz.Principal, ip, id string, dryRun bool, after func(Block) map[string]any) (Block, error) {
	if s.repo == nil {
		return Block{}, errors.New("scanner: no config store")
	}
	s.opMu.Lock()
	db := s.o.Store.DB
	b, err := s.repo.Get(ctx, db, id)
	if err == nil && !b.ReleasedAt.IsZero() {
		err = hosts.ErrNotFound
	}
	if err == nil && IsFleetReason(b.Reason) && s.isFleetManaged() {
		err = ErrFleetManaged
	}
	if err != nil || dryRun {
		s.opMu.Unlock()
		return b, err
	}
	now := s.now()
	by := cmp.Or(actor.Label, string(actor.Kind))
	if err := s.repo.Release(ctx, db, b.ID, now, by); err != nil {
		s.opMu.Unlock()
		return Block{}, err
	}
	b.ReleasedAt, b.ReleasedBy = fromMillis(now.UnixMilli()), by
	s.mu.Lock()
	if b.Net.IsValid() {
		if s.nets[b.Net].id == b.ID {
			delete(s.nets, b.Net)
		}
	} else {
		if s.active[b.IP].id == b.ID {
			delete(s.active, b.IP)
		}
		s.forgetLocked(b.IP)
	}
	s.mu.Unlock()
	if b.Net.IsValid() {
		s.pushNets(true)
	} else if err := removeFiles(s.o.BlockDir, b.IP); err != nil {
		s.logError("scanner: removing block files failed", err)
	}
	s.opMu.Unlock()
	s.changed()
	details := map[string]any{"ip": b.Target(), "reason": b.Reason}
	if after != nil {
		for k, v := range after(b) {
			details[k] = v
		}
	}
	s.audit(ctx, actor, ip, "scanner.ip_unblocked", b.ID, details)
	return b, nil
}

func (s *Service) audit(ctx context.Context, actor authz.Principal, ip, action, id string, details map[string]any) {
	s.record(ctx, actor, ip, action, "scanner_block", id, details)
}

// record writes one audit entry (nothing without an audit logger).
func (s *Service) record(ctx context.Context, actor authz.Principal, ip, action, objType, id string, details map[string]any) {
	if s.o.Audit == nil {
		return
	}
	if err := s.o.Audit.Record(context.WithoutCancel(ctx), actor, ip, action, objType, id, details); err != nil {
		s.log.Error("writing audit entry failed", "action", action, "error", err)
	}
}

// Forget drops the score of addr from the watch list (it starts at zero with its next hit); a block of addr that waits
// in the queue is dropped too. It reports false when addr is not tracked. With dryRun it only checks. ip is the address
// of the requester (audit scanner.suspect_forgotten).
func (s *Service) Forget(ctx context.Context, actor authz.Principal, ip string, addr netip.Addr, dryRun bool) (bool, error) {
	addr = addr.WithZone("").Unmap()
	if !addr.IsValid() {
		return false, &hosts.ValidationError{Field: "ip", Reason: "must be an IP address"}
	}
	s.mu.Lock()
	_, ok := s.tr.m[addr] // the watch list: the host sweep holds every visitor, so it does not make an address "tracked"
	if ok && !dryRun {
		s.forgetLocked(addr)
		delete(s.queued, addr)
	}
	s.mu.Unlock()
	if ok && !dryRun {
		s.record(ctx, actor, ip, "scanner.suspect_forgotten", "scanner_suspect", "", map[string]any{"ip": addr.String()})
	}
	return ok, nil
}

// Blockable reports whether a may be blocked: false for every address of the current never-block set (loopback,
// enabled proxy profile CIDRs, allow_cidrs, private ranges while never_block_private), the same check that makes
// Block return ErrNotBlockable. CrowdSec decisions use it too (P16b Ruling 25).
func (s *Service) Blockable(a netip.Addr) bool {
	return !s.cfg.Load().allow.contains(a)
}

// BlockableNet reports whether every address of p may be blocked (no address of the never-block set inside).
func (s *Service) BlockableNet(p netip.Prefix) bool {
	return !s.cfg.Load().allow.overlaps(p)
}

// ActiveCount returns the number of active blocks (addresses and ranges).
func (s *Service) ActiveCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.active) + len(s.nets)
}

// Covering returns the active blocks that cover ip (its address block and the range blocks that contain it), newest
// first, and whether ip is never blocked.
func (s *Service) Covering(ctx context.Context, ip netip.Addr) (list []Block, neverBlocked bool, err error) {
	if s.repo == nil {
		return nil, false, errors.New("scanner: no config store")
	}
	ip = ip.WithZone("").Unmap()
	var ids []string
	s.mu.Lock()
	if a, ok := s.active[ip]; ok {
		ids = append(ids, a.id)
	}
	for p, a := range s.nets {
		if p.Contains(ip) {
			ids = append(ids, a.id)
		}
	}
	s.mu.Unlock()
	list = []Block{}
	for _, id := range ids {
		b, err := s.repo.Get(ctx, s.o.Store.DB, id)
		if errors.Is(err, hosts.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, false, err
		}
		list = append(list, b)
	}
	slices.SortFunc(list, func(a, b Block) int { return b.CreatedAt.Compare(a.CreatedAt) })
	return list, s.cfg.Load().allow.contains(ip), nil
}

// Watched returns the addresses on the watch list now: every tracked address with a scored request (a pattern or
// rule hit, or a 404 while not_found_threshold is on) in the window.
func (s *Service) Watched() []netip.Addr {
	now := s.now()
	window := time.Duration(clampWindow(s.cfg.Load().eff.WindowMinutes)) * time.Minute
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]netip.Addr, 0, len(s.tr.m))
	for ip, x := range s.tr.m {
		if now.Sub(x.last) < window {
			out = append(out, ip)
		}
	}
	return out
}

// Suspects returns the number of addresses on the watch list now (Watched).
func (s *Service) Suspects() int { return len(s.Watched()) }

// BlocksIn returns the blocks created in [from, to), newest first, at most limit; more reports that more exist.
func (s *Service) BlocksIn(ctx context.Context, from, to time.Time, limit int) ([]Block, bool, error) {
	if s.repo == nil {
		return nil, false, errors.New("scanner: no config store")
	}
	return s.repo.In(ctx, s.o.Store.DB, from, to, limit)
}

// BlocksFor returns every block of the address a and every range block that contains it, released and expired ones
// too, newest first.
func (s *Service) BlocksFor(ctx context.Context, a netip.Addr) ([]Block, error) {
	if s.repo == nil {
		return nil, errors.New("scanner: no config store")
	}
	return s.repo.For(ctx, s.o.Store.DB, a)
}

// wasBlockedFor is how far back CheckBlocks reports ended blocks.
const wasBlockedFor = 30 * 24 * time.Hour

// AddrBlocks are the blocks of one address for CheckBlocks: Active cover it now (its own block and range blocks),
// Ended are its own blocks (never ranges, Ruling R42) that ended in the last 30 days, newest first.
type AddrBlocks struct {
	Active, Ended []Block
}

// CheckBlocks returns the blocks of every address of addrs (canonical form, zone dropped, IPv4-mapped unmapped):
// one database lookup for the active ones and one for the ended ones.
func (s *Service) CheckBlocks(ctx context.Context, addrs []netip.Addr) (map[netip.Addr]AddrBlocks, error) {
	if s.repo == nil {
		return nil, errors.New("scanner: no config store")
	}
	now := s.now()
	owners := map[string][]netip.Addr{} // block ID → the checked addresses it covers
	targets := make([]string, 0, len(addrs))
	out := make(map[netip.Addr]AddrBlocks, len(addrs))
	s.mu.Lock()
	for _, a := range addrs {
		a = a.WithZone("").Unmap()
		if _, dup := out[a]; dup {
			continue
		}
		out[a] = AddrBlocks{}
		targets = append(targets, a.String())
		if x, ok := s.active[a]; ok {
			owners[x.id] = append(owners[x.id], a)
		}
		for p, x := range s.nets {
			if p.Contains(a) {
				owners[x.id] = append(owners[x.id], a)
			}
		}
	}
	s.mu.Unlock()
	ids := make([]string, 0, len(owners))
	for id := range owners {
		ids = append(ids, id)
	}
	active, err := s.repo.GetMany(ctx, s.o.Store.DB, ids)
	if err != nil {
		return nil, err
	}
	for _, b := range active {
		if !b.Active(now) {
			continue
		}
		for _, a := range owners[b.ID] {
			e := out[a]
			e.Active = append(e.Active, b)
			out[a] = e
		}
	}
	ended, err := s.repo.EndedSince(ctx, s.o.Store.DB, targets, now.Add(-wasBlockedFor), now)
	if err != nil {
		return nil, err
	}
	for _, b := range ended {
		if b.Net.IsValid() {
			continue
		}
		if e, ok := out[b.IP]; ok {
			e.Ended = append(e.Ended, b)
			out[b.IP] = e
		}
	}
	for a, e := range out {
		slices.SortFunc(e.Active, func(x, y Block) int { return y.CreatedAt.Compare(x.CreatedAt) })
		out[a] = e
	}
	return out, nil
}
