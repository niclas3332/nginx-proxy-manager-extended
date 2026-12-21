package analytics

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	minuteInterval    = time.Minute
	hourlyInterval    = time.Hour
	geoInterval       = 24 * time.Hour
	startupRotateTO   = 10 * time.Second
	liveStreams       = 8   // concurrent live streams
	liveStreamsPerKey = 3   // concurrent live streams of one user or token
	liveBuffer        = 256 // rows buffered per live stream
	// fixDelay is the wait between a proxy profile change and the correction of stored requests: nginx reloads after
	// the change, and its old workers still log the requests they started (worker_shutdown_timeout 30 s).
	fixDelay = time.Minute
)

// Options configure a Service.
type Options struct {
	DB         *DB          // nil: storage off, only metrics are counted
	Config     *store.Store // config database: settings
	Audit      *audit.Logger
	Metrics    *metrics.Metrics
	GeoIP      *GeoIP
	GeoUpdater *GeoUpdater // nil: no downloads
	GeoDir     string
	Now        func() time.Time
	Log        *slog.Logger
}

// Service owns the analytics pipeline, the writer and the periodic jobs.
type Service struct {
	o     Options
	log   *slog.Logger
	now   func() time.Time
	m     *metrics.Metrics
	w     *Writer // nil when storage is off
	salts *Salts
	jobs  *Jobs
	p     *Pipeline
	live  *Live      // nil when storage is off
	cs    *CSHistory // nil when storage is off

	settings atomic.Pointer[Settings]
	// invalid: the stored settings did not parse or validate; until
	// UpdateSettings saves valid ones no row is stored (the pipeline sees
	// every host at level off) and the jobs that act on the settings wait.
	invalid atomic.Bool
	hosts   atomic.Pointer[Snapshot] // nil until the first SetHosts
	caps    *wildcardCap             // shared by all host snapshots
	kick    chan struct{}
	ready   chan struct{}
	mu      sync.Mutex // serializes UpdateSettings
	hostsMu sync.Mutex // serializes handing hosts to the pipeline with clearing invalid

	fixMu    sync.Mutex
	fixRules TrustRules    // what the proxy profiles trust now
	fixPrint string        // fingerprint of fixRules
	fixKick  chan struct{} // capacity 1: a change while a correction runs starts one more run afterwards

	own ownSources // what the own set of the pipeline is built of (SetOwnSources, RefreshOwn)
	// ownKick (capacity 1) starts the relabel of stored requests (Jobs.RelabelOwn) ownWait after the own set changed.
	ownKick chan struct{}
	ownWait time.Duration
}

// pipelineHosts returns the snapshot the pipeline gets: snap, or while the
// settings are invalid a copy with every host at level off, so no row is
// stored (metrics still count).
func (s *Service) pipelineHosts(snap *Snapshot) *Snapshot {
	if snap == nil || !s.invalid.Load() {
		return snap
	}
	off := &Snapshot{Hosts: make(map[string]HostInfo, len(snap.Hosts)), caps: snap.caps}
	for id, h := range snap.Hosts {
		h.Privacy = "off"
		off.Hosts[id] = h
	}
	return off
}

// NewService loads the settings and the GeoIP files in GeoDir and builds the
// pipeline. Start Run, wait for Ready, then start Pipeline().Serve. Stored
// settings that do not parse or validate are logged; the service then uses
// the defaults with the global level off until an admin saves valid settings.
func NewService(ctx context.Context, o Options) (*Service, error) {
	s := &Service{o: o, log: o.Log, now: o.Now, m: o.Metrics, caps: newWildcardCap(), kick: make(chan struct{}, 1), ready: make(chan struct{}),
		fixKick: make(chan struct{}, 1), ownKick: make(chan struct{}, 1), ownWait: ownDelay}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.m == nil {
		s.m = metrics.New()
	}
	settings := DefaultSettings()
	if o.Config != nil {
		var err error
		if settings, err = LoadSettings(ctx, o.Config); err != nil {
			if !errors.Is(err, ErrInvalidSettings) {
				return nil, err
			}
			s.log.Error("analytics: stored settings are invalid; no requests are stored until the analytics settings are saved again", "error", err)
			settings = DefaultSettings()
			settings.Privacy = "off"
			s.invalid.Store(true)
		}
	}
	s.settings.Store(&settings)
	if o.GeoIP != nil && o.GeoDir != "" {
		if err := o.GeoIP.Load(o.GeoDir); err != nil {
			s.log.Error("analytics: load GeoIP databases", "error", err)
		}
	}
	if o.DB != nil {
		s.w = NewWriter(o.DB, s.m, s.log)
		s.salts = NewSalts(s.w, s.now)
		s.jobs = NewJobs(o.DB, s.w, s.now, s.Settings, s.log)
		s.cs = NewCSHistory(o.DB, s.w, o.GeoIP, s.now, s.log)
	} else {
		close(s.ready)
	}
	s.p = NewPipeline(s.w, o.GeoIP, s.m, s.salts, s.now, s.log)
	s.p.SetSettings(settings)
	s.RefreshOwn() // the CIDRs of the own list until SetOwnSources adds the rest
	if s.jobs != nil {
		s.jobs.own = s.p.Own
	}
	if s.w != nil {
		s.live = NewLive(liveStreams, liveStreamsPerKey, liveBuffer)
		s.p.SetLive(s.live)
	}
	return s, nil
}

// Settings returns the current global settings.
func (s *Service) Settings() Settings { return *s.settings.Load() }

// SettingsInvalid reports whether the stored settings did not parse or
// validate at start and no valid settings were saved since.
func (s *Service) SettingsInvalid() bool { return s.invalid.Load() }

// UpdateSettings validates and stores in, records the audit entry
// analytics_settings.updated and applies the settings at once. Validation
// errors are *hosts.ValidationError. With dryRun it only validates and returns
// in: nothing is saved, audited or applied.
func (s *Service) UpdateSettings(ctx context.Context, actor authz.Principal, ip string, in Settings, dryRun bool) (Settings, error) {
	if err := in.Validate(); err != nil {
		return Settings{}, err
	}
	in.OwnExtra, _ = NormalizeOwnExtra(in.OwnExtra) // valid: checked by Validate
	if dryRun {
		return in, nil
	}
	if s.o.Config == nil {
		return Settings{}, fmt.Errorf("analytics: no config store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	before := s.Settings()
	if err := SaveSettings(ctx, s.o.Config, in); err != nil {
		return Settings{}, err
	}
	s.settings.Store(&in)
	s.p.SetSettings(in)
	s.RefreshOwn()
	if s.invalid.Load() {
		s.hostsMu.Lock()
		s.invalid.Store(false)
		if snap := s.hosts.Load(); snap != nil {
			s.p.SetHosts(snap)
		}
		s.hostsMu.Unlock()
	}
	if s.o.Audit != nil {
		if err := s.o.Audit.Record(context.WithoutCancel(ctx), actor, ip, "analytics_settings.updated", "analytics_settings", "",
			map[string]any{"before": before, "after": in}); err != nil {
			s.log.Error("writing audit entry failed", "action", "analytics_settings.updated", "error", err)
		}
	}
	s.Kick()
	return in, nil
}

// SetHosts hands the new host state to the pipeline and the metrics and
// wakes the anonymize job. When the proxy addresses the hosts trust changed
// (and on the first call), it queues the correction of stored requests from
// those proxies (Jobs.FixForwarded). It does not block: it is the proxy's
// onApplied hook.
func (s *Service) SetHosts(st hosts.State) {
	rules := TrustRulesFromState(st)
	fp := rules.fingerprint()
	s.fixMu.Lock()
	changed := fp != s.fixPrint
	s.fixPrint, s.fixRules = fp, rules
	s.fixMu.Unlock()
	if changed && len(rules) > 0 {
		select {
		case s.fixKick <- struct{}{}:
		default:
		}
	}
	snap := SnapshotFromState(st)
	snap.caps = s.caps
	s.hostsMu.Lock()
	s.hosts.Store(snap)
	s.p.SetHosts(s.pipelineHosts(snap))
	s.hostsMu.Unlock()
	names := make(map[string]string, len(snap.Hosts))
	for id, h := range snap.Hosts {
		names[id] = h.Name
	}
	s.m.SetHosts(names)
	s.Kick()
}

// Query returns the query API on the reader pool, or nil when storage is off.
func (s *Service) Query() *Query {
	if s.o.DB == nil {
		return nil
	}
	return NewQuery(s.o.DB, s.now, s.Settings)
}

// History returns the dependencies of a history import, or nil when storage
// is off. Call it once per import job: its snapshots share their own wildcard
// domain limit, separate from the live pipeline's.
func (s *Service) History() *HistoryDeps {
	if s.w == nil {
		return nil
	}
	caps := newWildcardCap()
	db := s.o.DB
	return &HistoryDeps{
		Writer: s.w,
		Jobs:   s.jobs,
		Snapshot: func() *Snapshot {
			snap := &Snapshot{caps: caps}
			s.hostsMu.Lock()
			if p := s.pipelineHosts(s.hosts.Load()); p != nil {
				snap.Hosts = p.Hosts
			}
			s.hostsMu.Unlock()
			return snap
		},
		Settings: s.Settings,
		Own:      s.p.Own,
		Geo:      s.o.GeoIP,
		Reader:   db.R,
		KV: func(ctx context.Context, key string) (string, bool, error) {
			var v string
			err := db.R.QueryRowContext(ctx, db.Rebind("SELECT value FROM an_kv WHERE key = ?"), key).Scan(&v)
			if errors.Is(err, sql.ErrNoRows) {
				return "", false, nil
			}
			if err != nil {
				return "", false, fmt.Errorf("read %s: %w", key, err)
			}
			return v, true, nil
		},
		SetKV: func(ctx context.Context, key, value string) error {
			return s.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error { return setKV(ctx, db, tx, key, value) })
		},
	}
}

// CSHistory returns the CrowdSec decision history, or nil when storage is off (Ruling R7: stored only while analytics
// storage runs, at every privacy level).
func (s *Service) CSHistory() *CSHistory { return s.cs }

// Writer returns the writer of the analytics database, or nil when storage is off.
func (s *Service) Writer() *Writer { return s.w }

// QueueFill returns the number of rows waiting for the writer and the capacity of its queue (0, 0 when storage is
// off).
func (s *Service) QueueFill() (n, capacity int) {
	if s.w == nil {
		return 0, 0
	}
	return len(s.w.rows), cap(s.w.rows)
}

// Live returns the live request stream hub, or nil when storage is off.
func (s *Service) Live() *Live { return s.live }

// Pipeline returns the pipeline that handles access log datagrams.
func (s *Service) Pipeline() *Pipeline { return s.p }

// Ready is closed once Run has prepared today's visitor salt (at once when
// storage is off). Start Pipeline().Serve after it, so the first rows of the
// day do not create the salt on the socket reader.
func (s *Service) Ready() <-chan struct{} { return s.ready }

// Kick runs the anonymize, retention and prune jobs soon. It never blocks.
func (s *Service) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// Run runs the writer and the jobs until ctx ends: every minute Rollup,
// CloseDays and Salts.Rotate; every hour and on Kick Anonymize (once the
// first hosts are set), Retention and Prune; every day the GeoIP download.
// It prepares today's salt before Ready is closed. When ctx ends, the job
// loops stop first, then the writer stores the queued rows; stop
// Pipeline().Serve before cancelling ctx. Without storage it returns at once.
func (s *Service) Run(ctx context.Context) {
	if s.w == nil {
		return
	}
	wctx, wcancel := context.WithCancel(context.WithoutCancel(ctx))
	wdone := make(chan struct{})
	go func() { s.w.Run(wctx); close(wdone) }()
	defer func() { wcancel(); <-wdone }()

	rctx, cancel := context.WithTimeout(ctx, startupRotateTO)
	if err := s.salts.Rotate(rctx); err != nil && ctx.Err() == nil {
		s.log.Error("analytics: prepare visitor salt", "error", err)
	}
	cancel()
	close(s.ready)

	var wg sync.WaitGroup
	wg.Go(func() { s.every(ctx, minuteInterval, nil, s.minuteJobs) })
	wg.Go(func() { s.every(ctx, hourlyInterval, s.kick, s.hourlyJobs) })
	wg.Go(func() { s.fixLoop(ctx) })
	wg.Go(func() { s.ownLoop(ctx) })
	wg.Go(func() { s.cs.Run(ctx) }) // its last changes and counters are stored before the writer stops
	if s.o.GeoUpdater != nil {
		wg.Go(func() { s.every(ctx, geoInterval, nil, s.geoJobs) })
	}
	wg.Wait()
}

// every runs fn at once and then on every tick or kick until ctx ends.
func (s *Service) every(ctx context.Context, d time.Duration, kick <-chan struct{}, fn func(context.Context)) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		fn(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-kick:
		}
	}
}

func (s *Service) logJob(ctx context.Context, job string, err error) {
	if err != nil && ctx.Err() == nil {
		s.log.Error("analytics: "+job+" failed", "error", err)
	}
}

func (s *Service) minuteJobs(ctx context.Context) {
	s.logJob(ctx, "rollup", s.jobs.Rollup(ctx))
	s.logJob(ctx, "close days", s.jobs.CloseDays(ctx))
	s.logJob(ctx, "salt rotation", s.salts.Rotate(ctx))
}

func (s *Service) hourlyJobs(ctx context.Context) {
	if s.invalid.Load() {
		// The settings in effect are not the admin's: neither apply their
		// level to stored rows nor delete rows by their retention. Only the
		// IPs whose truncation is already due are truncated.
		s.logJob(ctx, "anonymize", s.jobs.TruncateDue(ctx))
		s.logJob(ctx, "prune", s.jobs.Prune(ctx))
		return
	}
	// Before the first SetHosts every host would follow the global level,
	// which could truncate IPs of hosts with a looser level.
	if snap := s.hosts.Load(); snap != nil {
		s.logJob(ctx, "anonymize", s.jobs.Anonymize(ctx, snap))
	} else {
		s.logJob(ctx, "anonymize", s.jobs.TruncateDue(ctx))
	}
	s.logJob(ctx, "retention", s.jobs.Retention(ctx))
	s.logJob(ctx, "prune", s.jobs.Prune(ctx))
}

// fixLoop corrects stored requests from proxies that a proxy profile trusts now, fixDelay after each change, one run
// at a time.
func (s *Service) fixLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.fixKick:
		}
		t := time.NewTimer(fixDelay)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		select { // a change during the wait is covered by this run
		case <-s.fixKick:
		default:
		}
		s.fixMu.Lock()
		rules := s.fixRules
		s.fixMu.Unlock()
		var lookup func(netip.Addr) Geo
		if s.o.GeoIP != nil {
			lookup = s.o.GeoIP.Lookup
		}
		res, err := s.jobs.FixForwarded(ctx, rules, lookup)
		s.logJob(ctx, "correct requests from trusted proxies", err)
		if res.Rows > 0 {
			s.log.Info("analytics: corrected stored requests from proxies a proxy profile trusts now", "rows", res.Rows, "days_closed_again", res.Days)
		}
	}
}

// ownLoop relabels the stored requests after the own set changed (Jobs.RelabelOwn), ownWait after each change, one
// run at a time. The first run after a start only compares the set with the one stored at the last run.
func (s *Service) ownLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.ownKick:
		}
		t := time.NewTimer(s.ownWait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		select { // a change during the wait is covered by this run
		case <-s.ownKick:
		default:
		}
		res, err := s.jobs.RelabelOwn(ctx, s.p.Own())
		s.logJob(ctx, "relabel own traffic", err)
		if res.Rows > 0 {
			s.log.Info("analytics: relabeled stored requests after the own addresses changed", "rows", res.Rows, "days_closed_again", res.Days)
		}
	}
}

func (s *Service) geoJobs(ctx context.Context) {
	changed, err := s.o.GeoUpdater.Update(ctx)
	s.logJob(ctx, "GeoIP update", err)
	if changed && s.o.GeoIP != nil {
		if err := s.o.GeoIP.Load(s.o.GeoDir); err != nil {
			s.log.Error("analytics: load GeoIP databases", "error", err)
		}
	}
}
