package uptime

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	checkLimit    = 10 // manual checks per minute and instance
	checkWindow   = time.Minute
	pruneEvery    = time.Hour
	keepRollups   = 400 * 24 * time.Hour // hourly rows and closed incidents
	maxResultDays = 90
	retryAfterErr = 30 * time.Second // next try of a failed reconcile or monitor load
)

var (
	ErrRateLimited      = errors.New("too many manual checks, wait a minute")
	ErrOutsideRetention = errors.New("range is older than the raw results")
)

type Options struct {
	Store   *store.Store
	Box     *secretbox.Box // seals header values and basic auth passwords; nil: monitors with secrets are refused
	Audit   *audit.Logger
	Events  events.Publisher                               // nil = events.Nop{}
	Metrics *metrics.Metrics                               // nil in tests
	Hosts   func(ctx context.Context) (hosts.State, error) // repo.LoadState on s.DB, for the start-up reconcile
	Traffic TrafficSource                                  // traffic checks; nil = analytics storage off
	Version string
	Now     func() time.Time
	Log     *slog.Logger
}

// MonitorFilter selects monitors; empty fields match all.
type MonitorFilter struct{ HostID, Type, State string }

// MonitorView is a monitor with its current state (from the scheduler), uptime and recent history.
type MonitorView struct {
	Monitor
	Paused        string              // "" | "paused" | "host_disabled"
	IncidentID    string              // open incident
	Uptime        map[string]*float64 // keys 24h, 7d, 30d; nil without checks
	Last24        [24]Bucket
	PassiveWindow *Window // passive monitors: the current window
	// Locations is the state per location of a monitor whose Check from is not local (memory only; nil otherwise).
	Locations []LocationView
}

type Overview struct {
	Up, Down, Pending, Unknown, Paused, OpenIncidents int
	DownMonitors                                      []MonitorView
}

// IncidentView is an incident with the name of its monitor.
type IncidentView struct {
	Incident
	MonitorName string
}

// Service owns the uptime monitors: CRUD, the default checks of the hosts, the scheduler, the writer and the
// status pages. s.mu serialises CRUD and reconcile; audit entries are written after the commit.
type Service struct {
	st      *store.Store
	repo    *Repo
	audit   *audit.Logger
	hosts   func(ctx context.Context) (hosts.State, error)
	now     func() time.Time
	log     *slog.Logger
	tracker *Tracker
	w       *writer
	sched   *scheduler
	remote  *RemoteRunner // probes for the fleet controller (managed instance)

	mu sync.Mutex

	hostsMu      sync.Mutex
	pendingHosts *hosts.State
	reloadHosts  bool // a reconcile with the hosts of Options.Hosts failed: load them again
	hostsSignal  chan struct{}
	retryDelay   time.Duration // retryAfterErr; tests shorten it

	checkMu sync.Mutex
	checks  []time.Time // times of the manual checks of the last minute

	onCheckNow atomic.Pointer[func(monitorID string)]
	extras     atomic.Pointer[PageExtras] // remote status page entries (fleet); nil = none

	icmpOnce   sync.Once
	icmpOK     bool
	icmpDetail string
}

func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Events == nil {
		o.Events = events.Nop{}
	}
	repo := NewRepo(o.Store, o.Now)
	repo.box = o.Box
	tracker := NewTracker(o.Now)
	w := newWriter(o.Store, repo, o.Events, o.Metrics, o.Log)
	p := &Prober{Version: o.Version, Now: o.Now, Passive: tracker, Traffic: o.Traffic}
	return &Service{
		st: o.Store, repo: repo, audit: o.Audit, hosts: o.Hosts, now: o.Now, log: o.Log,
		tracker: tracker, w: w, sched: newScheduler(p, w, o.Metrics, o.Now, o.Log),
		remote:      newRemoteRunner(p.Check, o.Now, o.Log),
		hostsSignal: make(chan struct{}, 1), retryDelay: retryAfterErr,
	}
}

// QueueFill returns the number of records waiting for the writer and the capacity of its queue.
func (s *Service) QueueFill() (n, capacity int) { return len(s.w.in), cap(s.w.in) }

// SetOnChange sets fn, called (without a lock of the service) after the writer stored an incident that opened or
// closed or a monitor that was paused or resumed. fn must not block. nil removes it.
func (s *Service) SetOnChange(fn func()) {
	if fn == nil {
		s.w.onChange.Store(nil)
		return
	}
	s.w.onChange.Store(&fn)
}

// Run loads the monitors, starts the writer, reconciles the default checks with the stored hosts and runs the
// scheduler, the reconciler and the hourly prune until ctx ends. A failed load or reconcile is tried again every
// 30 s. It returns after the writer stored the queued records (Ruling 21).
func (s *Service) Run(ctx context.Context) {
	var wg sync.WaitGroup
	s.sched.refreshLocations() // the locations are known before the monitors are loaded
	if err := s.sched.load(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("loading the uptime monitors failed, trying again in 30 s", "error", err)
		wg.Go(func() { s.loadLoop(ctx) })
	}
	wctx, wcancel := context.WithCancel(context.WithoutCancel(ctx))
	var writer sync.WaitGroup
	writer.Go(func() { s.w.run(wctx) })
	if err := s.ReconcileNow(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("updating the default uptime checks failed, trying again in 30 s", "error", err)
		s.hostsMu.Lock()
		s.reloadHosts = true
		s.hostsMu.Unlock()
	}
	wg.Go(func() { s.sched.run(ctx) })
	wg.Go(func() { s.reconcileLoop(ctx) })
	wg.Go(func() { s.pruneLoop(ctx) })
	wg.Go(func() { s.remote.Run(ctx) })
	wg.Wait()
	wcancel()
	writer.Wait()
}

// loadLoop tries the failed start-up load of the monitors again every 30 s until it works. Until then only the
// monitors that reconcile or the API add are checked.
func (s *Service) loadLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.retryDelay):
		}
		err := s.sched.load(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			s.log.Error("loading the uptime monitors failed, trying again in 30 s", "error", err)
		default:
			s.log.Info("uptime monitors loaded")
			return
		}
	}
}

// reconcileLoop reconciles the newest host state of the hook. A failed reconcile is tried again after 30 s, with
// the newest state at that time: the failed one unless a newer one arrived meanwhile.
func (s *Service) reconcileLoop(ctx context.Context) {
	var retry <-chan time.Time
	s.hostsMu.Lock()
	if s.reloadHosts { // the start-up reconcile failed
		retry = time.After(s.retryDelay)
	}
	s.hostsMu.Unlock()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.hostsSignal:
		case <-retry:
		}
		s.hostsMu.Lock()
		st, reload := s.pendingHosts, s.reloadHosts
		s.pendingHosts, s.reloadHosts = nil, false
		s.hostsMu.Unlock()
		var err error
		switch {
		case st != nil: // the hook state is at least as new as the stored hosts
			err = s.reconcile(ctx, *st)
		case reload:
			err = s.ReconcileNow(ctx)
		default:
			continue
		}
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			retry = nil
			continue
		}
		s.log.Error("updating the default uptime checks failed, trying again in 30 s", "error", err)
		s.hostsMu.Lock()
		if s.pendingHosts == nil && !s.reloadHosts {
			s.pendingHosts, s.reloadHosts = st, st == nil
		}
		s.hostsMu.Unlock()
		retry = time.After(s.retryDelay)
	}
}

func (s *Service) pruneLoop(ctx context.Context) {
	t := time.NewTicker(pruneEvery)
	defer t.Stop()
	for {
		s.prune(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Service) prune(ctx context.Context) {
	set, err := s.repo.LoadSettings(ctx)
	if err != nil {
		s.log.Warn("uptime settings are unreadable: old results are kept", "error", err)
		return
	}
	now := s.now()
	n, err := s.repo.Prune(ctx, now.Add(-time.Duration(set.ResultsDays)*24*time.Hour), now.Add(-keepRollups))
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("deleting old uptime results failed", "error", err)
		}
		return
	}
	if n > 0 {
		s.log.Debug("old uptime results deleted", "rows", n)
	}
}

func hostIDs(st hosts.State) map[string]bool {
	ids := make(map[string]bool, len(st.Hosts))
	for _, h := range st.Hosts {
		ids[h.ID] = true
	}
	return ids
}

// SetHosts is the proxy hook (called under the proxy mutex): it stores the state and signals the reconciler, which
// also passes the host IDs to the tracker. It never blocks and never touches the database.
func (s *Service) SetHosts(st hosts.State) {
	s.hostsMu.Lock()
	s.pendingHosts = &st
	s.hostsMu.Unlock()
	select {
	case s.hostsSignal <- struct{}{}:
	default:
	}
}

// ReconcileNow reconciles the default checks with the hosts from Options.Hosts (nothing without it). The hosts are
// loaded under s.mu, so a reconcile of an older hook state can never run after it.
func (s *Service) ReconcileNow(ctx context.Context) error {
	if s.hosts == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.hosts(ctx)
	if err != nil {
		return err
	}
	return s.reconcileLocked(ctx, st)
}

// Tracker is the upstream observer of the analytics pipeline (passive checks).
func (s *Service) Tracker() *Tracker { return s.tracker }

// ICMP reports whether ping checks can run (probed once).
func (s *Service) ICMP() (bool, string) {
	s.icmpOnce.Do(func() { s.icmpOK, s.icmpDetail = ICMPAvailable() })
	return s.icmpOK, s.icmpDetail
}

// MetricsStates is the scheduler snapshot for metrics.RegisterUptime.
func (s *Service) MetricsStates() []metrics.UptimeState {
	list := s.sched.snapshot()
	out := make([]metrics.UptimeState, len(list))
	for i, m := range list {
		out[i] = metrics.UptimeState{ID: m.ID, Name: m.Name, Type: string(m.Type), State: string(m.State), LastMS: m.LastMS}
	}
	return out
}

// write runs fn in a transaction and commits unless dryRun. With SQLite (one connection) fn must only use tx,
// never s.st.DB or the audit logger.
func (s *Service) write(ctx context.Context, dryRun bool, fn func(tx *sql.Tx) error) error {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	if err := fn(tx); err != nil {
		return err
	}
	if dryRun {
		return nil
	}
	return tx.Commit()
}

// auditLog writes the audit entry after the commit. A failure is only logged.
func (s *Service) auditLog(ctx context.Context, a proxy.Actor, action, kind, id string, details map[string]any) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Record(context.WithoutCancel(ctx), a.Principal, a.IP, action, kind, id, details); err != nil {
		s.log.Error("writing audit entry failed", "action", action, "target", id, "error", err)
	}
}

func (s *Service) hostState(ctx context.Context) (hosts.State, error) {
	if s.hosts == nil {
		return hosts.State{}, nil
	}
	return s.hosts(ctx)
}

func findHost(st hosts.State, id string) (hosts.Host, bool) {
	for _, h := range st.Hosts {
		if h.ID == id {
			return h, true
		}
	}
	return hosts.Host{}, false
}

// clone copies m with its own config block.
func (m Monitor) clone() Monitor {
	c := m
	switch {
	case m.HTTP != nil:
		v := *m.HTTP
		v.Headers = slices.Clone(v.Headers)
		c.HTTP = &v
	case m.TCP != nil:
		v := *m.TCP
		c.TCP = &v
	case m.Ping != nil:
		v := *m.Ping
		c.Ping = &v
	case m.Cert != nil:
		v := *m.Cert
		c.Cert = &v
	case m.Passive != nil:
		v := *m.Passive
		c.Passive = &v
	case m.Traffic != nil:
		v := *m.Traffic
		c.Traffic = &v
	}
	c.CheckFrom.Instances = slices.Clone(m.CheckFrom.Instances)
	return c
}

// monitorDetails is the audit form of a monitor: the definition without the state columns.
func monitorDetails(m Monitor) map[string]any {
	d := map[string]any{
		"id": m.ID, "name": m.Name, "type": string(m.Type), "enabled": m.Enabled, "host_id": m.HostID, "managed": m.Managed,
		"interval_seconds": int(m.Interval / time.Second), "timeout_seconds": int(m.Timeout / time.Second),
		"failure_threshold": m.FailureThreshold, "severity": string(m.Severity),
	}
	if m.CheckFrom.Multi() {
		d["check_from"], d["down_rule"] = m.CheckFrom, m.DownRule
	}
	switch {
	case m.HTTP != nil:
		d["http"] = m.HTTP.redacted() // header names only for secret headers, never a password
	case m.TCP != nil:
		d["tcp"] = *m.TCP
	case m.Ping != nil:
		d["ping"] = *m.Ping
	case m.Cert != nil:
		d["cert"] = *m.Cert
	case m.Passive != nil:
		d["passive"] = *m.Passive
	case m.Traffic != nil:
		d["traffic"] = *m.Traffic
	}
	return d
}

func pageDetails(p StatusPage) map[string]any {
	ms := make([]map[string]string, len(p.Monitors))
	for i, m := range p.Monitors {
		ms[i] = map[string]string{"monitor_id": m.MonitorID, "label": m.Label}
		if m.Remote() {
			ms[i]["instance"], ms[i]["instance_name"], ms[i]["monitor_name"] = m.Instance, m.InstanceName, m.MonitorName
		}
	}
	return map[string]any{
		"id": p.ID, "name": p.Name, "host_id": p.HostID, "title": p.Title, "description": p.Description,
		"history_days": p.HistoryDays, "hide_paused": p.HidePaused, "monitors": ms,
	}
}

// ---- monitor views ----

type liveState struct {
	m            Monitor
	incidentID   string
	hostDisabled bool
	locations    []LocationView
}

// live returns the in-memory state of every monitor the scheduler knows.
func (s *Service) live() map[string]liveState {
	s.sched.mu.Lock()
	defer s.sched.mu.Unlock()
	out := make(map[string]liveState, len(s.sched.states))
	for id, e := range s.sched.states {
		l := liveState{m: e.m, incidentID: e.st.IncidentID, hostDisabled: e.hostDisabled}
		if e.multi() {
			l.locations = s.sched.locationViews(e)
		}
		out[id] = l
	}
	return out
}

// overlay builds the views of list with the state from the scheduler; monitors it does not know (yet) keep the
// stored state and get their open incident from the database.
func (s *Service) overlay(ctx context.Context, list []Monitor) ([]MonitorView, error) {
	live := s.live()
	var open map[string]string
	out := make([]MonitorView, len(list))
	for i, m := range list {
		v := MonitorView{Monitor: m}
		if l, ok := live[m.ID]; ok {
			v.State, v.StateSince, v.Failures = l.m.State, l.m.StateSince, l.m.Failures
			v.LastCheckAt, v.LastMS, v.LastError, v.CertNotAfter = l.m.LastCheckAt, l.m.LastMS, l.m.LastError, l.m.CertNotAfter
			v.IncidentID = l.incidentID
			if m.CheckFrom.Multi() && l.m.CheckFrom.Multi() {
				v.Locations = l.locations
			}
			if l.hostDisabled {
				v.Paused = "host_disabled"
			}
		} else {
			if open == nil {
				incs, err := s.repo.OpenIncidents(ctx, s.st.DB)
				if err != nil {
					return nil, err
				}
				open = map[string]string{}
				for _, inc := range incs {
					if _, ok := open[inc.MonitorID]; !ok {
						open[inc.MonitorID] = inc.ID
					}
				}
			}
			v.IncidentID = open[m.ID]
		}
		if !m.Enabled {
			v.Paused = "paused"
		}
		out[i] = v
	}
	return out, nil
}

// enrich adds uptime, the last 24 hours and the passive window (one query per value, not per monitor).
func (s *Service) enrich(ctx context.Context, views []MonitorView) ([]MonitorView, error) {
	if len(views) == 0 {
		return views, nil
	}
	ids := make([]string, len(views))
	for i, v := range views {
		ids[i] = v.ID
	}
	now := s.now()
	db := s.st.DB
	windows := []struct {
		key string
		d   time.Duration
	}{{"24h", 24 * time.Hour}, {"7d", 7 * 24 * time.Hour}, {"30d", 30 * 24 * time.Hour}}
	uptime := make([]map[string]float64, len(windows))
	for i, w := range windows {
		u, err := s.repo.Uptime(ctx, db, ids, now.Add(-w.d))
		if err != nil {
			return nil, err
		}
		uptime[i] = u
	}
	last, err := s.repo.Last24(ctx, db, ids, now)
	if err != nil {
		return nil, err
	}
	for i := range views {
		v := &views[i]
		v.Uptime = map[string]*float64{}
		for j, w := range windows {
			if u, ok := uptime[j][v.ID]; ok {
				v.Uptime[w.key] = &u
			} else {
				v.Uptime[w.key] = nil
			}
		}
		v.Last24 = last[v.ID]
		if v.Type == TypePassive && v.Passive != nil {
			w := s.tracker.Window(v.HostID, v.Passive.WindowMinutes)
			v.PassiveWindow = &w
		}
	}
	return views, nil
}

func (s *Service) view(ctx context.Context, m Monitor) (MonitorView, error) {
	vs, err := s.overlay(ctx, []Monitor{m})
	if err != nil {
		return MonitorView{}, err
	}
	if vs, err = s.enrich(ctx, vs); err != nil {
		return MonitorView{}, err
	}
	return vs[0], nil
}

func (s *Service) ListMonitors(ctx context.Context, f MonitorFilter) ([]MonitorView, error) {
	list, err := s.repo.ListMonitors(ctx, s.st.DB)
	if err != nil {
		return nil, err
	}
	views, err := s.overlay(ctx, list)
	if err != nil {
		return nil, err
	}
	views = slices.DeleteFunc(views, func(v MonitorView) bool {
		return (f.HostID != "" && v.HostID != f.HostID) || (f.Type != "" && string(v.Type) != f.Type) || (f.State != "" && string(v.State) != f.State)
	})
	return s.enrich(ctx, views)
}

func (s *Service) GetMonitor(ctx context.Context, id string) (MonitorView, error) {
	m, err := s.repo.GetMonitor(ctx, s.st.DB, id)
	if err != nil {
		return MonitorView{}, err
	}
	return s.view(ctx, m)
}

// Overview counts the monitors in ids (nil = all) per state and lists the down ones.
func (s *Service) Overview(ctx context.Context, ids []string) (Overview, error) {
	list, err := s.repo.ListMonitors(ctx, s.st.DB)
	if err != nil {
		return Overview{}, err
	}
	if ids != nil {
		visible := make(map[string]bool, len(ids))
		for _, id := range ids {
			visible[id] = true
		}
		list = slices.DeleteFunc(list, func(m Monitor) bool { return !visible[m.ID] })
	}
	views, err := s.overlay(ctx, list)
	if err != nil {
		return Overview{}, err
	}
	var o Overview
	var down []MonitorView
	for _, v := range views {
		switch v.State {
		case StateUp:
			o.Up++
		case StateDown:
			o.Down++
			down = append(down, v)
		case StatePending:
			o.Pending++
		case StateUnknown:
			o.Unknown++
		case StatePaused:
			o.Paused++
		}
		if v.IncidentID != "" {
			o.OpenIncidents++
		}
	}
	if o.DownMonitors, err = s.enrich(ctx, down); err != nil {
		return Overview{}, err
	}
	return o, nil
}

// ---- monitor CRUD ----

// checkHost requires an existing host for a monitor bound to hostID.
func (s *Service) checkHost(ctx context.Context, hostID string) error {
	if hostID == "" {
		return nil
	}
	st, err := s.hostState(ctx)
	if err != nil {
		return err
	}
	if _, ok := findHost(st, hostID); !ok {
		return invalid("host_id", "no host with this id")
	}
	return nil
}

// definition clears everything of in that is not part of a monitor definition.
func definition(in Monitor) Monitor {
	m := in.clone()
	m.State, m.StateSince, m.LastCheckAt, m.CertNotAfter = "", time.Time{}, time.Time{}, time.Time{}
	m.Failures, m.LastMS, m.LastError = 0, 0, ""
	m.CreatedAt, m.UpdatedAt = time.Time{}, time.Time{}
	return m
}

// CreateMonitor creates a user monitor (start from DefaultMonitor). Default checks are created by reconcile only.
func (s *Service) CreateMonitor(ctx context.Context, a proxy.Actor, in Monitor, dryRun bool) (MonitorView, error) {
	m := definition(in)
	m.ID = ""
	if m.Managed != "" {
		return MonitorView{}, invalid("managed", "default checks are created for the hosts by npme")
	}
	if err := m.Normalize(); err != nil {
		return MonitorView{}, err
	}
	if m.HTTP != nil {
		if err := m.HTTP.resolveSecrets(nil); err != nil {
			return MonitorView{}, err
		}
	}
	if err := s.checkHost(ctx, m.HostID); err != nil {
		return MonitorView{}, err
	}
	s.mu.Lock()
	err := s.write(ctx, dryRun, func(tx *sql.Tx) error {
		list, err := s.repo.ListMonitors(ctx, tx)
		if err != nil {
			return err
		}
		// Ruling T5-2: only your own monitors count; default checks grow with the hosts.
		own := 0
		for _, e := range list {
			if e.Managed == "" {
				own++
			}
		}
		if own >= maxMonitors {
			return invalid("monitors", "at most 1000 monitors of your own are allowed (default checks do not count)")
		}
		return s.repo.CreateMonitor(ctx, tx, &m)
	})
	if err == nil && !dryRun {
		s.sched.upsert(m)
	}
	s.mu.Unlock()
	if err != nil {
		return MonitorView{}, err
	}
	if !dryRun {
		s.auditLog(ctx, a, "uptime_monitor.created", "uptime_monitor", m.ID, map[string]any{"after": monitorDetails(m)})
		if m.CheckFrom.Multi() {
			s.sched.probesChanged()
		}
	}
	return s.view(ctx, m)
}

// UpdateMonitor replaces the definition of a monitor; the state stays. For a default check the fields that follow
// the host must stay as they are (Ruling 7), else a validation error names the field.
func (s *Service) UpdateMonitor(ctx context.Context, a proxy.Actor, id string, in Monitor, dryRun bool) (MonitorView, error) {
	s.mu.Lock()
	var old, m Monitor
	err := func() error {
		var err error
		if old, err = s.repo.GetMonitor(ctx, s.st.DB, id); err != nil {
			return err
		}
		m = definition(in)
		m.ID, m.Managed = id, old.Managed
		if err := m.Normalize(); err != nil {
			return err
		}
		if m.HTTP != nil {
			if err := m.HTTP.resolveSecrets(old.HTTP); err != nil {
				return err
			}
		}
		if old.Managed != "" {
			if f := derivedDiff(old, m); f != "" {
				return invalid(f, "follows the host of this default check and cannot be changed")
			}
		} else if m.HostID != old.HostID {
			if err := s.checkHost(ctx, m.HostID); err != nil {
				return err
			}
		}
		m.State, m.StateSince, m.Failures = old.State, old.StateSince, old.Failures
		m.LastCheckAt, m.LastMS, m.LastError, m.CertNotAfter = old.LastCheckAt, old.LastMS, old.LastError, old.CertNotAfter
		m.CreatedAt = old.CreatedAt
		return s.write(ctx, dryRun, func(tx *sql.Tx) error { return s.repo.UpdateMonitor(ctx, tx, &m) })
	}()
	if err == nil && !dryRun {
		s.sched.upsert(m)
	}
	s.mu.Unlock()
	if err != nil {
		return MonitorView{}, err
	}
	if !dryRun {
		s.auditLog(ctx, a, "uptime_monitor.updated", "uptime_monitor", id,
			map[string]any{"before": monitorDetails(old), "after": monitorDetails(m)})
		if old.CheckFrom.Multi() || m.CheckFrom.Multi() {
			s.sched.probesChanged()
		}
	}
	return s.view(ctx, m)
}

// DeleteMonitor deletes a user monitor with its results, rollups and incidents. Default checks: ErrManaged.
func (s *Service) DeleteMonitor(ctx context.Context, a proxy.Actor, id string, dryRun bool) (MonitorView, error) {
	s.mu.Lock()
	var v MonitorView
	err := func() error {
		old, err := s.repo.GetMonitor(ctx, s.st.DB, id)
		if err != nil {
			return err
		}
		if old.Managed != "" {
			return ErrManaged
		}
		if v, err = s.view(ctx, old); err != nil {
			return err
		}
		return s.write(ctx, dryRun, func(tx *sql.Tx) error { return s.repo.DeleteMonitor(ctx, tx, id) })
	}()
	if err == nil && !dryRun {
		s.sched.remove(id)
	}
	s.mu.Unlock()
	if err != nil {
		return MonitorView{}, err
	}
	if !dryRun {
		s.auditLog(ctx, a, "uptime_monitor.deleted", "uptime_monitor", id, map[string]any{"before": monitorDetails(v.Monitor)})
		if v.CheckFrom.Multi() {
			s.sched.probesChanged()
		}
	}
	return v, nil
}

// SetMonitorEnabled pauses (enabled false) or resumes a monitor. dryRun returns the view as it would be.
func (s *Service) SetMonitorEnabled(ctx context.Context, a proxy.Actor, id string, enabled, dryRun bool) (MonitorView, error) {
	s.mu.Lock()
	var m Monitor
	changed := false
	err := func() error {
		var err error
		if m, err = s.repo.GetMonitor(ctx, s.st.DB, id); err != nil {
			return err
		}
		if m.Enabled == enabled {
			return nil
		}
		changed = true
		m.Enabled = enabled
		if dryRun {
			return nil
		}
		return s.write(ctx, false, func(tx *sql.Tx) error { return s.repo.UpdateMonitor(ctx, tx, &m) })
	}()
	if err == nil && changed && !dryRun {
		s.sched.upsert(m)
	}
	s.mu.Unlock()
	if err != nil {
		return MonitorView{}, err
	}
	if changed && !dryRun {
		action := "uptime_monitor.resumed"
		if !enabled {
			action = "uptime_monitor.paused"
		}
		s.auditLog(ctx, a, action, "uptime_monitor", id, map[string]any{"monitor": monitorDetails(m)})
		if m.CheckFrom.Multi() {
			s.sched.probesChanged()
		}
	}
	v, err := s.view(ctx, m)
	if err != nil {
		return MonitorView{}, err
	}
	if changed && dryRun {
		// What upsert would do (Ruling 4): pausing sets paused, resuming sets pending unless the host is disabled.
		switch {
		case v.Paused != "" && v.State != StatePaused:
			v.State, v.StateSince, v.Failures, v.IncidentID = StatePaused, s.now().UTC(), 0, ""
		case v.Paused == "" && v.State == StatePaused:
			v.State, v.StateSince, v.Failures = StatePending, s.now().UTC(), 0
		}
	}
	return v, nil
}

// takeCheckSlot reports whether another manual check is allowed (at most 10 in the last minute).
func (s *Service) takeCheckSlot() bool {
	s.checkMu.Lock()
	defer s.checkMu.Unlock()
	now := s.now()
	s.checks = slices.DeleteFunc(s.checks, func(t time.Time) bool { return now.Sub(t) >= checkWindow })
	if len(s.checks) >= checkLimit {
		return false
	}
	s.checks = append(s.checks, now)
	return true
}

// CheckNow runs a check of the monitor now (Ruling 5) and returns its result; the record is stored by the writer
// like a scheduled one. While a check of the monitor runs, it waits for that check and returns its result, so it
// takes at most about the monitor timeout. A paused monitor is probed, but nothing is stored and the result has
// state paused.
// A monitor that checks from several locations probes this instance now (when it is a location) and evaluates the
// locations; the SetOnCheckNow hook asks the other instances to probe at once, and their results update the
// locations as they arrive.
// dryRun only checks that the monitor exists: no probe, no slot of the limit.
func (s *Service) CheckNow(ctx context.Context, _ proxy.Actor, id string, dryRun bool) (Result, error) {
	m, err := s.repo.GetMonitor(ctx, s.st.DB, id)
	if err != nil {
		return Result{}, err
	}
	if dryRun {
		return Result{}, nil
	}
	if !s.takeCheckSlot() {
		return Result{}, ErrRateLimited
	}
	if fn := s.onCheckNow.Load(); fn != nil && m.CheckFrom.Multi() && m.Enabled {
		(*fn)(id) // the other instances probe now; their results update the locations as they arrive
	}
	res, _, err := s.sched.checkNow(ctx, id)
	return res, err
}

// Results returns the stored checks of a monitor in [from, to), newest first. A zero from is to minus 24 hours,
// but not before the start of the raw retention (results_days). A from before that start is ErrOutsideRetention.
func (s *Service) Results(ctx context.Context, id string, from, to time.Time, limit int) ([]Result, error) {
	if _, err := s.repo.GetMonitor(ctx, s.st.DB, id); err != nil {
		return nil, err
	}
	set, err := s.repo.LoadSettings(ctx)
	if err != nil {
		return nil, err
	}
	start := s.now().Add(-time.Duration(set.ResultsDays) * 24 * time.Hour)
	if from.IsZero() {
		if !to.After(start) {
			return nil, ErrOutsideRetention
		}
		from = to.Add(-24 * time.Hour)
		if from.Before(start) {
			from = start
		}
	}
	if !to.After(from) {
		return nil, invalid("to", "must be after from")
	}
	if from.Before(start) {
		return nil, ErrOutsideRetention
	}
	return s.repo.Results(ctx, s.st.DB, id, from, to, limit)
}

// History returns the buckets of a range: hours for 24h, 7d and 30d, local days (time.Local) for 90d and 365d.
// Buckets without checks are absent.
func (s *Service) History(ctx context.Context, id, rng string) ([]Bucket, bool, error) {
	if _, err := s.repo.GetMonitor(ctx, s.st.DB, id); err != nil {
		return nil, false, err
	}
	now := s.now()
	var (
		from  time.Time
		daily bool
	)
	switch rng {
	case "24h", "7d", "30d":
		days := map[string]int{"24h": 1, "7d": 7, "30d": 30}[rng]
		from = now.UTC().Truncate(time.Hour).Add(-time.Duration(days*24-1) * time.Hour)
	case "90d", "365d":
		daily = true
		days := 90
		if rng == "365d" {
			days = 365
		}
		l := now.In(time.Local)
		from = time.Date(l.Year(), l.Month(), l.Day()-(days-1), 0, 0, 0, 0, time.Local)
	default:
		return nil, false, invalid("range", "must be 24h, 7d, 30d, 90d or 365d")
	}
	b, err := s.repo.History(ctx, s.st.DB, id, from, now, daily, time.Local)
	return b, daily, err
}

// Incidents lists incidents with the names of their monitors.
func (s *Service) Incidents(ctx context.Context, f IncidentFilter) ([]IncidentView, error) {
	incs, err := s.repo.ListIncidents(ctx, s.st.DB, f)
	if err != nil {
		return nil, err
	}
	list, err := s.repo.ListMonitors(ctx, s.st.DB)
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(list))
	for _, m := range list {
		names[m.ID] = m.Name
	}
	out := make([]IncidentView, len(incs))
	for i, inc := range incs {
		out[i] = IncidentView{Incident: inc, MonitorName: names[inc.MonitorID]}
	}
	return out, nil
}

// ---- settings ----

func (s *Service) Settings(ctx context.Context) (Settings, error) { return s.repo.LoadSettings(ctx) }

// UpdateSettings validates and stores in (audit settings.uptime_updated), then reconciles the default checks.
// dryRun only validates.
func (s *Service) UpdateSettings(ctx context.Context, a proxy.Actor, in Settings, dryRun bool) (Settings, error) {
	if in.ResultsDays < 1 || in.ResultsDays > maxResultDays {
		return Settings{}, invalid("results_days", "must be 1 to 90")
	}
	if dryRun {
		return in, nil
	}
	s.mu.Lock()
	before, err := s.repo.LoadSettings(ctx)
	if err != nil {
		s.log.Warn("stored uptime settings are unreadable, replacing them", "error", err)
		before = DefaultSettings()
	}
	err = s.repo.SaveSettings(ctx, in)
	s.mu.Unlock()
	if err != nil {
		return Settings{}, err
	}
	s.auditLog(ctx, a, "settings.uptime_updated", "uptime_settings", "", map[string]any{"before": before, "after": in})
	if err := s.ReconcileNow(context.WithoutCancel(ctx)); err != nil {
		s.log.Error("updating the default uptime checks failed, trying again", "error", err)
		s.hostsMu.Lock()
		s.reloadHosts = true
		s.hostsMu.Unlock()
		select {
		case s.hostsSignal <- struct{}{}:
		default:
		}
	}
	return in, nil
}

// ---- status pages ----

// SetPageExtras sets the store of remote status page entries (the fleet). Without it, or while x.Enabled is false,
// a page with a remote entry is refused and stored remote entries are left out.
func (s *Service) SetPageExtras(x PageExtras) {
	if x == nil {
		s.extras.Store(nil)
		return
	}
	s.extras.Store(&x)
}

// pageExtras returns the store of remote entries while it is enabled, else nil. It reads the database: never call
// it inside a transaction.
func (s *Service) pageExtras(ctx context.Context) PageExtras {
	x := s.extras.Load()
	if x == nil || !(*x).Enabled(ctx) {
		return nil
	}
	return *x
}

// withRemote adds the stored remote entries to the pages at their positions.
func (s *Service) withRemote(ctx context.Context, pages []StatusPage) error {
	x := s.pageExtras(ctx)
	if x == nil || len(pages) == 0 {
		return nil
	}
	ids := make([]string, len(pages))
	for i, p := range pages {
		ids[i] = p.ID
	}
	remote, err := x.Load(ctx, ids)
	if err != nil {
		return err
	}
	for i := range pages {
		list := remote[pages[i].ID]
		if len(list) == 0 {
			continue
		}
		for _, e := range list {
			pages[i].Monitors = append(pages[i].Monitors, StatusPageMonitor{
				MonitorID: e.MonitorID, Label: e.Label, Instance: e.Instance, InstanceName: e.InstanceName, MonitorName: e.MonitorName,
				FetchedAt: e.FetchedAt, Error: e.Error, Snapshot: e.Snapshot, pos: e.Position,
			})
		}
		slices.SortStableFunc(pages[i].Monitors, func(a, b StatusPageMonitor) int { return a.pos - b.pos })
	}
	return nil
}

// remoteEntries returns the remote entries of p with their index as position.
func remoteEntries(p StatusPage) []RemoteEntry {
	var out []RemoteEntry
	for i, m := range p.Monitors {
		if m.Remote() {
			out = append(out, RemoteEntry{Position: i, Instance: m.Instance, InstanceName: m.InstanceName, MonitorID: m.MonitorID,
				MonitorName: m.MonitorName, Label: m.Label})
		}
	}
	return out
}

func (s *Service) ListStatusPages(ctx context.Context) ([]StatusPage, error) {
	list, err := s.repo.ListStatusPages(ctx, s.st.DB)
	if err != nil {
		return nil, err
	}
	return list, s.withRemote(ctx, list)
}

func (s *Service) GetStatusPage(ctx context.Context, id string) (StatusPage, error) {
	p, err := s.repo.GetStatusPage(ctx, s.st.DB, id)
	if err != nil {
		return StatusPage{}, err
	}
	pages := []StatusPage{p}
	if err := s.withRemote(ctx, pages); err != nil {
		return StatusPage{}, err
	}
	return pages[0], nil
}

// statusPageByHost is StatusPageByHost with the remote entries.
func (s *Service) statusPageByHost(ctx context.Context, hostID string) (StatusPage, error) {
	p, err := s.repo.StatusPageByHost(ctx, s.st.DB, hostID)
	if err != nil {
		return StatusPage{}, err
	}
	pages := []StatusPage{p}
	if err := s.withRemote(ctx, pages); err != nil {
		return StatusPage{}, err
	}
	return pages[0], nil
}

// preparePage checks that every listed monitor of this instance exists, fills empty labels with the monitor name,
// validates the page and requires its host (when set) to be a host of kind status. A remote entry needs the fleet
// (x, the enabled PageExtras). s.mu is held.
func (s *Service) preparePage(ctx context.Context, in StatusPage, x PageExtras) (StatusPage, error) {
	p := in
	p.Monitors = slices.Clone(in.Monitors)
	list, err := s.repo.ListMonitors(ctx, s.st.DB)
	if err != nil {
		return StatusPage{}, err
	}
	names := make(map[string]string, len(list))
	for _, m := range list {
		names[m.ID] = m.Name
	}
	for i := range p.Monitors {
		m := &p.Monitors[i]
		m.FetchedAt, m.Error, m.Snapshot = time.Time{}, "", nil // the feeder's data, never input
		if m.Remote() {
			if x == nil {
				return StatusPage{}, invalid("monitors["+strconv.Itoa(i)+"].instance", "This instance is not part of a fleet.")
			}
			continue
		}
		name, ok := names[m.MonitorID]
		if !ok {
			return StatusPage{}, invalid("monitors["+strconv.Itoa(i)+"].monitor_id", "no monitor with this id")
		}
		if strings.Trim(m.Label, " ") == "" {
			m.Label = name
		}
	}
	if err := p.Normalize(); err != nil {
		return StatusPage{}, err
	}
	if p.HostID != "" {
		st, err := s.hostState(ctx)
		if err != nil {
			return StatusPage{}, err
		}
		if h, ok := findHost(st, p.HostID); !ok || h.Kind != hosts.KindStatus {
			return StatusPage{}, invalid("host_id", "must be a host of kind status")
		}
	}
	return p, nil
}

// reread returns the stored page with its remote entries after a write (with the feeder's data a save kept); p when
// that read fails.
func (s *Service) reread(ctx context.Context, p StatusPage) StatusPage {
	got, err := s.GetStatusPage(ctx, p.ID)
	if err != nil {
		return p
	}
	return got
}

// CreateStatusPage creates a page; a page without host is a draft.
func (s *Service) CreateStatusPage(ctx context.Context, a proxy.Actor, in StatusPage, dryRun bool) (StatusPage, error) {
	s.mu.Lock()
	var p StatusPage
	err := func() error {
		x := s.pageExtras(ctx)
		var err error
		if p, err = s.preparePage(ctx, in, x); err != nil {
			return err
		}
		p.ID = ""
		err = s.write(ctx, dryRun, func(tx *sql.Tx) error {
			if err := s.repo.CreateStatusPage(ctx, tx, &p); err != nil {
				return err
			}
			if x == nil {
				return nil
			}
			return x.Save(ctx, tx, p.ID, remoteEntries(p))
		})
		if err == nil && !dryRun {
			p = s.reread(ctx, p)
		}
		return err
	}()
	s.mu.Unlock()
	if err != nil {
		return StatusPage{}, err
	}
	if !dryRun {
		s.auditLog(ctx, a, "status_page.created", "status_page", p.ID, map[string]any{"after": pageDetails(p)})
	}
	return p, nil
}

func (s *Service) UpdateStatusPage(ctx context.Context, a proxy.Actor, id string, in StatusPage, dryRun bool) (StatusPage, error) {
	s.mu.Lock()
	var old, p StatusPage
	err := func() error {
		var err error
		if old, err = s.GetStatusPage(ctx, id); err != nil {
			return err
		}
		x := s.pageExtras(ctx)
		if p, err = s.preparePage(ctx, in, x); err != nil {
			return err
		}
		p.ID = id
		err = s.write(ctx, dryRun, func(tx *sql.Tx) error {
			if err := s.repo.UpdateStatusPage(ctx, tx, &p); err != nil {
				return err
			}
			if x == nil {
				return nil
			}
			return x.Save(ctx, tx, p.ID, remoteEntries(p))
		})
		if err == nil && !dryRun {
			p = s.reread(ctx, p)
		}
		return err
	}()
	s.mu.Unlock()
	if err != nil {
		return StatusPage{}, err
	}
	if !dryRun {
		s.auditLog(ctx, a, "status_page.updated", "status_page", id, map[string]any{"before": pageDetails(old), "after": pageDetails(p)})
	}
	return p, nil
}

func (s *Service) DeleteStatusPage(ctx context.Context, a proxy.Actor, id string, dryRun bool) (StatusPage, error) {
	s.mu.Lock()
	var old StatusPage
	err := func() error {
		var err error
		if old, err = s.GetStatusPage(ctx, id); err != nil {
			return err
		}
		xs := s.pageExtras(ctx) // outside a fleet there are no remote rows (the fleet tables are dropped)
		return s.write(ctx, dryRun, func(tx *sql.Tx) error {
			if err := s.repo.DeleteStatusPage(ctx, tx, id); err != nil {
				return err
			}
			if xs == nil {
				return nil
			}
			return xs.Delete(ctx, tx, id)
		})
	}()
	s.mu.Unlock()
	if err != nil {
		return StatusPage{}, err
	}
	if !dryRun {
		s.auditLog(ctx, a, "status_page.deleted", "status_page", id, map[string]any{"before": pageDetails(old)})
	}
	return old, nil
}
