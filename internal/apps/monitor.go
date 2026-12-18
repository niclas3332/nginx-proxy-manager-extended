package apps

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
)

const (
	monitorEvery  = 5 * time.Second // one /proc scan (Ruling 23)
	recentSamples = 60              // samples per app kept in memory for the live chart
	metricsKeep   = 7 * 24 * time.Hour
	pruneEvery    = time.Hour
	guardPause    = 30 * time.Second // at most one guard stop per pause
	limitQuiet    = 10 * time.Minute // a limit restart is resolved after this long below 90 % of the limit
	tickTimeout   = 30 * time.Second // database work of one tick
)

// Levels of app.memory_limit (field level, key "<app id>:<level>").
const (
	levelWarn      = "warn"      // above memory_warn_mb; resolved 10 % below it
	levelLimit     = "limit"     // above memory_limit_mb for memory_limit_seconds: restarted
	levelContainer = "container" // the container guard stopped the app
)

// Monitor measures every app every 5 s (Ruling 23): RSS, CPU and processes per app uid from /proc, the container's
// working set from cgroup v2. It keeps the last 60 samples per app, stores one row per app and minute (kept 7 days),
// raises app.memory_limit at the warn limit, restarts an app above its hard limit and stops the biggest app when the
// container is near its memory limit (the guard). tick runs on one goroutine (Run, or a test); it never holds the
// service mutex while it reads /proc.
type Monitor struct {
	s                    *Service
	procRoot, cgroupRoot string
	every                time.Duration
	log                  *slog.Logger

	// Owned by tick.
	prevAt    time.Time
	prevTicks map[int]uint64 // CPU ticks per uid at prevAt
	minute    time.Time      // the minute acc belongs to
	acc       map[string]*minuteAcc
	overSince map[string]time.Time // first sample above memory_limit_mb in a row
	// pOverSince is overSince of the previews by preview key (<app id>~<slug>): the first sample above the preview's
	// memory limit (preview_memory_mb, else memory_limit_mb) in a row.
	pOverSince map[string]time.Time
	limitAt    map[string]time.Time // last memory-limit restart
	open       map[string]bool      // "<app id>:<level>" raised and not resolved
	lastGuard  time.Time
	lastPrune  time.Time
	scanFailed bool // the last /proc or cgroup read failed (logged once)

	mu        sync.Mutex
	recent    map[string][]Sample
	previews  map[string][]PreviewSample // last sample of every preview by app ID, by slug
	names     map[string]string
	container CgroupSample
}

type minuteAcc struct {
	n              int
	rssSum, rssMax int64
	cpuSum         float64
	procMax        int
}

// newMonitor returns the monitor of s reading procRoot (/proc) and the cgroup folder cgroupRoot (/sys/fs/cgroup).
func newMonitor(procRoot, cgroupRoot string, s *Service) *Monitor {
	return &Monitor{
		s: s, procRoot: procRoot, cgroupRoot: cgroupRoot, every: monitorEvery, log: s.log,
		prevTicks: map[int]uint64{}, acc: map[string]*minuteAcc{}, overSince: map[string]time.Time{},
		limitAt: map[string]time.Time{}, open: map[string]bool{}, pOverSince: map[string]time.Time{},
		recent: map[string][]Sample{}, names: map[string]string{}, previews: map[string][]PreviewSample{},
	}
}

// Run ticks every 5 s until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	t := time.NewTicker(m.every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			m.tick(now)
		}
	}
}

// Container returns the last container memory sample.
func (m *Monitor) Container() CgroupSample {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.container
}

// Recent returns the last samples of an app (at most 60, oldest first).
func (m *Monitor) Recent(appID string) []Sample {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.recent[appID])
}

// Previews returns the last sample of every preview of an app (its own uid), by slug.
func (m *Monitor) Previews(appID string) []PreviewSample {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.previews[appID])
}

func (m *Monitor) latest(appID string) (Sample, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.recent[appID]
	if len(r) == 0 {
		return Sample{}, false
	}
	return r[len(r)-1], true
}

// appMetrics is the scrape-time list of the app gauges (memory only; up = the supervisor state is running).
func (m *Monitor) appMetrics() []metrics.AppMetric {
	type last struct {
		id, name string
		smp      Sample
	}
	m.mu.Lock()
	list := make([]last, 0, len(m.recent))
	for id, r := range m.recent {
		if len(r) > 0 {
			list = append(list, last{id, m.names[id], r[len(r)-1]})
		}
	}
	m.mu.Unlock()
	out := make([]metrics.AppMetric, 0, len(list))
	for _, l := range list {
		out = append(out, metrics.AppMetric{
			App: l.name, Up: m.s.snapshot(l.id).State == StateRunning,
			MemoryBytes: l.smp.RSS, CPURatio: l.smp.CPURatio, Processes: l.smp.Processes,
		})
	}
	return out
}

// tick is one pass at now: scan, keep the samples, store finished minutes, prune hourly, then the guard and the
// per-app limits.
func (m *Monitor) tick(now time.Time) {
	s := m.s
	ctx, cancel := context.WithTimeout(context.Background(), tickTimeout)
	defer cancel()
	list, err := s.repo.List(ctx, s.st.DB)
	if err != nil {
		m.log.Warn("app monitor: listing apps failed", "error", err)
		return
	}
	procs, perr := scanProc(m.procRoot)
	cg, cerr := readCgroup(m.cgroupRoot)
	if failed := perr != nil || cerr != nil; failed != m.scanFailed {
		m.scanFailed = failed
		if failed {
			m.log.Warn("app monitor: reading process or container memory failed", "proc_error", perr, "cgroup_error", cerr)
		}
	}
	if cerr != nil {
		cg = CgroupSample{}
	}
	m.mu.Lock()
	m.container = cg
	m.mu.Unlock()
	if perr != nil {
		return // no process data: no samples, limits or guard on guesses
	}

	// The previews of an app run as their own uids and count toward the app's memory and the guard (Ruling 19); the
	// app's own memory limits see only the app uid (a preview never restarts production). Every preview also has a
	// sample of its own uid (shown per preview, checked against the preview's memory limit).
	pl, err := s.repo.AllPreviews(ctx, s.st.DB)
	if err != nil {
		m.log.Warn("app monitor: listing app previews failed", "error", err)
	}
	previewsOf := map[string][]Preview{}
	for _, p := range pl {
		previewsOf[p.AppID] = append(previewsOf[p.AppID], p)
	}
	dt := now.Sub(m.prevAt).Seconds()
	uidSample := func(uid int) Sample {
		p := procs[uid]
		smp := Sample{Time: now, RSS: p.RSS, Processes: p.Processes}
		// A process that ended takes its ticks with it: a smaller sum counts as no CPU use for this interval.
		if prev, ok := m.prevTicks[uid]; ok && !m.prevAt.IsZero() && dt > 0 && p.CPUTicks >= prev {
			smp.CPURatio = float64(p.CPUTicks-prev) / clockTicks / dt
		}
		return smp
	}
	samples := make(map[string]Sample, len(list))
	own := make(map[string]Sample, len(list))
	previewRSS := map[string]int64{}
	perPreview := map[string][]PreviewSample{}
	for _, a := range list {
		smp := uidSample(a.UID)
		own[a.ID] = smp
		for _, p := range previewsOf[a.ID] {
			ps := uidSample(p.UID)
			perPreview[a.ID] = append(perPreview[a.ID], PreviewSample{Slug: p.Slug, Sample: ps})
			smp.RSS += ps.RSS
			smp.Processes += ps.Processes
			smp.CPURatio += ps.CPURatio
			previewRSS[a.ID] += ps.RSS
		}
		samples[a.ID] = smp
	}
	m.mu.Lock()
	m.previews = perPreview
	m.mu.Unlock()
	m.prevAt, m.prevTicks = now, make(map[int]uint64, len(procs))
	for uid, p := range procs {
		m.prevTicks[uid] = p.CPUTicks
	}
	m.keep(list, samples)
	m.aggregate(ctx, now, list, samples)
	if m.lastPrune.IsZero() || now.Sub(m.lastPrune) >= pruneEvery {
		m.lastPrune = now
		if n, err := s.repo.PruneMetrics(ctx, now.Add(-metricsKeep)); err != nil {
			m.log.Warn("app monitor: pruning metrics failed", "error", err)
		} else if n > 0 {
			m.log.Debug("app metrics pruned", "rows", n)
		}
	}
	if s.isClosed() {
		return
	}
	st, err := s.repo.LoadSettings(ctx)
	if err != nil {
		m.log.Warn("app monitor: reading the apps settings failed; using the defaults", "error", err)
		st = DefaultSettings()
	}
	stopped := m.guard(ctx, now, list, samples, previewRSS, cg, st)
	for _, a := range list {
		if a.ID != stopped {
			m.limits(ctx, now, a, own[a.ID])
			for _, ps := range perPreview[a.ID] {
				m.previewLimit(now, a, ps)
			}
		}
	}
	for key := range m.pOverSince { // previews deleted meanwhile
		id, slug, _ := strings.Cut(key, "~")
		if !slices.ContainsFunc(perPreview[id], func(ps PreviewSample) bool { return ps.Slug == slug }) {
			delete(m.pOverSince, key)
		}
	}
	for key := range m.open { // apps deleted meanwhile
		if id, _, _ := strings.Cut(key, ":"); !hasSample(samples, id) {
			delete(m.open, key)
		}
	}
	for id := range m.limitAt {
		if !hasSample(samples, id) {
			delete(m.limitAt, id)
		}
	}
	for id := range m.overSince {
		if !hasSample(samples, id) {
			delete(m.overSince, id)
		}
	}
}

func hasSample(samples map[string]Sample, id string) bool {
	_, ok := samples[id]
	return ok
}

// keep appends the samples to the last 60 of each app and forgets deleted apps.
func (m *Monitor) keep(list []App, samples map[string]Sample) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id := range m.recent {
		if _, ok := samples[id]; !ok {
			delete(m.recent, id)
			delete(m.names, id)
		}
	}
	for _, a := range list {
		r := m.recent[a.ID]
		if len(r) >= recentSamples {
			copy(r, r[len(r)-recentSamples+1:])
			r = r[:recentSamples-1]
		}
		m.recent[a.ID] = append(r, samples[a.ID])
		m.names[a.ID] = a.Name
	}
}

// aggregate adds the samples to the current minute; at the first tick of a new minute it stores one row per app
// that had processes in the finished minute.
func (m *Monitor) aggregate(ctx context.Context, now time.Time, list []App, samples map[string]Sample) {
	minute := now.UTC().Truncate(time.Minute)
	if !m.minute.IsZero() && !minute.Equal(m.minute) {
		var rows []MetricRow
		for _, a := range list { // apps deleted meanwhile have no rows to keep (foreign key)
			acc := m.acc[a.ID]
			if acc == nil || acc.procMax == 0 {
				continue
			}
			rows = append(rows, MetricRow{
				AppID: a.ID, TS: m.minute, RSSAvg: acc.rssSum / int64(acc.n), RSSMax: acc.rssMax,
				CPURatioAvg: acc.cpuSum / float64(acc.n), ProcessesMax: acc.procMax,
			})
		}
		if len(rows) > 0 {
			if err := m.s.write(ctx, false, func(tx *sql.Tx) error { return m.s.repo.InsertMetrics(ctx, tx, rows) }); err != nil {
				m.log.Warn("app monitor: storing the minute metrics failed", "error", err)
			}
		}
		m.acc = map[string]*minuteAcc{}
	}
	m.minute = minute
	for id, smp := range samples {
		acc := m.acc[id]
		if acc == nil {
			acc = &minuteAcc{}
			m.acc[id] = acc
		}
		acc.n++
		acc.rssSum += smp.RSS
		acc.rssMax = max(acc.rssMax, smp.RSS)
		acc.cpuSum += smp.CPURatio
		acc.procMax = max(acc.procMax, smp.Processes)
	}
}

// guard stops the app with the highest RSS when the container's working set reaches guard_percent of its memory
// limit (only with cgroup v2 and a limit; at most once per 30 s). A running site build (SetBuildGuard), then a build
// or extraction of that app, then its previews (previewRSS > 0) are stopped instead when there is one. It returns the
// ID of the stopped app.
func (m *Monitor) guard(ctx context.Context, now time.Time, list []App, samples map[string]Sample, previewRSS map[string]int64, cg CgroupSample, st Settings) string {
	if !st.GuardEnabled || !cg.V2 || !cg.HasLimit || cg.WorkingSet*100 < cg.Limit*int64(st.GuardPercent) {
		return ""
	}
	if !m.lastGuard.IsZero() && now.Sub(m.lastGuard) < guardPause {
		return ""
	}
	// A running site build (P14, its own uid, not an app) is the first expendable consumer.
	m.s.mu.Lock()
	buildGuard := m.s.buildGuard
	m.s.mu.Unlock()
	if buildGuard != nil && buildGuard() {
		m.lastGuard = now
		m.log.Warn("memory guard cancelled a site build", "working_set_bytes", cg.WorkingSet, "limit_bytes", cg.Limit)
		if m.s.metrics != nil {
			m.s.metrics.GuardStop()
		}
		return ""
	}
	var top *App
	var topRSS int64
	for i := range list {
		if smp := samples[list[i].ID]; smp.Processes > 0 && smp.RSS > topRSS {
			top, topRSS = &list[i], smp.RSS
		}
	}
	if top == nil {
		return ""
	}
	// A build or extraction of the app (same uid, oom_score_adj 1000) is the expendable consumer: it is cancelled
	// and fails with ErrMemoryGuard; the app keeps running (Ruling T11-2).
	if n := m.s.cancelHeavy(top.ID) + m.s.cancelPreviewHeavy(top.ID); n > 0 {
		m.lastGuard = now
		m.log.Warn("memory guard cancelled the build or extraction of an app", "app", top.Name, "runs", n, "rss_bytes", topRSS,
			"working_set_bytes", cg.WorkingSet, "limit_bytes", cg.Limit)
		if m.s.metrics != nil {
			m.s.metrics.GuardStop()
		}
		return ""
	}
	// The previews of the app are cheaper to lose than production.
	stopPreviews := func(a *App) bool {
		if previewRSS[a.ID] == 0 || len(m.s.stopPreviews(a.ID)) == 0 {
			return false
		}
		m.lastGuard = now
		m.log.Warn("memory guard stopped the previews of an app", "app", a.Name, "preview_rss_bytes", previewRSS[a.ID],
			"working_set_bytes", cg.WorkingSet, "limit_bytes", cg.Limit)
		if m.s.metrics != nil {
			m.s.metrics.GuardStop()
		}
		return true
	}
	if stopPreviews(top) {
		return ""
	}
	// The last guard stop is still ending.
	if top.StopReason == StopMemoryGuard {
		return ""
	}
	// An app the owner stopped is still ending: the next app that should run is stopped instead.
	if top.DesiredState != DesiredRunning || top.StopReason != "" {
		top, topRSS = nil, 0
		for i := range list {
			a := &list[i]
			if smp := samples[a.ID]; smp.Processes > 0 && smp.RSS > topRSS && a.DesiredState == DesiredRunning && a.StopReason == "" {
				top, topRSS = a, smp.RSS
			}
		}
		if top == nil {
			return ""
		}
		// the previews of that app go first too
		if stopPreviews(top) {
			return ""
		}
	}
	if stopped, err := m.s.guardStop(ctx, top.ID); err != nil || !stopped {
		if err != nil {
			m.log.Error("memory guard: stopping the app failed", "app", top.Name, "error", err)
		}
		return ""
	}
	m.lastGuard = now
	m.log.Warn("memory guard stopped an app", "app", top.Name, "rss_bytes", topRSS, "working_set_bytes", cg.WorkingSet, "limit_bytes", cg.Limit)
	m.open[top.ID+":"+levelContainer] = true
	m.publish(ctx, now, *top, levelContainer, topRSS, cg.Limit, fmt.Sprintf(
		"The container used %s of its memory limit of %s (%d %% or more). %s used the most memory (%s) and was stopped to protect the proxy; start it again when memory is free.",
		mib(cg.WorkingSet), mib(cg.Limit), st.GuardPercent, top.Name, mib(topRSS)))
	return top.ID
}

// limits checks the warn and the hard memory limit of a and resolves events that no longer apply.
func (m *Monitor) limits(ctx context.Context, now time.Time, a App, smp Sample) {
	rss := smp.RSS
	warnKey, limitKey, guardKey := a.ID+":"+levelWarn, a.ID+":"+levelLimit, a.ID+":"+levelContainer
	if w := int64(a.Config.MemoryWarnMB) << 20; w > 0 && rss > w {
		// While a build or extraction runs, its memory counts for the app uid: no warning about the app then.
		if !m.open[warnKey] && m.s.heavyRuns(a.ID) == 0 {
			m.open[warnKey] = true
			m.publish(ctx, now, a, levelWarn, rss, w, fmt.Sprintf("%s uses %s of memory, more than its warning limit of %s.", a.Name, mib(rss), mib(w)))
		}
	} else if m.open[warnKey] && (w == 0 || rss*10 < w*9) {
		m.resolve(warnKey)
	}

	// Only an app that should run is restarted (one being stopped, also by the guard, may still be above).
	l := int64(a.Config.MemoryLimitMB) << 20
	if l > 0 && rss > l && a.DesiredState == DesiredRunning && a.StopReason == "" {
		since, ok := m.overSince[a.ID]
		if !ok {
			since = now
			m.overSince[a.ID] = now
		}
		// The first sample above stands for the 5 s before it: 6 samples in a row = 30 s.
		hold := time.Duration(a.Config.MemoryLimitSeconds) * time.Second
		if now.Sub(since)+monitorEvery >= hold && m.s.memoryRestart(a.ID) {
			delete(m.overSince, a.ID)
			m.limitAt[a.ID] = now
			m.open[limitKey] = true
			m.publish(ctx, now, a, levelLimit, rss, l, fmt.Sprintf("%s used more than its memory limit of %s for %d s (%s) and was restarted.",
				a.Name, mib(l), a.Config.MemoryLimitSeconds, mib(rss)))
		}
	} else {
		delete(m.overSince, a.ID)
		if m.open[limitKey] && (l == 0 || (rss*10 < l*9 && now.Sub(m.limitAt[a.ID]) >= limitQuiet)) {
			m.resolve(limitKey)
			delete(m.limitAt, a.ID)
		}
	}

	if m.open[guardKey] && a.StopReason != StopMemoryGuard && smp.Processes > 0 { // started again
		m.resolve(guardKey)
	}
}

// previewLimit restarts a preview that stays above its memory limit (preview_memory_mb, else the app's
// memory_limit_mb) for memory_limit_seconds. A preview sends no event (P14 Ruling 24); the restart is written to the
// app's log. While a build of the preview runs, its memory counts for the preview uid: no restart then.
func (m *Monitor) previewLimit(now time.Time, a App, ps PreviewSample) {
	key := previewKey(a.ID, ps.Slug)
	l := int64(previewMemoryLimitMB(a.Config)) << 20
	if l == 0 || ps.RSS <= l || a.DesiredState != DesiredRunning || a.StopReason != "" || m.s.heavyRuns(key) > 0 {
		delete(m.pOverSince, key)
		return
	}
	since, ok := m.pOverSince[key]
	if !ok {
		since = now
		m.pOverSince[key] = now
	}
	hold := time.Duration(a.Config.MemoryLimitSeconds) * time.Second
	if now.Sub(since)+monitorEvery >= hold && m.s.previewMemoryRestart(a.ID, ps.Slug) {
		delete(m.pOverSince, key)
	}
}

func (m *Monitor) resolve(key string) {
	delete(m.open, key)
	m.s.events.Resolve(events.AppMemoryLimit, key)
}

// publish raises app.memory_limit (warning at level warn, critical at limit and container).
func (m *Monitor) publish(ctx context.Context, now time.Time, a App, level string, rss, limit int64, msg string) {
	sev := events.Critical
	if level == levelWarn {
		sev = events.Warning
	}
	m.s.events.Publish(events.Event{
		Type: events.AppMemoryLimit, Key: a.ID + ":" + level, Severity: sev,
		Title: "App memory limit: " + a.Name, Message: msg, HostIDs: m.s.hostIDs(ctx, a.ID),
		Fields: map[string]string{
			"app_id": a.ID, "app_name": a.Name, "level": level,
			"rss_bytes": fmt.Sprint(rss), "limit_bytes": fmt.Sprint(limit),
		},
		Path: "/apps/" + a.ID, Time: now,
	})
}

func mib(b int64) string { return fmt.Sprintf("%d MiB", b>>20) }

// ---- service side ----

// guardStop stops an app for the container guard: only the stop reason is written (memory_guard: no automatic start
// until start, restart or deploy), so a desired state stored meanwhile stays. It does not wait for the stop. false:
// the owner stopped the app meanwhile (no reason written, nothing stopped).
func (s *Service) guardStop(ctx context.Context, appID string) (bool, error) {
	if s.isClosed() {
		return false, ErrShuttingDown
	}
	if ok, err := s.repo.SetStopReason(ctx, s.st.DB, appID, StopMemoryGuard); err != nil || !ok {
		return false, err
	}
	if r := s.runOf(appID); r != nil {
		r.sup.Stop(0)
	}
	s.stopPreviews(appID)
	s.endLinger(appID)
	s.npmeLine(appID, "stopped by the container memory guard (the container is near its memory limit and this app used the most memory); start it again when memory is free")
	if s.metrics != nil {
		s.metrics.GuardStop()
	}
	return true, nil
}

// previewMemoryRestart restarts preview slug of app appID above its memory limit: stop, then start while the app
// should run. false: another operation of the app runs, the preview has no supervisor or npme is shutting down (the
// monitor tries again at the next sample).
func (s *Service) previewMemoryRestart(appID, slug string) bool {
	release, err := s.claim(appID, "preview memory restart")
	if err != nil {
		return false
	}
	r := s.previewRun(previewKey(appID, slug))
	s.mu.Lock()
	if s.closed || r == nil {
		s.mu.Unlock()
		release()
		return false
	}
	s.wg.Add(1)
	s.mu.Unlock()
	s.npmeLine(appID, "preview "+slug+": restarting: the preview stayed above its memory limit")
	go func() {
		defer s.wg.Done()
		defer release()
		<-r.sup.Stop(0)
		a, err := s.repo.Get(context.Background(), s.st.DB, appID)
		if err == nil && a.DesiredState == DesiredRunning && a.StopReason == "" && !s.isClosed() {
			r.sup.Start()
		}
	}()
	return true
}

// memoryRestart restarts an app above its hard memory limit: stop first, then start (two instances would need twice
// the memory, Ruling 19), restart reason memory. false: another operation of the app runs, the app has no
// supervisor or npme is shutting down (the monitor tries again at the next sample).
func (s *Service) memoryRestart(appID string) bool {
	release, err := s.claim(appID, "memory restart")
	if err != nil {
		return false
	}
	r := s.runOf(appID)
	s.mu.Lock()
	if s.closed || r == nil {
		s.mu.Unlock()
		release()
		return false
	}
	s.wg.Add(1)
	s.mu.Unlock()
	s.countRestart(appID, "memory")
	s.npmeLine(appID, "restarting: the app stayed above its memory limit")
	go func() {
		defer s.wg.Done()
		defer release()
		<-r.sup.Stop(0)
		s.endLinger(appID)
		a, err := s.repo.Get(context.Background(), s.st.DB, appID)
		if err == nil && a.DesiredState == DesiredRunning && a.StopReason == "" && !s.isClosed() {
			r.sup.Start()
		}
	}()
	return true
}

// ResourceView is the resource history of an app: Points from the minute rows (bucket size by range), Recent the
// last samples in memory (the app uid and its previews), Previews the last sample of every preview's own uid,
// Container the container memory.
type ResourceView struct {
	Range     string
	Points    []MetricPoint
	Recent    []Sample
	Previews  []PreviewSample
	Container CgroupSample
}

// PreviewSample is the last measurement of one preview instance (its own uid).
type PreviewSample struct {
	Slug string
	Sample
}

// Resources returns the history of an app for range "1h" (minute points, also for ""), "24h" (5 minutes) or "7d"
// (1 hour). Another range is a *hosts.ValidationError.
func (s *Service) Resources(ctx context.Context, ref string, rng string) (ResourceView, error) {
	var span, step time.Duration
	switch rng {
	case "", "1h":
		rng, span, step = "1h", time.Hour, time.Minute
	case "24h":
		span, step = 24*time.Hour, 5*time.Minute
	case "7d":
		span, step = 7*24*time.Hour, time.Hour
	default:
		return ResourceView{}, &hosts.ValidationError{Field: "range", Reason: "must be 1h, 24h or 7d"}
	}
	a, err := s.resolve(ctx, ref)
	if err != nil {
		return ResourceView{}, err
	}
	now := s.now()
	pts, err := s.repo.Metrics(ctx, s.st.DB, a.ID, now.Add(-span).Truncate(step), now, step)
	if err != nil {
		return ResourceView{}, err
	}
	return ResourceView{Range: rng, Points: pts, Recent: s.mon.Recent(a.ID), Previews: s.mon.Previews(a.ID), Container: s.mon.Container()}, nil
}
