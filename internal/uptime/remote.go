package uptime

import (
	"cmp"
	"context"
	"log/slog"
	"math/rand/v2"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
)

// Remote probes: a managed instance runs the checks of the controller's monitors whose Check from includes it and
// sends the results back over the fleet connection. The definitions (with the secret header values and the basic auth
// password) are held in memory only: nothing is stored, logged or published here, no incident, event or metric per
// monitor exists on the instance.

const (
	remoteWorkers    = 8
	remoteBatch      = 100
	remoteQueue      = 1000
	remoteBatchEvery = time.Second
	remoteDropLog    = time.Minute
)

// ProbeHTTP is the HTTP block of a probe definition: the monitor's HTTPConfig with the values of the secret headers
// and the basic auth password (they travel only inside the fleet connection).
type ProbeHTTP struct {
	HTTPConfig
	BasicAuthPassword string `json:"basic_auth_password,omitempty"`
}

// ProbeDef is a monitor of the controller that an instance checks. It holds secrets: it is never logged, stored,
// audited or returned by an API.
type ProbeDef struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Type       Type        `json:"type"`
	IntervalMS int64       `json:"interval_ms"`
	TimeoutMS  int64       `json:"timeout_ms"`
	HTTP       *ProbeHTTP  `json:"http,omitempty"`
	TCP        *TCPConfig  `json:"tcp,omitempty"`
	Ping       *PingConfig `json:"ping,omitempty"`
	Cert       *CertConfig `json:"cert,omitempty"`
}

// probeDefOf is the probe definition of m (with its secrets).
func probeDefOf(m Monitor) ProbeDef {
	d := ProbeDef{ID: m.ID, Name: m.Name, Type: m.Type, IntervalMS: m.Interval.Milliseconds(), TimeoutMS: m.Timeout.Milliseconds()}
	switch {
	case m.HTTP != nil:
		c := *m.HTTP
		c.Headers = slices.Clone(c.Headers)
		for i := range c.Headers {
			c.Headers[i].Keep = false
		}
		c.BasicAuthKeep = false
		d.HTTP = &ProbeHTTP{HTTPConfig: c, BasicAuthPassword: c.BasicAuthPassword}
		d.HTTP.HTTPConfig.BasicAuthPassword = ""
	case m.TCP != nil:
		v := *m.TCP
		d.TCP = &v
	case m.Ping != nil:
		v := *m.Ping
		d.Ping = &v
	case m.Cert != nil:
		v := *m.Cert
		d.Cert = &v
	}
	return d
}

// Monitor returns the monitor the instance checks for d, normalized like any monitor. An error (a validation
// error naming the field, never a value) means the definition is skipped.
func (d ProbeDef) Monitor() (Monitor, error) {
	if err := validID("id", d.ID); err != nil {
		return Monitor{}, err
	}
	switch d.Type {
	case TypeHTTP, TypeTCP, TypePing, TypeCert:
	default:
		return Monitor{}, invalid("type", "only http, tcp, ping and cert monitors can check from other instances")
	}
	m := Monitor{ID: d.ID, Name: d.Name, Type: d.Type, Enabled: true, FailureThreshold: 1, Severity: events.Warning,
		Interval: time.Duration(d.IntervalMS) * time.Millisecond, Timeout: time.Duration(d.TimeoutMS) * time.Millisecond}
	if d.Interval() <= 0 {
		return Monitor{}, invalid("interval", "must be a whole number of seconds between 20 and 86400")
	}
	if d.HTTP != nil {
		c := d.HTTP.HTTPConfig
		c.Headers = slices.Clone(c.Headers)
		for i := range c.Headers {
			c.Headers[i].Keep = false
		}
		c.BasicAuthPassword, c.BasicAuthKeep = d.HTTP.BasicAuthPassword, false
		m.HTTP = &c
	}
	if d.TCP != nil {
		v := *d.TCP
		m.TCP = &v
	}
	if d.Ping != nil {
		v := *d.Ping
		m.Ping = &v
	}
	if d.Cert != nil {
		v := *d.Cert
		m.Cert = &v
	}
	if err := m.Normalize(); err != nil {
		return Monitor{}, err
	}
	return m, nil
}

// Interval is the check interval of d.
func (d ProbeDef) Interval() time.Duration { return time.Duration(d.IntervalMS) * time.Millisecond }

// ProbeDefs returns the probe definitions (with secrets) for an instance: the enabled monitors whose Check from
// includes it (mode all: every instance), ordered by ID.
func (s *Service) ProbeDefs(ctx context.Context, instanceID string) ([]ProbeDef, error) {
	list, err := s.repo.ListMonitors(ctx, s.st.DB)
	if err != nil {
		return nil, err
	}
	var out []ProbeDef
	for _, m := range list {
		if !m.Enabled || !m.CheckFrom.Multi() {
			continue
		}
		if m.CheckFrom.Mode == CheckSelected && !slices.Contains(m.CheckFrom.Instances, instanceID) {
			continue
		}
		out = append(out, probeDefOf(m))
	}
	slices.SortFunc(out, func(a, b ProbeDef) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

// ProbeInstances returns the instance locations of a monitor (without this instance), for the check-now hook.
func (s *Service) ProbeInstances(monitorID string) []string {
	s.sched.mu.Lock()
	defer s.sched.mu.Unlock()
	e := s.sched.states[monitorID]
	if e == nil {
		return nil
	}
	var out []string
	for _, id := range e.locOrder {
		if id != LocalLocation {
			out = append(out, id)
		}
	}
	return out
}

// RemoteRunner returns the runner of the probes this instance runs for its controller.
func (s *Service) RemoteRunner() *RemoteRunner { return s.remote }

// remoteEntry is one probe definition of the runner.
type remoteEntry struct {
	def     ProbeDef
	m       Monitor
	next    time.Time
	running bool
}

// RemoteRunner runs the probes of the controller on this instance: 8 workers, the first check of a definition at a
// random time in [0, min(interval, 60 s)), then every interval. Results are queued (at most 1000; the oldest are
// dropped) and handed out in batches of at most 100 every second. While paused (no controller connection) nothing
// is probed and nothing is queued, so a reconnect never delivers old results.
type RemoteRunner struct {
	probe      func(ctx context.Context, m Monitor) Outcome
	now        func() time.Time
	jitter     func(d time.Duration) time.Duration // [0, d)
	log        *slog.Logger
	slots      chan struct{}
	wake       chan struct{}
	out        chan []RemoteResult
	workers    sync.WaitGroup
	batchEvery time.Duration

	mu      sync.Mutex
	entries map[string]*remoteEntry
	paused  bool
	epoch   uint64 // counts pauses: a check started before a pause is dropped
	queue   []RemoteResult
	dropped int
	dropLog time.Time
}

func newRemoteRunner(probe func(ctx context.Context, m Monitor) Outcome, now func() time.Time, log *slog.Logger) *RemoteRunner {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	return &RemoteRunner{
		probe: probe, now: now, log: log, jitter: func(d time.Duration) time.Duration { return rand.N(d) },
		slots: make(chan struct{}, remoteWorkers), wake: make(chan struct{}, 1), out: make(chan []RemoteResult, 1),
		batchEvery: remoteBatchEvery, entries: map[string]*remoteEntry{}, paused: true,
	}
}

func (r *RemoteRunner) signal() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *RemoteRunner) firstRun(now time.Time, interval time.Duration) time.Time {
	return now.Add(r.jitter(min(interval, firstRunMax)))
}

// Set replaces every probe definition. A definition that did not change keeps its next due time; an invalid one is
// left out (the share applier reports it). Queued results of definitions that are gone are dropped.
func (r *RemoteRunner) Set(defs []ProbeDef) {
	now := r.now()
	r.mu.Lock()
	next := make(map[string]*remoteEntry, len(defs))
	for _, d := range defs {
		m, err := d.Monitor()
		if err != nil {
			continue
		}
		if old := r.entries[d.ID]; old != nil && reflect.DeepEqual(old.def, d) {
			next[d.ID] = old
			continue
		}
		next[d.ID] = &remoteEntry{def: d, m: m, next: r.firstRun(now, m.Interval)}
	}
	r.entries = next
	r.queue = slices.DeleteFunc(r.queue, func(x RemoteResult) bool { return next[x.MonitorID] == nil })
	r.mu.Unlock()
	r.signal()
}

// Pause stops probing (the last controller connection ended). Queued results and checks still running are dropped.
func (r *RemoteRunner) Pause() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.paused {
		return
	}
	r.paused = true
	r.epoch++
	r.queue = nil
	for len(r.out) > 0 { // a batch nobody took yet is old too
		select {
		case <-r.out:
		default:
		}
	}
}

// Resume starts probing again (a controller connection is up); every definition gets a new first run.
func (r *RemoteRunner) Resume() {
	now := r.now()
	r.mu.Lock()
	if !r.paused {
		r.mu.Unlock()
		return
	}
	r.paused = false
	for _, e := range r.entries {
		e.next = r.firstRun(now, e.m.Interval)
	}
	r.mu.Unlock()
	r.signal()
}

// CheckNow runs the probe of the monitor as soon as a worker is free (the controller's manual check). It reports
// whether the runner holds the definition.
func (r *RemoteRunner) CheckNow(monitorID string) bool {
	r.mu.Lock()
	e := r.entries[monitorID]
	if e != nil && !e.running {
		e.next = r.now()
	}
	r.mu.Unlock()
	if e != nil {
		r.signal()
	}
	return e != nil
}

// Results delivers the result batches (at most 100 results each).
func (r *RemoteRunner) Results() <-chan []RemoteResult { return r.out }

// Run probes until ctx ends, then waits for the running checks.
func (r *RemoteRunner) Run(ctx context.Context) {
	defer r.workers.Wait()
	flush := time.NewTicker(r.batchEvery)
	defer flush.Stop()
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	for {
		r.startDue(ctx)
		wait := maxWait
		if next, ok := r.nextDue(); ok {
			wait = min(max(next.Sub(r.now()), 0), maxWait)
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-r.wake:
		case <-flush.C:
			r.flush()
		}
	}
}

// nextDue returns the earliest planned probe; none while paused or while every worker is busy (a finished check
// wakes the loop).
func (r *RemoteRunner) nextDue() (time.Time, bool) {
	if len(r.slots) == cap(r.slots) {
		return time.Time{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.paused {
		return time.Time{}, false
	}
	var next time.Time
	for _, e := range r.entries {
		if !e.running && (next.IsZero() || e.next.Before(next)) {
			next = e.next
		}
	}
	return next, !next.IsZero()
}

// startDue starts the due probes, oldest first, as long as a worker is free.
func (r *RemoteRunner) startDue(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.paused || ctx.Err() != nil {
		return
	}
	now := r.now()
	var due []*remoteEntry
	for _, e := range r.entries {
		if !e.running && !e.next.After(now) {
			due = append(due, e)
		}
	}
	slices.SortFunc(due, func(a, b *remoteEntry) int { return a.next.Compare(b.next) })
	for _, e := range due {
		select {
		case r.slots <- struct{}{}:
		default:
			return
		}
		iv := e.m.Interval
		e.next = e.next.Add(iv)
		if !e.next.After(now) {
			e.next = e.next.Add((now.Sub(e.next)/iv + 1) * iv)
		}
		e.running = true
		r.workers.Add(1)
		go r.check(ctx, e, r.epoch, now)
	}
}

func (r *RemoteRunner) check(ctx context.Context, e *remoteEntry, epoch uint64, start time.Time) {
	defer r.workers.Done()
	cctx, cancel := context.WithTimeout(ctx, e.m.Timeout)
	o := r.probe(cctx, e.m)
	cancel()
	<-r.slots
	r.mu.Lock()
	e.running = false
	if ctx.Err() == nil && !r.paused && r.epoch == epoch && r.entries[e.m.ID] == e {
		res := RemoteResult{MonitorID: e.m.ID, At: time.UnixMilli(start.UnixMilli()).UTC(), OK: o.OK && !o.Unknown,
			Unknown: o.Unknown, MS: max(o.MS, -1), StatusCode: o.StatusCode, CertNotAfter: o.CertNotAfter.UTC()}
		if !res.OK {
			res.Error = cutText(o.Error, maxRemoteError)
		}
		r.queue = append(r.queue, res)
		if n := len(r.queue) - remoteQueue; n > 0 {
			r.queue = slices.Delete(r.queue, 0, n)
			r.dropped += n
		}
	}
	r.mu.Unlock()
	r.signal()
}

// flush hands the queued results out in batches of at most 100 while the channel takes them, and logs dropped
// results at most once a minute.
func (r *RemoteRunner) flush() {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dropped > 0 && now.Sub(r.dropLog) >= remoteDropLog {
		r.log.Warn("uptime: results of checks for the fleet controller were dropped (the connection is too slow)", "count", r.dropped)
		r.dropped, r.dropLog = 0, now
	}
	for len(r.queue) > 0 {
		n := min(len(r.queue), remoteBatch)
		batch := slices.Clone(r.queue[:n])
		select {
		case r.out <- batch:
		default:
			return
		}
		r.queue = slices.Delete(r.queue, 0, n)
	}
}
