package errorlog

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// Error log socket reader limits (Ruling 1).
const (
	readBuffer     = 8 << 10
	readQueueSize  = 4096
	readQueueBytes = 16 << 20
)

// Sink is where error rows go; *analytics.Service implements it.
type Sink interface {
	StoreErrors(ctx context.Context, rows []analytics.ErrorRow) error
	StoresRequests(hostID string) bool
}

type Options struct {
	Store   *store.Store     // config DB: settings, incidents
	Sink    Sink             // nil: rows are not stored (analytics storage off)
	Audit   *audit.Logger    // nil: settings updates are not audited
	Events  events.Publisher // spike events; nil = events.Nop{}
	Metrics *metrics.Metrics // nil in tests
	// History returns the hourly requests and 5xx responses per host from the analytics rollups (Query.HostHours of
	// every host); nil when analytics storage is off. Load seeds the spike baselines from it.
	History func(ctx context.Context, from, to time.Time) ([]analytics.HostHour, error)
	// Broken reads the analytics rows of the broken endpoint check (*analytics.Query); nil when analytics storage is
	// off: the check does not run (BrokenUnavailable).
	Broken BrokenQuery
	Now    func() time.Time
	Log    *slog.Logger
}

// Service turns 5xx requests, nginx error log lines and system failures into error rows and stores them
// through the Sink.
type Service struct {
	o    Options
	sink Sink
	m    *metrics.Metrics
	now  func() time.Time
	log  *slog.Logger
	repo *Repo

	started time.Time // New; no spike opens in the first 30 minutes after it unless seeded
	// seeded is set once Load filled the series of the last 24 h from the analytics rollups: spikes may open at once.
	seeded atomic.Bool

	hosts      atomic.Pointer[hostIndex]
	settings   atomic.Pointer[settingsState]
	settingsMu sync.Mutex // serializes UpdateSettings
	lastLog    atomic.Int64
	// openLoaded is set once the open incidents are in the host series; until then no incident opens (a failed
	// Load would give a host a second open row) and every evaluation tries to load them again.
	openLoaded atomic.Bool

	kick chan struct{} // the buffer reached storeBatch rows
	// onChange is called after an incident opened or closed (SetOnChange)
	onChange atomic.Pointer[func()]

	// broken endpoints: the open entries (kv errors.broken) under brokenMu; brokenKick asks the check loop to run now
	brokenMu   sync.Mutex
	brokenOpen []BrokenEntry
	brokenKick chan struct{}

	mu     sync.Mutex
	held   []heldRow              // 5xx access rows waiting for their error line, oldest first
	causes map[connKey]*causeLine // classified http error lines by connection
	causeQ []*causeLine           // the same lines (and used ones) oldest first
	buf    []analytics.ErrorRow   // rows waiting for the sink
	series map[string]*hostSeries // spike state by host ID: hosts with requests or an open incident
}

type settingsState struct {
	s       Settings
	invalid bool
}

// hostIndex maps host IDs to names and stream ports to host IDs and holds the hosts that can spike.
type hostIndex struct {
	names    map[string]string
	ports    map[int]string
	spike    map[string]bool   // non-stream hosts
	domains  map[string]string // the first domain of a host
	honeypot map[string]bool   // honeypot hosts: never a broken endpoint
}

// QueueFill returns the number of error rows waiting for the sink and the capacity of the buffer.
func (s *Service) QueueFill() (n, capacity int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.buf), maxBuffer
}

// New creates the service with the default settings; Load reads the stored ones.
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
	s := &Service{o: o, sink: o.Sink, m: o.Metrics, now: o.Now, log: o.Log, started: o.Now(), kick: make(chan struct{}, 1),
		brokenKick: make(chan struct{}, 1), causes: map[connKey]*causeLine{}, series: map[string]*hostSeries{}}
	if o.Store != nil {
		s.repo = NewRepo(o.Store, o.Now)
	}
	codes := make([]string, len(causes))
	for i, c := range causes {
		codes[i] = c.Code
	}
	s.m.PrecreateErrorCauses(codes)
	s.settings.Store(&settingsState{s: DefaultSettings()})
	s.hosts.Store(&hostIndex{})
	return s
}

// Load reads the settings (stored settings that do not parse or validate → defaults, Settings reports them
// invalid) and puts the open incidents into the host series: they close by the usual rule without the warm-up and
// without an event at Load. When it fails, the evaluations load the open incidents before they open new ones.
func (s *Service) Load(ctx context.Context) error {
	if s.o.Store == nil {
		return errors.New("errorlog: no config store")
	}
	set, invalid, err := LoadSettings(ctx, s.o.Store)
	if err != nil {
		return err
	}
	if invalid {
		s.log.Error("errorlog: stored error settings are invalid; the defaults are used until the error settings are saved again")
	}
	s.settings.Store(&settingsState{s: set, invalid: invalid})
	s.loadBroken(ctx)
	if err := s.loadOpen(ctx); err != nil {
		return err
	}
	s.seed(ctx)
	return nil
}

// seed fills the minute buckets of the last 24 h before now from the hourly analytics rollups: each hour's requests
// and 5xx responses spread evenly over its minutes (the current hour over its minutes up to now). Only the baseline is
// seeded: the minutes a spike window can reach from the first evaluation on (the last window_minutes before now) stay
// empty, so an outage just before a restart never opens a spike from spread-out hourly data. Minutes after the start
// of an open incident are marked as incident minutes. On success spike detection needs no warm-up; without History or
// when the query fails the 30-minute warm-up stays.
func (s *Service) seed(ctx context.Context) {
	if s.o.History == nil {
		return
	}
	now := s.now()
	cur := now.UnixMilli() / minuteMS
	first := cur - seriesMinutes + 1
	set, _ := s.Settings()
	last := cur - int64(set.WindowMinutes) // the window of the first evaluation (minute cur+1) starts after it
	from := time.UnixMilli(first * minuteMS).UTC().Truncate(time.Hour)
	rows, err := s.o.History(ctx, from, now)
	if err != nil {
		s.log.Warn("errorlog: reading the traffic of the last 24 hours failed; spike detection starts after 30 minutes", "error", err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range rows {
		if r.HostID == "" || r.Requests <= 0 {
			continue
		}
		start := r.Hour / minuteMS
		end := min(start+60, cur)
		n := end - start
		if n <= 0 {
			continue
		}
		h := s.seriesFor(r.HostID)
		for i := range n {
			m := start + i
			if m < first || m > last {
				continue
			}
			b := &h.buckets[m%seriesMinutes]
			if b.minute != m {
				*b = bucket{minute: m}
			}
			b.requests = addCapped(b.requests, share(r.Requests, n, i))
			b.errors = addCapped(b.errors, share(r.Errors, n, i))
		}
	}
	for _, h := range s.series {
		if h.incident != nil {
			mark(h, h.incident.StartedAt.UnixMilli()/minuteMS, cur-1)
		}
	}
	s.seeded.Store(true)
}

// share is minute i's part of total spread over n minutes; the parts add up to total.
func share(total, n, i int64) int64 {
	p := total / n
	if i < total%n {
		p++
	}
	return p
}

func addCapped(a uint32, b int64) uint32 { return uint32(min(int64(a)+max(b, 0), int64(^uint32(0)))) }

// loadOpen puts the open incidents into the host series and sets openLoaded.
func (s *Service) loadOpen(ctx context.Context) error {
	open, err := s.repo.Open(ctx, s.o.Store.DB)
	if err != nil {
		return fmt.Errorf("load open error incidents: %w", err)
	}
	defer s.openLoaded.Store(true)
	cur := s.now().UnixMilli() / minuteMS
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.series {
		h.incident, h.quiet = nil, 0
	}
	for _, i := range open {
		h := s.seriesFor(i.HostID)
		inc := i
		h.incident, h.quiet, h.counted = &inc, 0, cur-1
	}
	return nil
}

// SetHosts takes the host names, the stream ports of the enabled stream hosts and the hosts that can spike (every
// non-stream host); the spike series of other hosts are dropped unless they have an open incident. A TCP and a UDP
// host may share a port and the error line has no protocol, so a shared port maps to the host with protocol tcp or
// both. It does not block: it is part of the proxy's onApplied hook.
func (s *Service) SetHosts(st hosts.State) {
	idx := &hostIndex{names: make(map[string]string, len(st.Hosts)), ports: map[int]string{}, spike: map[string]bool{},
		domains: map[string]string{}, honeypot: map[string]bool{}}
	proto := map[int]string{}
	for _, h := range st.Hosts {
		idx.names[h.ID] = h.Name
		if len(h.Domains) > 0 {
			idx.domains[h.ID] = h.Domains[0]
		}
		if h.Kind == kindHoneypot {
			idx.honeypot[h.ID] = true
		}
		if h.Kind != hosts.KindStream && h.ID != "" {
			idx.spike[h.ID] = true
		}
		if h.Kind != hosts.KindStream || !h.Enabled || h.Stream == nil {
			continue
		}
		if _, ok := idx.ports[h.Stream.Port]; !ok || proto[h.Stream.Port] == "udp" {
			idx.ports[h.Stream.Port] = h.ID
			proto[h.Stream.Port] = h.Stream.Protocol
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts.Store(idx)
	for id, h := range s.series {
		if !idx.spike[id] && h.incident == nil {
			delete(s.series, id)
			continue
		}
		if n := idx.names[id]; n != "" {
			h.name = n
		}
	}
}

// Serve reads error log datagrams from conn until ctx ends, then closes conn: 8 KiB per datagram, a queue of
// 4096 datagrams and at most 16 MiB.
func (s *Service) Serve(ctx context.Context, conn *net.UnixConn) {
	analytics.ServeDatagrams(ctx, conn, analytics.DatagramOptions{
		BufferSize: readBuffer,
		QueueSize:  readQueueSize,
		QueueBytes: readQueueBytes,
		Handle:     s.HandleDatagram,
		Dropped:    s.m.ErrorDropped,
		LogError:   func(_ string, err error) { s.logError("errorlog: read error log socket", err) },
	})
}

// Publish turns nginx.reload_failed, cert.order_failed and cert.expiring into one system row per host ID (none →
// one row without host); other types are ignored. It keeps the publisher contract: it is called under the proxy
// and certificate mutexes, so it only appends to the buffer under the service's own mutex and never blocks.
func (s *Service) Publish(e events.Event) {
	var cause string
	switch e.Type {
	case events.NginxReloadFailed:
		cause = "reload_failed"
		if e.Fields["stage"] == "config_test" {
			cause = "config_test_failed"
		}
	case events.CertOrderFailed:
		cause = "certificate_failed"
	case events.CertExpiring:
		cause = "certificate_expiring"
	default:
		return
	}
	ts := e.Time
	if ts.IsZero() {
		ts = s.now()
	}
	ids := e.HostIDs
	if len(ids) == 0 {
		ids = []string{""}
	}
	msg := cleanMessage(e.Message)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		s.emit(analytics.ErrorRow{TS: ts.UnixMilli(), HostID: id, Source: "system", Cause: cause, Message: msg})
	}
}

// Resolve does nothing: error rows are never resolved.
func (s *Service) Resolve(string, string) {}

// Settings returns the current settings and whether the stored settings were invalid at Load (until a save).
func (s *Service) Settings() (Settings, bool) {
	st := s.settings.Load()
	return st.s, st.invalid
}

// UpdateSettings validates and stores in, records the audit entry settings.errors_updated and applies the settings
// at once. Validation errors are *hosts.ValidationError. With dryRun it only validates and returns in.
func (s *Service) UpdateSettings(ctx context.Context, actor authz.Principal, ip string, in Settings, dryRun bool) (Settings, error) {
	if err := in.Validate(); err != nil {
		return Settings{}, err
	}
	if dryRun {
		return in, nil
	}
	if s.o.Store == nil {
		return Settings{}, errors.New("errorlog: no config store")
	}
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	before, _ := s.Settings()
	if err := SaveSettings(ctx, s.o.Store, in); err != nil {
		return Settings{}, err
	}
	s.settings.Store(&settingsState{s: in})
	if in.Broken != before.Broken {
		s.kickBroken()
	}
	if s.o.Audit != nil {
		if err := s.o.Audit.Record(context.WithoutCancel(ctx), actor, ip, "settings.errors_updated", "error_settings", "",
			map[string]any{"before": before, "after": in}); err != nil {
			s.log.Error("writing audit entry failed", "action", "settings.errors_updated", "error", err)
		}
	}
	return in, nil
}

// RunStore finalizes held rows every second and stores the buffer every 2 s or when it reaches 500 rows. When ctx
// ends it finalizes every held row and stores the buffer within 5 s.
func (s *Service) RunStore(ctx context.Context) {
	fin := time.NewTicker(finalizeEvery)
	defer fin.Stop()
	st := time.NewTicker(storeEvery)
	defer st.Stop()
	for {
		select {
		case <-ctx.Done():
			s.finalize(time.Time{})
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalStoreTimeout)
			s.flush(fctx, false)
			cancel()
			return
		case <-fin.C:
			s.finalize(s.now())
		case <-st.C:
			s.flush(ctx, true)
		case <-s.kick:
			s.flush(ctx, true)
		}
	}
}

// flush hands the buffer to the sink in chunks of storeBatch rows. A chunk that fails because ctx ended goes
// back into the buffer with the rest when requeue is set (the final store tries again); other failures drop the
// chunk (store_failed).
func (s *Service) flush(ctx context.Context, requeue bool) {
	s.mu.Lock()
	rows := s.buf
	s.buf = nil
	s.mu.Unlock()
	if s.sink == nil {
		return
	}
	for len(rows) > 0 {
		n := min(len(rows), storeBatch)
		err := s.sink.StoreErrors(ctx, rows[:n])
		if err == nil {
			rows = rows[n:]
			continue
		}
		if requeue && ctx.Err() != nil {
			s.requeue(rows)
			return
		}
		for range n {
			s.m.ErrorDropped("store_failed")
		}
		s.logError("errorlog: store error rows", err)
		rows = rows[n:]
	}
}

// requeue puts rows back in front of the buffer; rows beyond maxBuffer are dropped (buffer_full).
func (s *Service) requeue(rows []analytics.ErrorRow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := slices.Concat(rows, s.buf)
	if len(all) > maxBuffer {
		for range len(all) - maxBuffer {
			s.m.ErrorDropped("buffer_full")
		}
		all = all[:maxBuffer]
	}
	s.buf = all
}

// logError logs at most once per minute.
func (s *Service) logError(msg string, err error) {
	now := s.now().UnixMilli()
	last := s.lastLog.Load()
	if now-last < 60000 || !s.lastLog.CompareAndSwap(last, now) {
		return
	}
	s.log.Error(msg, "error", err)
}

// SetOnChange sets fn, called without a lock of the service after an error incident opened or closed. fn must not
// block. nil removes it.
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
