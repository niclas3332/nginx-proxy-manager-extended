package analytics

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
)

const (
	saltPrefix     = "salt:"
	saltRotateMin  = 5  // salts of past days are deleted from today 00:05 UTC
	saltTomorrowAt = 55 // from 23:55 UTC Rotate also prepares tomorrow's salt
	saltTimeout    = 10 * time.Second
	saltErrPause   = 30 * time.Second // For returns the last error at once for this long
	readBuffer     = 256 << 10
	readErrPause   = 100 * time.Millisecond
	readQueueSize  = 65536    // datagrams read from the socket and not handled yet
	readQueueBytes = 64 << 20 // and their bytes
	drainTimeout   = 5 * time.Second
	dayMS          = 86400000
)

// Salts hands out the visitor hash salt of a UTC day (an_kv key salt:<yyyy-mm-dd>).
// Salts are created only for today and tomorrow; a row of a past day without
// salt uses today's.
type Salts struct {
	w   *Writer
	now func() time.Time

	mu       sync.Mutex
	cache    map[string][]byte // day → salt used for rows of that day
	errUntil time.Time         // wall clock; until then For returns lastErr on a cache miss
	lastErr  error
}

func NewSalts(w *Writer, now func() time.Time) *Salts {
	if now == nil {
		now = time.Now
	}
	return &Salts{w: w, now: now, cache: map[string][]byte{}}
}

func utcDay(t time.Time) string { return t.UTC().Format(time.DateOnly) }

// For returns the salt for a row with timestamp ts (unix ms). It normally
// answers from the cache, because Rotate prepares today's and tomorrow's salt.
// With a cold cache it does a short database read; only when today's salt
// does not exist yet (Rotate has not run) it creates it through Writer.Exec.
// After an error it returns that error at once for 30 s, so the socket reader
// does not wait for a failing database again and again.
func (s *Salts) For(ts int64) ([]byte, error) {
	today := utcDay(s.now())
	day := utcDay(time.UnixMilli(ts))
	if day > today {
		day = today
	}
	s.mu.Lock()
	salt, ok := s.cache[day]
	if !ok && time.Now().Before(s.errUntil) {
		err := s.lastErr
		s.mu.Unlock()
		return nil, err
	}
	s.mu.Unlock()
	if ok {
		return salt, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), saltTimeout)
	defer cancel()
	var err error
	if day != today {
		salt, err = s.read(ctx, day)
		if err == nil && salt == nil {
			salt, err = s.ensure(ctx, today)
		}
	} else {
		salt, err = s.ensure(ctx, today)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.errUntil, s.lastErr = time.Now().Add(saltErrPause), err
		return nil, err
	}
	if old, ok := s.cache[day]; ok {
		return old, nil
	}
	s.cache[day] = salt
	return salt, nil
}

// ensure returns the salt of day from the cache or the database and creates
// it if missing. It does not hold s.mu while it waits for the database.
func (s *Salts) ensure(ctx context.Context, day string) ([]byte, error) {
	s.mu.Lock()
	salt, ok := s.cache[day]
	s.mu.Unlock()
	if ok {
		return salt, nil
	}
	salt, err := s.read(ctx, day)
	if err != nil {
		return nil, err
	}
	if salt == nil {
		if salt, err = s.create(ctx, day); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errUntil, s.lastErr = time.Time{}, nil
	if old, ok := s.cache[day]; ok {
		return old, nil
	}
	s.cache[day] = salt
	return salt, nil
}

// create stores a new random salt for day unless one exists and returns the stored one.
func (s *Salts) create(ctx context.Context, day string) ([]byte, error) {
	fresh := make([]byte, 32)
	if _, err := rand.Read(fresh); err != nil {
		return nil, err
	}
	key := saltPrefix + day
	var salt []byte
	err := s.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.w.db.Rebind("INSERT INTO an_kv (key, value) VALUES (?, ?) ON CONFLICT (key) DO NOTHING"),
			key, hex.EncodeToString(fresh)); err != nil {
			return err
		}
		var v string
		if err := tx.QueryRowContext(ctx, s.w.db.Rebind("SELECT value FROM an_kv WHERE key = ?"), key).Scan(&v); err != nil {
			return err
		}
		b, err := hex.DecodeString(v)
		if err != nil {
			return fmt.Errorf("salt %s: %w", day, err)
		}
		salt = b
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("create salt: %w", err)
	}
	return salt, nil
}

// read returns the stored salt of day, or nil if there is none.
func (s *Salts) read(ctx context.Context, day string) ([]byte, error) {
	var v string
	err := s.w.db.R.QueryRowContext(ctx, s.w.db.Rebind("SELECT value FROM an_kv WHERE key = ?"), saltPrefix+day).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read salt: %w", err)
	}
	b, err := hex.DecodeString(v)
	if err != nil {
		return nil, fmt.Errorf("salt %s: %w", day, err)
	}
	return b, nil
}

// Rotate prepares today's salt and, from 23:55 UTC, tomorrow's, so For
// normally answers from the cache. From 00:05 UTC it also deletes the salts of
// past days. Call it once before Pipeline.Serve starts and then every minute.
func (s *Salts) Rotate(ctx context.Context) error {
	now := s.now().UTC()
	today := utcDay(now)
	days := []string{today}
	if now.Hour() == 23 && now.Minute() >= saltTomorrowAt {
		days = append(days, utcDay(now.AddDate(0, 0, 1)))
	}
	for _, d := range days {
		if _, err := s.ensure(ctx, d); err != nil {
			return fmt.Errorf("prepare salt: %w", err)
		}
	}
	if now.Hour() == 0 && now.Minute() < saltRotateMin {
		return nil
	}
	err := s.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, s.w.db.Rebind("DELETE FROM an_kv WHERE key LIKE 'salt:%' AND key < ?"), saltPrefix+today)
		return err
	})
	if err != nil {
		return fmt.Errorf("rotate salts: %w", err)
	}
	s.mu.Lock()
	for day := range s.cache {
		if day < today {
			delete(s.cache, day)
		}
	}
	s.mu.Unlock()
	return nil
}

// cleanGeo applies the stored-string rules to a GeoIP result.
func cleanGeo(g Geo) Geo {
	g.Country = clean(g.Country, maxField)
	g.Region = clean(g.Region, maxField)
	g.City = clean(g.City, maxField)
	g.ASNOrg = clean(g.ASNOrg, maxField)
	return g
}

// UpstreamObserver gets every request that reached (or tried to reach) an upstream. It runs on the
// pipeline worker and must not block.
type UpstreamObserver interface {
	ObserveUpstream(hostID string, ts int64, upstreamError bool, upstreamMS int64)
}

// RequestObserver gets every parsed request before privacy and storage are applied. Observe runs on the
// pipeline worker: it must not block and must not keep r. It may set r.Rule (the scanner), which is stored.
type RequestObserver interface{ Observe(r *Request) }

// Pipeline turns access log datagrams into metrics and stored rows.
type Pipeline struct {
	w     *Writer
	geo   *GeoIP
	m     *metrics.Metrics
	salts *Salts
	now   func() time.Time
	log   *slog.Logger

	hosts     atomic.Pointer[Snapshot]
	settings  atomic.Pointer[Settings]
	live      atomic.Pointer[Live]
	upstream  atomic.Pointer[UpstreamObserver]
	observers atomic.Pointer[[]RequestObserver]
	own       atomic.Pointer[[]netip.Prefix] // own prefixes (SetOwn): TrafficOwn
	lastLog   atomic.Int64                   // unix ms of the last logged error
}

// NewPipeline creates a pipeline. w nil means analytics storage is off: only metrics are counted.
func NewPipeline(w *Writer, geo *GeoIP, m *metrics.Metrics, salts *Salts, now func() time.Time, log *slog.Logger) *Pipeline {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	p := &Pipeline{w: w, geo: geo, m: m, salts: salts, now: now, log: log}
	def := DefaultSettings()
	p.settings.Store(&def)
	p.hosts.Store(&Snapshot{})
	return p
}

// SetHosts swaps the host snapshot.
func (p *Pipeline) SetHosts(s *Snapshot) {
	if s == nil {
		s = &Snapshot{}
	}
	p.hosts.Store(s)
}

// SetSettings swaps the global analytics settings.
func (p *Pipeline) SetSettings(s Settings) { p.settings.Store(&s) }

// SetLive sets the live stream hub that Handle publishes every stored row to.
func (p *Pipeline) SetLive(l *Live) { p.live.Store(l) }

// SetUpstreamObserver sets the observer that Handle reports upstream requests to; nil = none.
func (p *Pipeline) SetUpstreamObserver(o UpstreamObserver) {
	if o == nil {
		p.upstream.Store(nil)
		return
	}
	p.upstream.Store(&o)
}

// SetRequestObservers sets the observers that Handle passes every parsed request to; none = nil.
func (p *Pipeline) SetRequestObservers(obs ...RequestObserver) {
	if len(obs) == 0 {
		p.observers.Store(nil)
		return
	}
	obs = slices.Clone(obs)
	p.observers.Store(&obs)
}

// Handle processes one datagram.
func (p *Pipeline) Handle(b []byte) {
	p.m.IngestLine()
	l, err := ParseDatagram(b)
	if err != nil {
		p.m.IngestDropped("parse")
		return
	}
	hosts := p.hosts.Load()
	r, err := Normalize(l, hosts)
	if err != nil {
		p.m.IngestDropped("parse")
		return
	}
	Classify(&r, hosts, p.Own())
	label := r.HostID
	if label == "" {
		label = metrics.DefaultHost
	} else if _, ok := hosts.Hosts[label]; hosts == nil || !ok {
		label = metrics.UnknownHost // one label for all of them, not one per ID until the next SetHosts
	}
	// a long-lived request (WebSocket, server-sent events) counts, but its time is how long it stayed open: no
	// response time for the duration histogram and the passive uptime check
	seconds, upstreamMS := float64(r.RequestMS)/1000, r.UpstreamMS
	if r.LongLived {
		seconds, upstreamMS = -1, -1
	}
	p.m.ObserveRequest(label, r.Status, seconds, r.BytesOut, r.BytesIn, r.UpstreamError)
	if r.HostID != "" && (r.UpstreamStatus != 0 || r.UpstreamError) {
		if o := p.upstream.Load(); o != nil {
			(*o).ObserveUpstream(r.HostID, r.TS, r.UpstreamError, upstreamMS)
		}
	}
	if obs := p.observers.Load(); obs != nil {
		for _, o := range *obs {
			o.Observe(&r)
		}
	}

	if p.w == nil {
		return
	}
	settings := *p.settings.Load()
	level := hosts.Level(r.HostID, settings)
	if level == "off" {
		return
	}
	client := ClassifyUA(r.UA)
	if client.Bot && settings.Bots == "drop" {
		return
	}

	var geo Geo
	if p.geo != nil {
		geo = p.geo.Lookup(r.IP)
	}
	geo = cleanGeo(geo)
	if geo.Country == "" {
		geo.Country = r.CFCountry // set only when the request came through a trusted proxy
	}

	row := Row{Request: r, Geo: geo, Client: client}
	ip := r.IP.String()
	if p.salts != nil {
		salt, err := p.salts.For(r.TS)
		if err != nil {
			p.m.IngestDropped("write")
			p.logError("analytics: visitor salt unavailable, line dropped", err)
			return
		}
		row.Visitor = VisitorHash(salt, ip, r.UA, r.Domain)
	}

	// the client address an untrusted proxy named gets exactly the treatment of the IP
	fwd := ""
	if r.ForwardedIP.IsValid() {
		fwd = r.ForwardedIP.String()
	}
	switch level {
	case "full":
		row.IP, row.FwdIP = ip, fwd
	case "anonymous":
		row.IP, row.IPState = TruncateIP(r.IP), 1
		if fwd != "" {
			row.FwdIP = TruncateIP(r.ForwardedIP)
		}
	case "no_ip":
		row.IPState = 2
	default: // anonymize_after
		row.IP, row.FwdIP = ip, fwd
		row.IPAnonAt = r.TS + int64(settings.AnonymizeDays)*dayMS
	}
	if row.FwdIP != "" {
		row.FwdKind = r.Forwarded
	}
	// The live stream gets exactly the rows that are stored, with the privacy level applied.
	if l := p.live.Load(); l != nil && l.Active() {
		l.Publish(row.RequestRow())
	}
	p.w.Enqueue(row)
}

// Serve reads access log datagrams from conn until ctx ends, then closes conn (see ServeDatagrams):
// 256 KiB per datagram, a queue of 65536 datagrams and at most 64 MiB.
func (p *Pipeline) Serve(ctx context.Context, conn *net.UnixConn) {
	ServeDatagrams(ctx, conn, DatagramOptions{
		BufferSize: readBuffer,
		QueueSize:  readQueueSize,
		QueueBytes: readQueueBytes,
		Handle:     p.Handle,
		Dropped: func(reason string) {
			p.m.IngestLine()
			p.m.IngestDropped(reason)
		},
		LogError: func(_ string, err error) { p.logError("analytics: read access log socket", err) },
	})
}

// DatagramOptions configures ServeDatagrams.
type DatagramOptions struct {
	BufferSize int                         // read buffer per datagram
	QueueSize  int                         // datagrams waiting for Handle
	QueueBytes int64                       // and their bytes
	Handle     func(b []byte)              // runs on one worker goroutine
	Dropped    func(reason string)         // "queue_full" | "shutdown"
	LogError   func(msg string, err error) // read errors (rate-limited by the caller)
}

// ServeDatagrams reads datagrams from conn until ctx ends, then closes conn.
// The read loop only copies each datagram into a queue (o.QueueSize
// datagrams, at most o.QueueBytes bytes), so the socket is emptied fast even
// when a datagram takes long to handle; one worker goroutine runs o.Handle. A
// full queue drops the datagram (reason queue_full). After ctx ends,
// ServeDatagrams waits up to 5 s for the worker to handle the queued
// datagrams; the rest is counted as dropped (reason shutdown). It returns only
// after the worker has stopped.
func ServeDatagrams(ctx context.Context, conn *net.UnixConn, o DatagramOptions) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	queue := make(chan []byte, o.QueueSize)
	var queuedBytes atomic.Int64
	var abort atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for b := range queue {
			queuedBytes.Add(-int64(len(b)))
			if abort.Load() {
				o.Dropped("shutdown")
				continue
			}
			o.Handle(b)
		}
	}()
	defer func() {
		close(queue)
		t := time.NewTimer(drainTimeout)
		defer t.Stop()
		select {
		case <-done:
		case <-t.C:
			abort.Store(true)
			<-done // at most the datagram in Handle now is still handled
		}
	}()

	buf := make([]byte, o.BufferSize)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			o.LogError("read socket", err)
			time.Sleep(readErrPause)
			continue
		}
		if queuedBytes.Add(int64(n)) > o.QueueBytes {
			queuedBytes.Add(-int64(n))
			o.Dropped("queue_full")
			continue
		}
		select {
		case queue <- bytes.Clone(buf[:n]):
		default:
			queuedBytes.Add(-int64(n))
			o.Dropped("queue_full")
		}
	}
}

// logError logs at most once per minute.
func (p *Pipeline) logError(msg string, err error) {
	now := p.now().UnixMilli()
	last := p.lastLog.Load()
	if now-last < 60000 || !p.lastLog.CompareAndSwap(last, now) {
		return
	}
	p.log.Error(msg, "error", err)
}
