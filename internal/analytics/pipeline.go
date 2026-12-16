package analytics

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
)

const (
	saltPrefix    = "salt:"
	saltRotateMin = 5 // salts of past days are deleted from today 00:05 UTC
	saltTimeout   = 10 * time.Second
	readBuffer    = 256 << 10
	dayMS         = 86400000
)

// Salts hands out the visitor hash salt of a UTC day (an_kv key salt:<yyyy-mm-dd>).
// Salts are created only for today; a row of a past day without salt uses today's.
type Salts struct {
	w   *Writer
	now func() time.Time

	mu    sync.Mutex
	cache map[string][]byte // day → salt used for rows of that day
}

func NewSalts(w *Writer, now func() time.Time) *Salts {
	if now == nil {
		now = time.Now
	}
	return &Salts{w: w, now: now, cache: map[string][]byte{}}
}

func utcDay(t time.Time) string { return t.UTC().Format(time.DateOnly) }

// For returns the salt for a row with timestamp ts (unix ms).
func (s *Salts) For(ts int64) ([]byte, error) {
	today := utcDay(s.now())
	day := utcDay(time.UnixMilli(ts))
	if day > today {
		day = today
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if salt, ok := s.cache[day]; ok {
		return salt, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), saltTimeout)
	defer cancel()

	if day != today {
		salt, err := s.read(ctx, day)
		if err != nil {
			return nil, err
		}
		if salt == nil {
			if salt, err = s.today(ctx, today); err != nil {
				return nil, err
			}
		}
		s.cache[day] = salt
		return salt, nil
	}
	salt, err := s.today(ctx, today)
	if err != nil {
		return nil, err
	}
	s.cache[day] = salt
	return salt, nil
}

// today returns today's salt from the cache or the database and creates it if missing.
func (s *Salts) today(ctx context.Context, today string) ([]byte, error) {
	if salt, ok := s.cache[today]; ok {
		return salt, nil
	}
	salt, err := s.read(ctx, today)
	if err != nil || salt != nil {
		if salt != nil {
			s.cache[today] = salt
		}
		return salt, err
	}
	fresh := make([]byte, 32)
	if _, err := rand.Read(fresh); err != nil {
		return nil, err
	}
	key := saltPrefix + today
	err = s.w.Exec(ctx, func(ctx context.Context, tx *sql.Tx) error {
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
			return fmt.Errorf("salt %s: %w", today, err)
		}
		salt = b
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("create salt: %w", err)
	}
	s.cache[today] = salt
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

// Rotate deletes the salts of past days once it is 00:05 UTC or later.
func (s *Salts) Rotate(ctx context.Context) error {
	now := s.now().UTC()
	if now.Hour() == 0 && now.Minute() < saltRotateMin {
		return nil
	}
	today := utcDay(now)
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

// Pipeline turns access log datagrams into metrics and stored rows.
type Pipeline struct {
	w     *Writer
	geo   *GeoIP
	m     *metrics.Metrics
	salts *Salts
	now   func() time.Time
	log   *slog.Logger

	hosts    atomic.Pointer[Snapshot]
	settings atomic.Pointer[Settings]
	lastLog  atomic.Int64 // unix ms of the last logged error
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

// Handle processes one datagram.
func (p *Pipeline) Handle(b []byte) {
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
	p.m.IngestLine()
	label := r.HostID
	if label == "" {
		label = metrics.DefaultHost
	}
	p.m.ObserveRequest(label, r.Status, float64(r.RequestMS)/1000, r.BytesOut, r.BytesIn, r.UpstreamError)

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
	geo.Country = clean(geo.Country, maxField)
	geo.Region = clean(geo.Region, maxField)
	geo.City = clean(geo.City, maxField)
	geo.ASNOrg = clean(geo.ASNOrg, maxField)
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

	switch level {
	case "full":
		row.IP = ip
	case "anonymous":
		row.IP, row.IPState = TruncateIP(r.IP), 1
	case "no_ip":
		row.IPState = 2
	default: // anonymize_after
		row.IP = ip
		row.IPAnonAt = r.TS + int64(settings.AnonymizeDays)*dayMS
	}
	p.w.Enqueue(row)
}

// Serve reads datagrams from conn until ctx ends, then closes conn.
func (p *Pipeline) Serve(ctx context.Context, conn *net.UnixConn) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	buf := make([]byte, readBuffer)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			p.logError("analytics: read access log socket", err)
			continue
		}
		p.Handle(buf[:n])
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
