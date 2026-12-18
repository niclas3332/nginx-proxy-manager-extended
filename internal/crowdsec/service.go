package crowdsec

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	settingsKey = "crowdsec.settings"
	keyKey      = "crowdsec.key"
	keyAAD      = "crowdsec_bouncer_key"

	maxURLLen    = 512
	maxKeyLen    = 512
	defaultPoll  = 10
	minPoll      = 10
	maxPoll      = 300
	maxBackoff   = 5 * time.Minute
	eventAfter   = 5 * time.Minute // failing syncs this long publish crowdsec.lapi_unreachable
	checkTimeout = 15 * time.Second
	idleWait     = time.Minute   // disabled or key rejected: local expiry runs, the LAPI is not asked
	fullResync   = 6 * time.Hour // a full sync this often, so deltas cannot drift (LAPI database recreated, cut answer)
	settingsPath = "/settings#crowdsec"
)

// Origins are the decision origins a bouncer can filter by (Ruling 26).
var Origins = []string{"crowdsec", "cscli", "CAPI", "lists", "console"}

// ErrDisabled is returned by SyncNow while CrowdSec is off.
var ErrDisabled = errors.New("crowdsec disabled")

// ErrRateLimited is returned by SyncNow above 6 calls per minute.
var ErrRateLimited = errors.New("too many sync requests, wait a minute")

// errKeyUnreadable: CrowdSec is on but the stored bouncer key cannot be opened (another master key, damaged value).
var errKeyUnreadable = classError("bouncer key unreadable; save the key again")

const (
	syncNowLimit  = 6
	syncNowWindow = time.Minute
)

// CheckError is the error of SaveSettings when the LAPI check failed; Class is a fixed ErrorClass text.
type CheckError struct{ Class string }

func (e *CheckError) Error() string { return "the CrowdSec LAPI check failed: " + e.Class }

// Settings are the bouncer settings (kv crowdsec.settings). The bouncer key is stored apart, sealed.
type Settings struct {
	Enabled     bool     `json:"enabled"`
	LAPIURL     string   `json:"lapi_url"`
	PollSeconds int      `json:"poll_seconds"`
	Origins     []string `json:"origins"`
}

// DefaultSettings are the settings until an admin saves others: off, poll every 10 s, all origins.
func DefaultSettings() Settings {
	return Settings{PollSeconds: defaultPoll, Origins: []string{}}
}

// Status is the state of the bouncer.
type Status struct {
	State         string         `json:"state"` // off | starting | ok | failing
	LastSyncAt    int64          `json:"last_sync_at"`
	LastSuccessAt int64          `json:"last_success_at"`
	LastError     string         `json:"last_error"`
	Decisions     int            `json:"decisions"`
	Addresses     int            `json:"addresses"`
	Skipped       map[string]int `json:"skipped"` // reason → count of current decisions
}

// DecisionView is one current decision for the decisions list.
type DecisionView struct {
	ID         int64  `json:"id"`
	Origin     string `json:"origin"`
	Scenario   string `json:"scenario"`
	Scope      string `json:"scope"`
	Value      string `json:"value"`
	Until      int64  `json:"until"`
	Applied    bool   `json:"applied"`
	SkipReason string `json:"skip_reason"`
}

// Blocker decides which addresses may be blocked (scanner.Service: never-block set, Ruling 25).
type Blocker interface{ Blockable(netip.Addr) bool }

type Options struct {
	Store   *store.Store
	Box     *secretbox.Box
	Dir     string  // absolute: <RunDir>/blocks-cs
	Blocker Blocker // nil = only the built-in protection (loopback, unspecified, multicast)
	Events  events.Publisher
	Metrics *metrics.Metrics
	HTTP    *http.Client // nil = NewHTTPClient()
	Version string
	Now     func() time.Time
	Log     *slog.Logger
}

// Service syncs CrowdSec decisions into marker files.
type Service struct {
	o    Options
	m    *metrics.Metrics
	ev   events.Publisher
	now  func() time.Time
	log  *slog.Logger
	wake chan struct{}

	mu          sync.Mutex
	loaded      bool
	set         Settings
	key         string
	gen         uint64 // bumped by every saved settings change
	force       bool   // SyncNow: a full sync now, also after a rejected key
	tab         *table
	synced      bool      // the table holds the answer of a successful full sync
	lastFull    time.Time // last successful full sync
	needFull    bool
	cancelSync  context.CancelFunc // ends the running LAPI request (SaveSettings)
	keyRejected bool
	failures    int
	failSince   time.Time
	published   bool        // crowdsec.lapi_unreachable is open
	syncReqs    []time.Time // SyncNow calls of the last minute
	st          Status
	scopes      map[string]int

	// owned by the Run goroutine (step)
	files    map[netip.Addr]struct{} // addresses with marker files
	dirDirty bool                    // the next file work syncs the whole directory
	cleared  bool                    // the directory was emptied for the disabled state

	lastErrLog atomic.Int64
}

// New creates the service; Load reads the settings.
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
	if o.HTTP == nil {
		o.HTTP = NewHTTPClient()
	}
	return &Service{o: o, m: o.Metrics, ev: o.Events, now: o.Now, log: o.Log, wake: make(chan struct{}, 1),
		set: DefaultSettings(), tab: newTable(), needFull: true, st: Status{State: "off", Skipped: map[string]int{}},
		scopes: map[string]int{}}
}

// Load reads the settings and the key and prepares the block directory before nginx starts: with CrowdSec off it
// is emptied; with CrowdSec on the existing files stay until the first successful full sync (fail closed).
func (s *Service) Load(ctx context.Context) error {
	if !filepath.IsAbs(s.o.Dir) {
		return errors.New("crowdsec: the block directory must be an absolute path")
	}
	set, key, _, err := s.read(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.set, s.key, s.loaded = set, key, true
	if set.Enabled {
		s.st.State = "starting"
	}
	s.mu.Unlock()
	if err := ensureDir(s.o.Dir); err != nil {
		return err
	}
	if !set.Enabled {
		if err := syncDir(s.o.Dir, nil); err != nil {
			return err
		}
		s.files, s.cleared = nil, true
		return nil
	}
	s.pruneKept()
	return nil
}

// pruneKept runs while the files of the last run are kept (before the first successful full sync): it removes the
// marker files of addresses that may no longer be blocked (the never-block set can have grown since) and counts
// the rest for the status. Runs in Load and in the Run goroutine only.
func (s *Service) pruneKept() {
	ents, err := os.ReadDir(s.o.Dir)
	if err != nil {
		s.logError("crowdsec: reading the block directory failed", err)
		return
	}
	kept := map[netip.Addr]struct{}{}
	var errs []error
	for _, e := range ents {
		a, err := netip.ParseAddr(e.Name())
		if err != nil {
			continue
		}
		a = a.WithZone("").Unmap()
		if builtinProtected(a) || !s.blockable(a) {
			errs = append(errs, remove(filepath.Join(s.o.Dir, e.Name())))
			continue
		}
		kept[a] = struct{}{}
	}
	if err := errors.Join(errs...); err != nil {
		s.logError("crowdsec: removing block files of never-blocked addresses failed", err)
	}
	s.mu.Lock()
	s.st.Addresses = len(kept)
	s.mu.Unlock()
}

// read returns the stored settings, the plain key ("" when none or unreadable) and whether the stored settings are
// invalid (then the defaults, CrowdSec off, are returned).
func (s *Service) read(ctx context.Context) (Settings, string, bool, error) {
	set := DefaultSettings()
	raw, ok, err := s.o.Store.KVGet(ctx, settingsKey)
	if err != nil {
		return Settings{}, "", false, fmt.Errorf("crowdsec: read settings: %w", err)
	}
	invalidStored := false
	if ok {
		var v Settings
		if json.Unmarshal([]byte(raw), &v) != nil {
			invalidStored = true
		} else if n, err := v.normalize(); err != nil {
			invalidStored = true
		} else {
			set = n
		}
		if invalidStored {
			s.log.Error("crowdsec: the stored settings are invalid; CrowdSec is off until its settings are saved again")
		}
	}
	sealed, ok, err := s.o.Store.KVGet(ctx, keyKey)
	if err != nil {
		return Settings{}, "", false, fmt.Errorf("crowdsec: read key: %w", err)
	}
	key := ""
	if ok && sealed != "" {
		b, err := s.o.Box.Open(sealed, keyAAD)
		if err != nil {
			s.log.Error("crowdsec: the stored bouncer key cannot be opened; save a new key in the CrowdSec settings")
		} else {
			key = string(b)
		}
	}
	return set, key, invalidStored, nil
}

func invalid(field, reason string) error { return &hosts.ValidationError{Field: field, Reason: reason} }

// normalize validates v (Ruling 26) and returns the settings to store. Errors are *hosts.ValidationError.
func (v Settings) normalize() (Settings, error) {
	out := Settings{Enabled: v.Enabled, LAPIURL: strings.TrimSpace(v.LAPIURL), PollSeconds: v.PollSeconds, Origins: []string{}}
	if out.PollSeconds == 0 {
		out.PollSeconds = defaultPoll
	}
	if out.PollSeconds < minPoll || out.PollSeconds > maxPoll {
		return Settings{}, invalid("poll_seconds", "must be between 10 and 300")
	}
	if out.LAPIURL == "" {
		if out.Enabled {
			return Settings{}, invalid("lapi_url", "is required when CrowdSec is enabled")
		}
	} else {
		u, err := url.Parse(out.LAPIURL)
		switch {
		case len(out.LAPIURL) > maxURLLen || strings.ContainsFunc(out.LAPIURL, func(r rune) bool { return r < 0x21 || r == 0x7f }):
			return Settings{}, invalid("lapi_url", "must be at most 512 characters without spaces or control characters")
		case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.Opaque != "":
			return Settings{}, invalid("lapi_url", "must be an http or https URL such as http://crowdsec:8080")
		case u.User != nil:
			return Settings{}, invalid("lapi_url", "must not contain a user name or password")
		case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(out.LAPIURL, "?#"):
			return Settings{}, invalid("lapi_url", "must not have a query or fragment")
		}
		if p := u.Port(); p != "" {
			if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
				return Settings{}, invalid("lapi_url", "has an invalid port")
			}
		}
	}
	for i, o := range v.Origins {
		k := slices.IndexFunc(Origins, func(x string) bool { return strings.EqualFold(x, strings.TrimSpace(o)) })
		if k < 0 {
			return Settings{}, invalid(fmt.Sprintf("origins[%d]", i), "must be one of crowdsec, cscli, CAPI, lists, console")
		}
		if !slices.Contains(out.Origins, Origins[k]) {
			out.Origins = append(out.Origins, Origins[k])
		}
	}
	return out, nil
}

// validKey reports whether k is 1–512 printable ASCII characters without spaces.
func validKey(k string) bool {
	if k == "" || len(k) > maxKeyLen {
		return false
	}
	for i := 0; i < len(k); i++ {
		if k[i] < 0x21 || k[i] > 0x7e {
			return false
		}
	}
	return true
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// InsecureTransport reports whether u is an http URL whose host is not loopback, private or a single-label name
// (the UI warns: the bouncer key then crosses the network in plain text).
func InsecureTransport(u string) bool {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "http" {
		return false
	}
	h := p.Hostname()
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		return !(a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || cgnat.Contains(a))
	}
	return strings.Contains(h, ".") && !strings.HasSuffix(h, ".local") && !strings.HasSuffix(h, ".internal") &&
		!strings.HasSuffix(h, ".lan") && !strings.HasSuffix(h, ".home.arpa")
}

// Settings returns the stored settings and whether a bouncer key is stored.
func (s *Service) Settings(ctx context.Context) (Settings, bool, error) {
	set, keySet, _, err := s.SettingsState(ctx)
	return set, keySet, err
}

// SettingsState is Settings plus storedInvalid: the stored settings could not be read, CrowdSec is off until valid
// settings are saved.
func (s *Service) SettingsState(ctx context.Context) (set Settings, keySet, storedInvalid bool, err error) {
	set, key, storedInvalid, err := s.read(ctx)
	return set, key != "", storedInvalid, err
}

// SaveSettings validates v (Ruling 26) and the key (nil = keep, "" = clear, else replace), checks the LAPI with
// GET /v1/decisions when the result is enabled and check is set (a failure is a *CheckError), and stores both
// unless dryRun. It returns the settings before and after (never the key) and whether the key changed. A stored
// change makes the next sync a full one and ends a rejected-key pause.
func (s *Service) SaveSettings(ctx context.Context, v Settings, key *string, check, dryRun bool) (before, after Settings, keyChanged bool, err error) {
	after, err = v.normalize()
	if err != nil {
		return Settings{}, Settings{}, false, err
	}
	if key != nil && *key != "" && !validKey(strings.TrimSpace(*key)) {
		return Settings{}, Settings{}, false, invalid("key", "must be 1 to 512 printable characters without spaces")
	}
	before, oldKey, _, err := s.read(ctx)
	if err != nil {
		return Settings{}, Settings{}, false, err
	}
	newKey := oldKey
	if key != nil {
		newKey = strings.TrimSpace(*key)
	}
	keyChanged = newKey != oldKey
	if after.Enabled && newKey == "" {
		return Settings{}, Settings{}, false, invalid("key", "is required when CrowdSec is enabled (cscli bouncers add npme)")
	}
	if after.Enabled && check {
		cctx, cancel := context.WithTimeout(ctx, checkTimeout)
		err := (&Client{BaseURL: after.LAPIURL, Key: newKey, Version: s.o.Version, Origins: after.Origins, HTTP: s.o.HTTP}).Check(cctx)
		cancel()
		if err != nil {
			return Settings{}, Settings{}, false, &CheckError{Class: ErrorClass(err)}
		}
	}
	if dryRun {
		return before, after, keyChanged, nil
	}
	raw, err := json.Marshal(after)
	if err != nil {
		return Settings{}, Settings{}, false, err
	}
	sealed := ""
	if keyChanged && newKey != "" {
		if sealed, err = s.o.Box.Seal([]byte(newKey), keyAAD); err != nil {
			return Settings{}, Settings{}, false, err
		}
	}
	if err := s.store(ctx, string(raw), keyChanged, sealed); err != nil {
		return Settings{}, Settings{}, false, err
	}
	s.mu.Lock()
	s.set, s.key, s.loaded = after, newKey, true
	s.gen++
	if s.cancelSync != nil { // a request with the old settings would hold the change up to 60 s
		s.cancelSync()
	}
	s.needFull, s.keyRejected, s.failures = true, false, 0
	if after.Enabled && s.st.State == "off" {
		s.st.State = "starting"
	}
	// A new key or Local API: the old outage (and its open event, maybe "key rejected") is about the old settings.
	resolve := false
	if keyChanged || before.LAPIURL != after.LAPIURL {
		resolve = s.published
		s.failSince, s.published = time.Time{}, false
	}
	s.mu.Unlock()
	if resolve {
		s.ev.Resolve(events.CrowdSecLAPIUnreachable, "lapi")
	}
	s.signal()
	return before, after, keyChanged, nil
}

func (s *Service) store(ctx context.Context, raw string, keyChanged bool, sealed string) error {
	st := s.o.Store
	tx, err := st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := st.KVSetTx(ctx, tx, settingsKey, raw); err != nil {
		return err
	}
	if keyChanged {
		if err := setOrDelete(ctx, st, tx, sealed); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func setOrDelete(ctx context.Context, st *store.Store, tx *sql.Tx, sealed string) error {
	if sealed == "" {
		_, err := tx.ExecContext(ctx, st.Rebind("DELETE FROM kv WHERE key = ?"), keyKey)
		return err
	}
	return st.KVSetTx(ctx, tx, keyKey, sealed)
}

// Nudge asks Run for a step now, without waiting: the scanner's never-block set changed, so the files of
// addresses that became protected go away at once instead of at the next poll.
func (s *Service) Nudge() { s.signal() }

func (s *Service) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Status returns the state of the bouncer.
func (s *Service) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	st.Skipped = make(map[string]int, len(s.st.Skipped))
	for k, v := range s.st.Skipped {
		st.Skipped[k] = v
	}
	return st
}

// MetricsState is the input of the CrowdSec gauges.
func (s *Service) MetricsState() metrics.CrowdSecState {
	s.mu.Lock()
	defer s.mu.Unlock()
	scopes := make(map[string]int, len(s.scopes))
	for k, v := range s.scopes {
		scopes[k] = v
	}
	return metrics.CrowdSecState{Decisions: scopes, Addresses: s.st.Addresses, LastSuccess: float64(s.st.LastSuccessAt) / 1000}
}

// Decisions lists the current decisions, newest (highest ID) first; ip "" = all, else the decisions that cover ip.
// truncated reports that more than limit decisions match. With ip, a range decision that blocks other addresses but
// never ip (a protected address) is shown as not applied with reason protected.
func (s *Service) Decisions(ip string, limit int) (list []DecisionView, truncated bool) {
	var addr netip.Addr
	if ip != "" {
		a, err := netip.ParseAddr(ip)
		if err != nil {
			return []DecisionView{}, false
		}
		addr = a.WithZone("").Unmap()
	}
	s.mu.Lock()
	ids := make([]int64, 0, len(s.tab.byID))
	for id, x := range s.tab.byID {
		if ip == "" || (x.prefix.IsValid() && x.prefix.Contains(addr)) || (!x.prefix.IsValid() && x.d.Value == ip) {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, func(a, b int64) int { return cmp.Compare(b, a) })
	if len(ids) > limit {
		ids, truncated = ids[:limit], true
	}
	list = make([]DecisionView, 0, len(ids))
	for _, id := range ids {
		x := s.tab.byID[id]
		skip := x.skip
		if skip == "" && addr.IsValid() && (builtinProtected(addr) || !s.blockable(addr)) {
			skip = SkipProtected
		}
		list = append(list, DecisionView{ID: id, Origin: x.d.Origin, Scenario: x.d.Scenario, Scope: x.d.Scope, Value: x.d.Value,
			Until: x.until.UnixMilli(), Applied: skip == "", SkipReason: skip})
	}
	s.mu.Unlock()
	return list, truncated
}

// Enabled reports whether CrowdSec is on.
func (s *Service) Enabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.set.Enabled
}

// SyncNow asks Run for a full sync now (also after a rejected key). ErrDisabled while CrowdSec is off,
// ErrRateLimited above 6 calls per minute.
func (s *Service) SyncNow() error {
	s.mu.Lock()
	if !s.set.Enabled {
		s.mu.Unlock()
		return ErrDisabled
	}
	now := s.now()
	s.syncReqs = slices.DeleteFunc(s.syncReqs, func(t time.Time) bool { return now.Sub(t) >= syncNowWindow })
	if len(s.syncReqs) >= syncNowLimit {
		s.mu.Unlock()
		return ErrRateLimited
	}
	s.syncReqs = append(s.syncReqs, now)
	s.force = true
	s.mu.Unlock()
	s.signal()
	return nil
}

// Run syncs until ctx ends: every poll_seconds, after a failure at min(poll × 2^n, 5 min), after a rejected key only
// on a settings change or SyncNow.
func (s *Service) Run(ctx context.Context) {
	for {
		wait := s.step(ctx)
		if ctx.Err() != nil {
			return
		}
		if wait <= 0 {
			continue
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-s.wake:
			t.Stop()
		case <-t.C:
		}
	}
}

// step runs one sync and returns the time until the next one.
func (s *Service) step(ctx context.Context) time.Duration {
	s.mu.Lock()
	if !s.loaded {
		s.mu.Unlock()
		set, key, _, err := s.read(ctx)
		if err != nil {
			s.logError("crowdsec: reading the settings failed", err)
			return idleWait
		}
		s.mu.Lock()
		if !s.loaded {
			s.set, s.key, s.loaded = set, key, true
		}
	}
	set, key, gen, force := s.set, s.key, s.gen, s.force
	s.force = false
	if !set.Enabled {
		resolve := s.published
		s.tab, s.synced, s.lastFull, s.needFull, s.keyRejected, s.failures, s.failSince, s.published = newTable(), false, time.Time{}, true, false, 0, time.Time{}, false
		s.st = Status{State: "off", Skipped: map[string]int{}}
		s.scopes = map[string]int{}
		s.mu.Unlock()
		if resolve {
			s.ev.Resolve(events.CrowdSecLAPIUnreachable, "lapi")
		}
		if !s.cleared {
			if err := syncDir(s.o.Dir, nil); err != nil {
				s.logError("crowdsec: emptying the block directory failed", err)
				return idleWait
			}
			s.files, s.cleared, s.dirDirty = nil, true, false
		}
		return time.Hour // a settings change wakes Run
	}
	s.cleared = false
	poll := time.Duration(set.PollSeconds) * time.Second
	ask := !s.keyRejected || force
	full := s.needFull || force || !s.synced || s.now().Sub(s.lastFull) >= fullResync
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.cancelSync = cancel
	s.mu.Unlock()

	var (
		stream Stream
		err    error
	)
	switch {
	case ask && key == "":
		err = errKeyUnreadable // only an unreadable stored key gets here: no request without a key
	case ask:
		c := &Client{BaseURL: set.LAPIURL, Key: key, Version: s.o.Version, Origins: set.Origins, HTTP: s.o.HTTP}
		stream, err = c.Stream(sctx, full)
		if ctx.Err() != nil {
			return 0
		}
	}
	now := s.now()
	// A full answer becomes a new table before the lock is taken: the Run goroutine is the only writer of s.tab,
	// so reading it here is safe, and Status, Decisions and the metrics scrape do not wait for the work.
	var next *table
	if ask && err == nil && full {
		next = s.tab.replaced(stream.New, now)
	}

	s.mu.Lock()
	s.cancelSync = nil
	if s.gen != gen { // the settings changed during the request: start over with the new ones
		s.mu.Unlock()
		return 0
	}
	var (
		event   *events.Event
		resolve bool
		wait    = poll
	)
	switch {
	case !ask: // key rejected: no request until the settings change, local expiry only
		wait = idleWait
	case err != nil:
		class := ErrorClass(err)
		rejected := errors.Is(err, ErrKeyRejected)
		keyErr := rejected || errors.Is(err, errKeyUnreadable) // no request until the key changes
		if s.st.State != "failing" || s.st.LastError != class {
			s.log.Warn("crowdsec: the decision sync failed; the current blocks stay", "error", class)
		}
		s.needFull = true
		s.failures++
		if s.failSince.IsZero() {
			s.failSince = now
		}
		s.st.LastSyncAt, s.st.State, s.st.LastError = now.UnixMilli(), "failing", class
		s.keyRejected = keyErr
		if keyErr {
			wait = idleWait
		} else {
			wait = backoff(poll, s.failures)
		}
		if !s.published && (keyErr || now.Sub(s.failSince) >= eventAfter) {
			s.published = true
			event = s.unreachableEvent(set.LAPIURL, class, rejected, now)
		}
		s.m.CrowdSecSync("failed")
	default:
		if full {
			s.tab, s.lastFull = next, now
		} else {
			s.tab.delta(stream, now)
		}
		if s.st.State == "failing" {
			s.log.Info("crowdsec: the decision sync works again")
		}
		resolve = s.published
		s.synced, s.needFull, s.keyRejected, s.failures, s.failSince, s.published = true, false, false, 0, time.Time{}, false
		s.st.LastSyncAt, s.st.LastSuccessAt, s.st.State, s.st.LastError = now.UnixMilli(), now.UnixMilli(), "ok", ""
		s.m.CrowdSecSync("ok")
	}
	apply := s.synced // before the first successful full sync the files of the last run stay (fail closed)
	fullFiles := full && ask && err == nil
	tab := s.tab
	s.mu.Unlock()

	var p plan
	if apply {
		p = tab.plan(now, s.blockable) // outside the lock, see above
		s.mu.Lock()
		tab.commit(p)
		s.st.Decisions, s.st.Skipped, s.scopes = p.decisions, p.skipped, p.scopes
		s.mu.Unlock()
	}

	if event != nil {
		s.ev.Publish(*event)
	}
	if resolve {
		s.ev.Resolve(events.CrowdSecLAPIUnreachable, "lapi")
	}
	for reason, n := range p.newlySkipped {
		s.m.CrowdSecSkipped(reason, n)
	}
	if apply {
		s.writeFiles(p.want, fullFiles)
		s.mu.Lock()
		s.st.Addresses = len(s.files)
		s.mu.Unlock()
	} else {
		s.pruneKept()
	}
	return wait
}

func (s *Service) blockable(a netip.Addr) bool {
	return s.o.Blocker == nil || s.o.Blocker.Blockable(a)
}

func backoff(poll time.Duration, failures int) time.Duration {
	d := poll
	for range failures {
		if d >= maxBackoff {
			break
		}
		d *= 2
	}
	return min(d, maxBackoff)
}

func (s *Service) unreachableEvent(lapiURL, class string, rejected bool, now time.Time) *events.Event {
	host := lapiURL
	if u, err := url.Parse(lapiURL); err == nil && u.Host != "" {
		host = u.Host
	}
	since := s.failSince.UTC().Format(time.RFC3339)
	msg := fmt.Sprintf("npme could not get decisions from the CrowdSec Local API at %s since %s (%s). The current blocks stay.", host, since, class)
	if rejected {
		msg = fmt.Sprintf("The CrowdSec Local API at %s rejected the bouncer key. Create a key with \"cscli bouncers add npme\" and save it in the CrowdSec settings. The current blocks stay.", host)
	}
	return &events.Event{
		Type: events.CrowdSecLAPIUnreachable, Key: "lapi", Title: "CrowdSec not reachable", Message: msg,
		Fields: map[string]string{"lapi_host": host, "error": class, "since": since},
		Path:   settingsPath, Time: now,
	}
}

// writeFiles makes the marker files match want: the whole directory after a full sync (or after a file error),
// else only the addresses that changed.
func (s *Service) writeFiles(want map[netip.Addr]struct{}, full bool) {
	if full || s.dirDirty || s.files == nil {
		if err := syncDir(s.o.Dir, want); err != nil {
			s.logError("crowdsec: syncing the block directory failed", err)
			s.dirDirty = true
		} else {
			s.dirDirty = false
		}
		s.files = want
		return
	}
	var errs []error
	for a := range s.files {
		if _, ok := want[a]; !ok {
			errs = append(errs, removeFiles(s.o.Dir, a))
		}
	}
	for a := range want {
		if _, ok := s.files[a]; !ok {
			errs = append(errs, addFiles(s.o.Dir, a))
		}
	}
	if err := errors.Join(errs...); err != nil {
		s.logError("crowdsec: updating block files failed", err)
		s.dirDirty = true
	}
	s.files = want
}

// logError logs at most once per minute.
func (s *Service) logError(msg string, err error) {
	now := s.now().UnixMilli()
	prev := s.lastErrLog.Load()
	if (prev == 0 || now-prev >= time.Minute.Milliseconds()) && s.lastErrLog.CompareAndSwap(prev, now) {
		s.log.Error(msg, "error", err)
	}
}
