// Package domainexp watches the registration expiry of the registrable domains of all hosts through RDAP.
//
// Privacy: only the registrable domain name (for example example.com) is sent, to the public RDAP server of its
// registry (found through the IANA bootstrap file) and to a registrar server a registry refers to. Nothing else is
// sent. Turning the check off stops every request.
package domainexp

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	settingsKey = "domains.settings"
	expiryKey   = "domains.expiry"

	// MaxDomains is the most registrable domains that are watched.
	MaxDomains = 500

	tickEvery     = time.Minute
	recheck       = 24 * time.Hour
	recheckError  = time.Hour
	maxJitter     = time.Hour
	maxPerTick    = 60
	republish     = 24 * time.Hour
	criticalLeft  = 7 * 24 * time.Hour
	defaultWarn   = 30
	maxWarnDays   = 180
	firstTickWait = 30 * time.Second
)

// Settings are the instance-wide settings (kv domains.settings).
type Settings struct {
	Enabled  bool `json:"enabled"`
	WarnDays int  `json:"warn_days"`
}

// DefaultSettings: on, 30 days.
func DefaultSettings() Settings { return Settings{Enabled: true, WarnDays: defaultWarn} }

func (st Settings) Validate() error {
	if st.WarnDays < 1 || st.WarnDays > maxWarnDays {
		return &hosts.ValidationError{Field: "warn_days", Reason: fmt.Sprintf("must be between 1 and %d", maxWarnDays)}
	}
	return nil
}

// Result is the stored answer for one domain (kv domains.expiry maps domain → Result).
type Result struct {
	ExpiresAt int64  `json:"expires_at,omitempty"` // unix ms, 0 = unknown
	CheckedAt int64  `json:"checked_at"`           // unix ms
	State     string `json:"state"`
	Note      string `json:"note,omitempty"`
	Registrar string `json:"registrar,omitempty"`
}

// HostLister lists the hosts.
type HostLister interface {
	ListHosts(ctx context.Context) ([]hosts.Host, error)
}

// Options configure the service.
type Options struct {
	Store  *store.Store
	Hosts  HostLister
	Audit  *audit.Logger
	Events events.Publisher
	// Client is the base HTTP client (nil = a client that honours the environment proxies). Its redirect policy is
	// replaced: https only, at most 3.
	Client *http.Client
	// BootstrapURL is the RDAP bootstrap file (empty = DefaultBootstrapURL).
	BootstrapURL string
	// MinGap is the pause between two requests to one RDAP host (zero = 1 s).
	MinGap  time.Duration
	Version string
	Now     func() time.Time
	Log     *slog.Logger
}

// Service checks and stores the expiry dates.
type Service struct {
	st           *store.Store
	hosts        HostLister
	audit        *audit.Logger
	ev           events.Publisher
	hc           *http.Client
	bootstrapURL string
	minGap       time.Duration
	userAgent    string
	now          func() time.Time
	log          *slog.Logger

	bsMu sync.Mutex
	bs   *bootstrapData

	gapMu sync.Mutex
	last  map[string]time.Time

	mu         sync.Mutex // results, open, offDone
	open       map[string]time.Time
	offDone    bool
	forceAll   bool
	checkAgain chan struct{}
}

// New returns the service; Run starts the checks.
func New(o Options) *Service {
	s := &Service{st: o.Store, hosts: o.Hosts, audit: o.Audit, ev: o.Events, bootstrapURL: o.BootstrapURL,
		minGap: o.MinGap, now: o.Now, log: o.Log, last: map[string]time.Time{}, open: map[string]time.Time{},
		checkAgain: make(chan struct{}, 1)}
	if s.ev == nil {
		s.ev = events.Nop{}
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.bootstrapURL == "" {
		s.bootstrapURL = DefaultBootstrapURL
	}
	if s.minGap == 0 {
		s.minGap = time.Second
	}
	v := o.Version
	if v == "" {
		v = "dev"
	}
	s.userAgent = "npme/" + v
	var base http.Client
	if o.Client != nil {
		base = *o.Client
	} else {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = http.ProxyFromEnvironment
		base.Transport = tr
	}
	base.CheckRedirect = s.redirectPolicy
	s.hc = &base
	return s
}

// Settings returns the stored settings; a missing key gives the defaults.
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	v, ok, err := s.st.KVGet(ctx, settingsKey)
	if err != nil {
		return Settings{}, err
	}
	if !ok {
		return DefaultSettings(), nil
	}
	st := DefaultSettings()
	if err := json.Unmarshal([]byte(v), &st); err != nil {
		return Settings{}, fmt.Errorf("domain expiry settings: %w", err)
	}
	if st.Validate() != nil {
		st.WarnDays = defaultWarn
	}
	return st, nil
}

// UpdateSettings validates and stores the settings (audit settings.domains_updated); dryRun only validates.
func (s *Service) UpdateSettings(ctx context.Context, p authz.Principal, ip string, in Settings, dryRun bool) (Settings, error) {
	if err := in.Validate(); err != nil {
		return Settings{}, err
	}
	if dryRun {
		return in, nil
	}
	before, err := s.Settings(ctx)
	if err != nil {
		before = DefaultSettings()
	}
	b, err := json.Marshal(in)
	if err != nil {
		return Settings{}, err
	}
	if err := s.st.KVSet(ctx, settingsKey, string(b)); err != nil {
		return Settings{}, err
	}
	if s.audit != nil {
		if err := s.audit.Record(context.WithoutCancel(ctx), p, ip, "settings.domains_updated", "domains_settings", "",
			map[string]any{"before": before, "after": in}); err != nil {
			s.log.Error("writing audit entry failed", "action", "settings.domains_updated", "error", err)
		}
	}
	s.wake()
	return in, nil
}

func (s *Service) wake() {
	select {
	case s.checkAgain <- struct{}{}:
	default:
	}
}

// Trigger asks the background worker to check every domain now (check-domain-expiry).
func (s *Service) Trigger() {
	s.mu.Lock()
	s.forceAll = true
	s.mu.Unlock()
	s.wake()
}

// DomainHosts is one registrable domain with the hosts that use it.
type DomainHosts struct {
	Domain string
	Hosts  []HostRef
}

// HostRef is a host and its domains under the registrable domain.
type HostRef struct {
	ID      string
	Domains []string
}

// Registrable returns the registrable domain of a host name: wildcard prefix removed, "" for IP literals,
// single-label names and public suffixes.
func Registrable(name string) string {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(name), "*."), "."))
	if name == "" || !strings.Contains(name, ".") {
		return ""
	}
	if net.ParseIP(name) != nil {
		return ""
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil || !strings.Contains(d, ".") {
		return ""
	}
	return d
}

// Used returns the registrable domains of every domain of every host (all kinds), sorted, at most MaxDomains.
func (s *Service) Used(ctx context.Context) ([]DomainHosts, error) {
	list, err := s.hosts.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	byDomain := map[string]map[string][]string{} // domain → host ID → host domains
	for _, h := range list {
		for _, name := range h.Domains {
			d := Registrable(name)
			if d == "" {
				continue
			}
			if byDomain[d] == nil {
				byDomain[d] = map[string][]string{}
			}
			byDomain[d][h.ID] = append(byDomain[d][h.ID], strings.ToLower(name))
		}
	}
	names := slices.Sorted(maps.Keys(byDomain))
	if len(names) > MaxDomains {
		names = names[:MaxDomains]
	}
	out := make([]DomainHosts, 0, len(names))
	for _, d := range names {
		dh := DomainHosts{Domain: d}
		for _, id := range slices.Sorted(maps.Keys(byDomain[d])) {
			dh.Hosts = append(dh.Hosts, HostRef{ID: id, Domains: byDomain[d][id]})
		}
		out = append(out, dh)
	}
	return out, nil
}

func (s *Service) loadResults(ctx context.Context) (map[string]Result, error) {
	v, ok, err := s.st.KVGet(ctx, expiryKey)
	if err != nil {
		return nil, err
	}
	out := map[string]Result{}
	if !ok {
		return out, nil
	}
	if err := json.Unmarshal([]byte(v), &out); err != nil {
		s.log.Warn("domain expiry: stored results are unreadable, starting over", "error", err)
		return map[string]Result{}, nil
	}
	return out, nil
}

func (s *Service) saveResults(ctx context.Context, r map[string]Result) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.st.KVSet(ctx, expiryKey, string(b))
}

// Item is one row of the expiry list.
type Item struct {
	Domain    string
	Hosts     []HostRef
	ExpiresAt time.Time // zero = unknown
	DaysLeft  *int
	State     string // ok, unknown, not_found, error or pending (not checked yet)
	Note      string
	Registrar string
	CheckedAt time.Time
}

// List returns every used domain with its stored result, the soonest expiry first. Empty while the check is off.
func (s *Service) List(ctx context.Context) (Settings, []Item, error) {
	st, err := s.Settings(ctx)
	if err != nil || !st.Enabled {
		return st, nil, err
	}
	used, err := s.Used(ctx)
	if err != nil {
		return st, nil, err
	}
	res, err := s.loadResults(ctx)
	if err != nil {
		return st, nil, err
	}
	now := s.now()
	items := make([]Item, 0, len(used))
	for _, u := range used {
		it := Item{Domain: u.Domain, Hosts: u.Hosts, State: "pending", Note: "Not checked yet"}
		if r, ok := res[u.Domain]; ok {
			it.State, it.Note, it.Registrar = r.State, r.Note, r.Registrar
			it.CheckedAt = time.UnixMilli(r.CheckedAt).UTC()
			if r.ExpiresAt > 0 {
				it.ExpiresAt = time.UnixMilli(r.ExpiresAt).UTC()
				d := int(math.Floor(it.ExpiresAt.Sub(now).Hours() / 24))
				it.DaysLeft = &d
			}
		}
		items = append(items, it)
	}
	slices.SortStableFunc(items, func(a, b Item) int {
		switch {
		case a.ExpiresAt.IsZero() != b.ExpiresAt.IsZero():
			if a.ExpiresAt.IsZero() {
				return 1
			}
			return -1
		case a.ExpiresAt.Equal(b.ExpiresAt):
			return strings.Compare(a.Domain, b.Domain)
		case a.ExpiresAt.Before(b.ExpiresAt):
			return -1
		}
		return 1
	})
	return st, items, nil
}

// Run checks the domains until ctx ends: new domains within a minute, every domain once a day (with up to an hour
// of jitter per domain), a failed one again after an hour.
func (s *Service) Run(ctx context.Context) {
	wait := firstTickWait
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.checkAgain:
		case <-time.After(wait):
		}
		s.tick(ctx)
		wait = tickEvery
	}
}

func jitter(domain string) time.Duration {
	h := fnv.New32a()
	_, _ = h.Write([]byte(domain))
	return time.Duration(h.Sum32()%uint32(maxJitter/time.Second)) * time.Second
}

func (s *Service) due(r Result, ok bool, now time.Time, domain string) bool {
	if !ok {
		return true
	}
	age := now.Sub(time.UnixMilli(r.CheckedAt))
	if r.State == StateError {
		return age >= recheckError
	}
	return age >= recheck+jitter(domain)
}

// tick runs one pass: checks what is due, then evaluates the events.
func (s *Service) tick(ctx context.Context) {
	st, err := s.Settings(ctx)
	if err != nil {
		s.log.Error("domain expiry: reading the settings failed", "error", err)
		return
	}
	s.mu.Lock()
	force := s.forceAll
	s.forceAll = false
	s.mu.Unlock()
	if !st.Enabled {
		s.resolveAll(ctx)
		return
	}
	s.mu.Lock()
	s.offDone = false
	s.mu.Unlock()
	used, err := s.Used(ctx)
	if err != nil {
		s.log.Error("domain expiry: listing the hosts failed", "error", err)
		return
	}
	res, err := s.loadResults(ctx)
	if err != nil {
		s.log.Error("domain expiry: reading the results failed", "error", err)
		return
	}
	now := s.now()
	inUse := map[string]bool{}
	var todo []string
	for _, u := range used {
		inUse[u.Domain] = true
		r, ok := res[u.Domain]
		if force || s.due(r, ok, now, u.Domain) {
			todo = append(todo, u.Domain)
		}
	}
	// domains that no host uses any more: resolve and forget
	pruned := false
	for d := range res {
		if !inUse[d] {
			s.resolve(d)
			delete(res, d)
			pruned = true
		}
	}
	if !force && len(todo) > maxPerTick {
		todo = todo[:maxPerTick]
	}
	for _, d := range todo {
		if ctx.Err() != nil {
			return
		}
		prev, had := res[d]
		out := s.checkOne(ctx, d)
		if ctx.Err() != nil {
			return
		}
		next := Result{CheckedAt: s.now().UnixMilli(), State: out.State, Note: out.Note, Registrar: out.Registrar}
		if !out.ExpiresAt.IsZero() {
			next.ExpiresAt = out.ExpiresAt.UnixMilli()
		}
		if out.State == StateError && had { // keep the previous good expiry
			next.ExpiresAt, next.Registrar = prev.ExpiresAt, prev.Registrar
		}
		res[d] = next
		if had && expiring(prev, st, now) && !expiring(next, st, now) {
			s.resolve(d)
		}
		if err := s.saveResults(ctx, res); err != nil {
			s.log.Error("domain expiry: storing the results failed", "error", err)
			return
		}
		pruned = false
	}
	if pruned {
		if err := s.saveResults(ctx, res); err != nil {
			s.log.Error("domain expiry: storing the results failed", "error", err)
		}
	}
	s.evaluate(st, used, res)
}

// checkOne resolves the RDAP server of the domain's TLD and queries it.
func (s *Service) checkOne(ctx context.Context, domain string) outcome {
	tld := domain[strings.LastIndex(domain, ".")+1:]
	base, err := s.rdapBase(ctx, tld)
	if err != nil {
		return outcome{State: StateError, Note: "RDAP bootstrap unavailable"}
	}
	if base == "" {
		return outcome{State: StateUnknown, Note: NoExpiryNote}
	}
	return s.query(ctx, base, domain)
}

// expiring: an expiry date inside the warn window (or past). A failed check keeps the previous expiry.
func expiring(r Result, st Settings, now time.Time) bool {
	if r.ExpiresAt == 0 || (r.State != StateOK && r.State != StateError) {
		return false
	}
	return time.UnixMilli(r.ExpiresAt).Sub(now) <= time.Duration(st.WarnDays)*24*time.Hour
}

// evaluate publishes domain.expiring (at most every 24 h per domain) and resolves what left the window.
func (s *Service) evaluate(st Settings, used []DomainHosts, res map[string]Result) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range used {
		r, ok := res[u.Domain]
		if !ok {
			continue
		}
		if !expiring(r, st, now) {
			if _, open := s.open[u.Domain]; open {
				delete(s.open, u.Domain)
				s.ev.Resolve(events.DomainExpiring, u.Domain)
			}
			continue
		}
		if last, open := s.open[u.Domain]; open && now.Sub(last) < republish {
			continue
		}
		s.open[u.Domain] = now
		exp := time.UnixMilli(r.ExpiresAt).UTC()
		left := exp.Sub(now)
		days := max(int(left/(24*time.Hour)), 0)
		e := events.Event{
			Type: events.DomainExpiring, Key: u.Domain, Severity: events.Warning, Path: "/hosts",
			Fields: map[string]string{"domain": u.Domain, "days": strconv.Itoa(days), "expires_at": exp.Format(time.RFC3339)},
		}
		for _, h := range u.Hosts {
			e.HostIDs = append(e.HostIDs, h.ID)
		}
		switch {
		case left <= 0:
			e.Severity = events.Critical
			e.Title = "Domain registration expired: " + u.Domain
			e.Message = "The registration of " + u.Domain + " expired on " + e.Fields["expires_at"] + "."
		default:
			if left <= criticalLeft {
				e.Severity = events.Critical
			}
			e.Title = "Domain registration expires in " + strconv.Itoa(days) + " days: " + u.Domain
			e.Message = "The registration of " + u.Domain + " expires on " + e.Fields["expires_at"] + "."
		}
		s.ev.Publish(e)
	}
}

func (s *Service) resolve(domain string) {
	s.mu.Lock()
	delete(s.open, domain)
	s.mu.Unlock()
	s.ev.Resolve(events.DomainExpiring, domain)
}

// resolveAll resolves every open event once after the check was turned off (also after a restart: every stored
// domain). It sends no request.
func (s *Service) resolveAll(ctx context.Context) {
	s.mu.Lock()
	if s.offDone {
		s.mu.Unlock()
		return
	}
	s.offDone = true
	s.mu.Unlock()
	res, err := s.loadResults(ctx)
	if err != nil {
		return
	}
	keys := map[string]bool{}
	for d := range res {
		keys[d] = true
	}
	s.mu.Lock()
	for d := range s.open {
		keys[d] = true
	}
	s.open = map[string]time.Time{}
	s.mu.Unlock()
	for d := range keys {
		s.ev.Resolve(events.DomainExpiring, d)
	}
}
