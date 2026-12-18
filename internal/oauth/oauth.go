// Package oauth is npme's OAuth 2.1 authorization server for the MCP endpoint and the resource-server check of its
// access tokens: settings, clients (client ID metadata documents fetched through an SSRF-safe client, RFC 7591
// dynamic registration), authorization requests and codes in memory, grants stored as api_tokens rows of kind
// "oauth", opaque access and refresh tokens in oauth_tokens (SHA-256 only).
package oauth

import (
	"container/list"
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// AuditFunc records one audit entry (audit.Logger.Record without the error).
type AuditFunc func(ctx context.Context, actor authz.Principal, ip, action, kind, id string, details map[string]any)

// Error is an RFC 6749 §5.2 / RFC 7591 §3.2.2 error. The handler writes {"error": Code, "error_description":
// Description} with Status, and Retry-After when RetryAfter is set.
type Error struct {
	Status      int
	Code        string
	Description string
	RetryAfter  time.Duration
}

func (e *Error) Error() string { return e.Code + ": " + e.Description }

func oerr(status int, code, desc string) *Error {
	return &Error{Status: status, Code: code, Description: desc}
}

// Options configure a Service.
type Options struct {
	Store  *store.Store
	Tokens *authz.Tokens
	Events events.Publisher // nil = events.Nop{}
	Audit  AuditFunc        // nil = no audit
	// Metrics counts issued tokens (npme_oauth_tokens_issued_total); nil = none.
	Metrics *metrics.Metrics
	// CIMDClient fetches client metadata documents; nil = SafeClient(Version).
	CIMDClient *http.Client
	Now        func() time.Time
	Log        *slog.Logger
	Version    string
}

// Service is the authorization server.
type Service struct {
	st      *store.Store
	tokens  *authz.Tokens
	events  events.Publisher
	audit   AuditFunc
	metrics *metrics.Metrics
	cimd    *http.Client
	now     func() time.Time
	log     *slog.Logger
	version string

	mu        sync.Mutex
	cimdCache map[string]cimdEntry
	requests  map[string]*Request // pending authorization requests by ID
	codes     map[string]*code    // authorization codes by SHA-256 of the code

	// grantMu makes the count of active grants and the insert of a new one one step (the cap of 100 holds also on
	// Postgres, where two transactions could both count 99).
	grantMu sync.Mutex

	registrations *window // DCR per IP
	authorizes    *window // authorize calls per IP
	tokenFails    *window // failed token requests per IP
}

// New returns the service.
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
	if o.Audit == nil {
		o.Audit = func(context.Context, authz.Principal, string, string, string, string, map[string]any) {}
	}
	if o.CIMDClient == nil {
		o.CIMDClient = SafeClient(o.Version)
	}
	return &Service{
		st: o.Store, tokens: o.Tokens, events: o.Events, audit: o.Audit, metrics: o.Metrics, cimd: o.CIMDClient,
		now: o.Now, log: o.Log, version: o.Version,
		cimdCache: map[string]cimdEntry{}, requests: map[string]*Request{}, codes: map[string]*code{},
		registrations: newWindow(registrationsPerHour, time.Hour),
		authorizes:    newWindow(authorizesPerMinute, time.Minute),
		tokenFails:    newWindow(tokenFailures, tokenFailWindow),
	}
}

const (
	registrationsPerHour = 10
	authorizesPerMinute  = 20
	tokenFailures        = 20
	tokenFailWindow      = 15 * time.Minute
	// maxWindowKeys bounds the memory of one limiter. A new address in a full table evicts the oldest address below
	// its limit (insertion order), or the address whose last event is oldest when every address reached its limit; it
	// is never refused for the table being full.
	maxWindowKeys = 10000
)

// window counts events per client network (auth.IPKey) in a sliding window.
type window struct {
	mu    sync.Mutex
	limit int
	per   time.Duration
	hits  map[string][]time.Time
	// open lists the keys of hits below the limit in insertion order (a key that reaches the limit leaves it), so a
	// full table evicts its front without a scan and never a blocked key while an open one exists.
	open      *list.List
	openEl    map[string]*list.Element
	lastSweep time.Time
}

func newWindow(limit int, per time.Duration) *window {
	return &window{limit: limit, per: per, hits: map[string][]time.Time{}, open: list.New(), openEl: map[string]*list.Element{}}
}

// recent drops the entries of list that left the window.
func (w *window) recent(list []time.Time, now time.Time) []time.Time {
	for len(list) > 0 && !list[0].After(now.Add(-w.per)) {
		list = list[1:]
	}
	return list
}

// deleteLocked removes key; w.mu is held.
func (w *window) deleteLocked(key string) {
	delete(w.hits, key)
	if e, ok := w.openEl[key]; ok {
		w.open.Remove(e)
		delete(w.openEl, key)
	}
}

// sweepLocked drops addresses without an event in the window; w.mu is held.
func (w *window) sweepLocked(now time.Time) {
	for k, list := range w.hits {
		if len(w.recent(list, now)) == 0 {
			w.deleteLocked(k)
		}
	}
	w.lastSweep = now
}

// evictLocked removes the oldest open key, else (every key reached its limit) the key whose last event is oldest;
// w.mu is held.
func (w *window) evictLocked() {
	if e := w.open.Front(); e != nil {
		w.deleteLocked(e.Value.(string))
		return
	}
	oldest, at := "", time.Time{}
	for k, l := range w.hits {
		if last := l[len(l)-1]; oldest == "" || last.Before(at) {
			oldest, at = k, last
		}
	}
	w.deleteLocked(oldest)
}

// record appends one event of key; a new key in a full table evicts one key first (evictLocked). w.mu is held.
func (w *window) record(key string, list []time.Time, now time.Time) {
	if _, known := w.hits[key]; !known && len(w.hits) >= maxWindowKeys {
		w.evictLocked()
	}
	list = append(list, now)
	w.hits[key] = list
	e, open := w.openEl[key]
	switch {
	case len(list) >= w.limit && open:
		w.open.Remove(e)
		delete(w.openEl, key)
	case len(list) < w.limit && !open:
		w.openEl[key] = w.open.PushBack(key)
	}
}

// check reports whether ip may act now; wait is the time until the next allowed event. add counts the event when it
// is allowed. An address without events is never limited.
func (w *window) check(ip string, now time.Time, add bool) (wait time.Duration, ok bool) {
	key := auth.IPKey(ip)
	w.mu.Lock()
	defer w.mu.Unlock()
	if now.Sub(w.lastSweep) >= w.per {
		w.sweepLocked(now)
	}
	list, known := w.hits[key]
	list = w.recent(list, now)
	if len(list) >= w.limit {
		w.hits[key] = list
		return list[0].Add(w.per).Sub(now), false
	}
	switch {
	case add:
		w.record(key, list, now)
	case known && len(list) == 0:
		w.deleteLocked(key)
	case known:
		w.hits[key] = list
	}
	return 0, true
}

// take counts one event of ip; false when the limit is reached.
func (w *window) take(ip string, now time.Time) (time.Duration, bool) { return w.check(ip, now, true) }

// full reports whether ip reached the limit, without counting.
func (w *window) full(ip string, now time.Time) (time.Duration, bool) {
	wait, ok := w.check(ip, now, false)
	return wait, !ok
}

// add counts one event of ip without a check.
func (w *window) add(ip string, now time.Time) {
	key := auth.IPKey(ip)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.record(key, w.recent(w.hits[key], now), now)
}

func (w *window) sweep(now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sweepLocked(now)
}
