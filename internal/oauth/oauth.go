// Package oauth is npme's OAuth 2.1 authorization server for the MCP endpoint and the resource-server check of its
// access tokens: settings, clients (client ID metadata documents fetched through an SSRF-safe client, RFC 7591
// dynamic registration), authorization requests and codes in memory, grants stored as api_tokens rows of kind
// "oauth", opaque access and refresh tokens in oauth_tokens (SHA-256 only).
package oauth

import (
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
	// maxWindowKeys bounds the memory of one limiter; a new address beyond it is refused until old entries expire.
	maxWindowKeys = 10000
)

// window counts events per client network (auth.IPKey) in a sliding window.
type window struct {
	mu        sync.Mutex
	limit     int
	per       time.Duration
	hits      map[string][]time.Time
	lastSweep time.Time
}

func newWindow(limit int, per time.Duration) *window {
	return &window{limit: limit, per: per, hits: map[string][]time.Time{}}
}

// recent drops the entries of list that left the window.
func (w *window) recent(list []time.Time, now time.Time) []time.Time {
	for len(list) > 0 && !list[0].After(now.Add(-w.per)) {
		list = list[1:]
	}
	return list
}

// check reports whether ip may act now; wait is the time until the next allowed event. add counts the event when it
// is allowed.
func (w *window) check(ip string, now time.Time, add bool) (wait time.Duration, ok bool) {
	key := auth.IPKey(ip)
	w.mu.Lock()
	defer w.mu.Unlock()
	if now.Sub(w.lastSweep) >= w.per {
		for k, list := range w.hits {
			if len(w.recent(list, now)) == 0 {
				delete(w.hits, k)
			}
		}
		w.lastSweep = now
	}
	list, known := w.hits[key]
	list = w.recent(list, now)
	if len(list) >= w.limit {
		w.hits[key] = list
		return list[0].Add(w.per).Sub(now), false
	}
	if !known && len(w.hits) >= maxWindowKeys {
		return w.per, false
	}
	if add {
		w.hits[key] = append(list, now)
	} else if known {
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
	if _, known := w.hits[key]; !known && len(w.hits) >= maxWindowKeys {
		return
	}
	w.hits[key] = append(w.recent(w.hits[key], now), now)
}

func (w *window) sweep(now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for k, list := range w.hits {
		if len(w.recent(list, now)) == 0 {
			delete(w.hits, k)
		}
	}
	w.lastSweep = now
}
