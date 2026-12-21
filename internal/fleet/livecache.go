package fleet

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// The central cache of the live operations on the controller (owner order 2026-12-21: a slow instance must never slow
// down the controller). Every answer of an instance to a live operation (LiveOps, LivePostOps, and every operation
// added there later) is kept per key = instance + method + path with the normalized query + body hash + rights
// fingerprint. A fresh entry (younger than the operation's TTL) answers without asking the instance; else the
// request asks it (one fetch per key at a time) and waits at most the request budget: an instance that has not
// answered by then gets its last answer marked stale (or state pending without one), and the fetch goes on in the
// background and fills the cache.
const (
	// DefaultLiveBudget is the longest a live request waits for the instances.
	DefaultLiveBudget = 1500 * time.Millisecond
	// defaultLiveTTL is the fresh time of an operation without its own TTL.
	defaultLiveTTL = 15 * time.Second
	// liveStaleMax: older answers are never served and are dropped.
	liveStaleMax = 24 * time.Hour
	// defaultLiveMaxBytes is the memory cap of the cache (answers and keys); the least recently used entries go first.
	defaultLiveMaxBytes = 64 << 20
	// liveRefreshWindow: keys requested within it are refreshed in the background before they expire.
	liveRefreshWindow = 5 * time.Minute
	// liveRefreshPerInst is the number of background refreshes that run at once per instance.
	liveRefreshPerInst = 2
	// liveRefreshEvery is the period of the background refresh and the pruning.
	liveRefreshEvery = time.Second
	// liveEntryOverhead is the size counted for an entry besides its key and body.
	liveEntryOverhead = 256
	// liveRequestFlights is the number of fetches that requests may have running at once per instance (and for the
	// controller's own entry). Above it a request joins a running fetch of its key or answers stale or pending at once,
	// so requests never pile up work that outlives them. Background refreshes have their own slots.
	liveRequestFlights = 8
)

// Results of a cache lookup (metric npme_fleet_cache_requests_total{result}).
const (
	CacheFresh   = "fresh"   // answered from the cache, the instance was not asked
	CacheStale   = "stale"   // an older answer: the instance did not answer within the budget, failed or is offline
	CachePending = "pending" // no answer yet and none in the cache
	CacheMiss    = "miss"    // the instance was asked and answered within the budget (or is offline without data)
)

// CacheMetrics counts the lookups of the live cache (metrics.Metrics). nil = not counted.
type CacheMetrics interface {
	FleetCacheRequest(result string)
}

// liveReq is one live request to one instance.
type liveReq struct {
	inst   string
	op     LiveOp
	target string // "http://fleet" + path + "?" + encoded query (sorted keys)
	body   []byte // nil = GET
	caller Caller
	// fetch, when set, answers the request in place of liveCacheOptions.fetch (the controller's own entry: an
	// in-process call of its REST API).
	fetch func(ctx context.Context) (json.RawMessage, string)
	// strict: the rights the instance gives this controller are unknown (an instance that reports no preset), so a
	// cut of them cannot be seen: after a failed fetch the old answer is never served.
	strict bool
	// noRefresh: never refreshed in the background (a local entry of a token or OAuth principal, which may be revoked
	// meanwhile).
	noRefresh bool
	// unbounded: not limited by liveRequestFlights (calls without the live budget, such as saved filter alerts, which
	// need the answer).
	unbounded bool
}

// liveResult is what a lookup gives one entry of the answer.
type liveResult struct {
	body    json.RawMessage
	err     string
	stale   bool
	asOf    time.Time // when the instance gave body; zero without a body
	pending bool
	result  string // CacheFresh, CacheStale, CachePending, CacheMiss
}

type liveEntry struct {
	key, inst string
	req       liveReq // of the last request (the background refresh repeats it)
	ttl       time.Duration

	body      json.RawMessage // the last good answer; nil = none
	bodyAt    time.Time       // when the instance gave body
	dataSeq   uint64          // sequence number of the fetch that gave the stored state
	err       string          // error of the last finished fetch; "" = it succeeded
	expired   bool            // a write or a change notice made it old: no fresh hit until the next fetch
	usedAt    time.Time       // last request
	startedAt time.Time       // start of the last fetch

	size   int64
	elem   *list.Element // LRU position, front = most recently used
	flight *liveFlight
}

// liveFlight is the running fetch of one key. Its result fields are written before done is closed.
type liveFlight struct {
	done chan struct{}
	gen  uint64 // the instance generation it started in
	seq  uint64 // start order of the fetches
	body json.RawMessage
	err  string
	at   time.Time
}

type liveInst struct {
	ctx      context.Context
	cancel   context.CancelFunc
	gen      uint64        // raised by every invalidation
	sem      chan struct{} // background refreshes of this instance
	requests int           // running fetches started by requests (at most liveRequestFlights)
}

type liveCacheOptions struct {
	// fetch runs one request on the instance (Service.liveOne); ctx ends when the instance is forgotten or the cache stops.
	fetch func(ctx context.Context, r liveReq) (json.RawMessage, string)
	// connected reports whether the instance can be asked now (background refresh only).
	connected func(id string) bool
	// known reports whether the instance still belongs to the fleet (pruning).
	known    func(id string) bool
	now      func() time.Time
	maxBytes int64
	metrics  CacheMetrics
	log      *slog.Logger
}

// liveCache is the cache of the live operations (see the comment at the top of the file).
type liveCache struct {
	o      liveCacheOptions
	base   context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup // every fetch goroutine

	mu      sync.Mutex
	closed  bool
	entries map[string]*liveEntry
	lru     *list.List
	bytes   int64
	insts   map[string]*liveInst
	seq     uint64 // last fetch sequence number
}

func newLiveCache(o liveCacheOptions) *liveCache {
	if o.now == nil {
		o.now = time.Now
	}
	if o.maxBytes <= 0 {
		o.maxBytes = defaultLiveMaxBytes
	}
	if o.log == nil {
		o.log = slog.Default()
	}
	base, cancel := context.WithCancel(context.Background())
	return &liveCache{o: o, base: base, cancel: cancel, entries: map[string]*liveEntry{}, lru: list.New(), insts: map[string]*liveInst{}}
}

// rightsFingerprint identifies the rights an instance answer was made with: the caller's scopes on all resources
// (the only rights a controller user carries to an instance; resource grants never reach it) and the rights preset
// the instance gives this controller. Two callers share cached answers only with the same fingerprint.
func rightsFingerprint(scopes []authz.Scope, preset string) string {
	s := make([]string, 0, len(scopes))
	for _, sc := range scopes {
		s = append(s, string(sc))
	}
	slices.Sort(s)
	s = slices.Compact(s)
	sum := sha256.Sum256([]byte(strings.Join(s, ",") + "|" + preset))
	return hex.EncodeToString(sum[:16])
}

// LocalRights is the rights fingerprint of the controller's own live answers: the caller's whole principal (kind,
// user, token, root token and every grant with its resource, because the local call runs with resource grants too)
// and extra, the request facts that change the answer (base URL, admin origin). Two callers share the controller's
// cached answers only with the same fingerprint.
func LocalRights(p authz.Principal, extra ...string) string {
	g := make([]string, 0, len(p.Grants))
	for _, gr := range p.Grants {
		g = append(g, string(gr.Scope)+"\x1f"+string(gr.Kind)+"\x1f"+gr.ID)
	}
	slices.Sort(g)
	g = slices.Compact(g)
	parts := append([]string{string(p.Kind), p.UserID, p.TokenID, p.RootTokenID, strings.Join(g, "\x1e")}, extra...)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x1d")))
	return "local:" + hex.EncodeToString(sum[:16])
}

// liveKey is the cache key of r for the rights fingerprint.
func liveKey(r liveReq, rights string) string {
	method, bodyHash := "GET", ""
	if r.body != nil {
		method = "POST"
		sum := sha256.Sum256(r.body)
		bodyHash = hex.EncodeToString(sum[:])
	}
	return r.inst + "\x00" + method + "\x00" + r.target + "\x00" + bodyHash + "\x00" + rights
}

// liveTTLs are the fresh times of the live operations whose answers change slowly (a write through the controller
// or a change notice of the instance ends them early). LiveOp.TTL wins; every other operation gets defaultLiveTTL.
var liveTTLs = map[string]time.Duration{
	"list-domain-expiry":             10 * time.Minute,
	"get-apps-system":                5 * time.Minute,
	"list-runtimes":                  5 * time.Minute,
	"get-sites-settings":             5 * time.Minute,
	"get-uptime-settings":            5 * time.Minute,
	"get-notification-settings":      5 * time.Minute,
	"get-system-history":             time.Minute,
	"get-scanner-rules":              time.Minute,
	"list-scanner-allow-list":        time.Minute,
	"list-security-findings":         time.Minute,
	"list-backups":                   time.Minute,
	"get-backup-settings":            time.Minute,
	"list-orphaned-apps":             time.Minute,
	"list-tokens":                    time.Minute,
	"list-proxy-profile-suggestions": time.Minute,
	"get-crowdsec-analytics":         time.Minute,
	"list-crowdsec-history":          time.Minute,
}

// salted reports whether r is a request with keyed address hashes of an operation with SaltTTL.
func salted(r liveReq) bool {
	if r.op.SaltTTL <= 0 {
		return false
	}
	u, err := url.Parse(r.target)
	return err == nil && u.Query().Get("salt") != ""
}

func opTTL(op LiveOp) time.Duration {
	if op.TTL > 0 {
		return op.TTL
	}
	if d, ok := liveTTLs[op.ID]; ok {
		return d
	}
	return defaultLiveTTL
}

func (lc *liveCache) count(result string) {
	if lc.o.metrics != nil {
		lc.o.metrics.FleetCacheRequest(result)
	}
}

// fresh reports whether e answers without asking the instance.
func (e *liveEntry) fresh(now time.Time) bool {
	return e.body != nil && e.err == "" && !e.expired && now.Sub(e.bodyAt) < e.ttl
}

// staleResult is e's last answer as a stale result; ok false when it has none (or only one older than 24 h), when
// the last fetch was refused for rights or authentication, or when it failed and the instance's rights are unknown.
func (e *liveEntry) staleResult(now time.Time) (liveResult, bool) {
	if e.body == nil || now.Sub(e.bodyAt) > liveStaleMax || noStaleAfter(e.err, e.req.strict) {
		return liveResult{}, false
	}
	return liveResult{body: e.body, stale: true, asOf: e.bodyAt, result: CacheStale}, true
}

// refusalCodes are the error codes of an answer that refused the request for its rights or authentication.
var refusalCodes = map[string]bool{
	"missing_scope": true, "instance_missing_scope": true, "unauthenticated": true, "session_required": true,
	"instance_refused": true, "fleet_chain_refused": true, "grant_exceeds_own": true, "forbidden": true,
	"http_401": true, "http_403": true,
}

// refusal reports whether code refused the request for its rights or authentication: an old answer made with the
// earlier rights must not be served any more.
func refusal(code string) bool { return refusalCodes[code] }

// noStaleAfter reports whether the old answer must not be served after a fetch that ended with code.
func noStaleAfter(code string, strict bool) bool {
	return code != "" && (strict || refusal(code))
}

// instLocked returns the state of the instance, creating it; lc.mu is held.
func (lc *liveCache) instLocked(id string) *liveInst {
	in := lc.insts[id]
	if in == nil {
		ctx, cancel := context.WithCancel(lc.base)
		in = &liveInst{ctx: ctx, cancel: cancel, sem: make(chan struct{}, liveRefreshPerInst)}
		lc.insts[id] = in
	}
	return in
}

// entryLocked returns the entry of key, creating it; lc.mu is held.
func (lc *liveCache) entryLocked(key string, r liveReq) *liveEntry {
	e := lc.entries[key]
	if e == nil {
		e = &liveEntry{key: key, inst: r.inst, size: int64(len(key)) + liveEntryOverhead}
		e.elem = lc.lru.PushFront(e)
		lc.entries[key] = e
		lc.bytes += e.size
		lc.evictLocked(e)
	}
	e.req, e.ttl = r, opTTL(r.op)
	if salted(r) {
		e.ttl = r.op.SaltTTL
		e.req.noRefresh = true
	}
	return e
}

// get answers r from the cache or the instance: a fresh entry at once, else it waits for the fetch (started or
// joined) until deadline or ctx ends. Without a deadline it waits until the fetch ends.
func (lc *liveCache) get(ctx context.Context, deadline time.Time, r liveReq, rights string) liveResult {
	key := liveKey(r, rights)
	now := lc.o.now()
	lc.mu.Lock()
	if lc.closed {
		lc.mu.Unlock()
		body, code := lc.doFetch(ctx, r)
		return liveResult{body: body, err: code, asOf: now, result: CacheMiss}
	}
	e := lc.entryLocked(key, r)
	e.usedAt = now
	lc.lru.MoveToFront(e.elem)
	if e.fresh(now) {
		res := liveResult{body: e.body, asOf: e.bodyAt, result: CacheFresh}
		lc.mu.Unlock()
		lc.count(CacheFresh)
		return res
	}
	f := lc.flightLocked(e, nil)
	if f == nil { // the instance's request fetches are all busy: what the cache has, at once
		res := liveResult{pending: true, result: CachePending}
		if s, ok := e.staleResult(now); ok {
			res = s
		}
		lc.mu.Unlock()
		lc.count(res.result)
		return res
	}
	lc.mu.Unlock()

	var timeout <-chan time.Time
	if !deadline.IsZero() {
		t := time.NewTimer(time.Until(deadline))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case <-f.done:
		res := liveResult{result: CacheMiss}
		if f.err == "" {
			res.body, res.asOf = f.body, f.at
		} else {
			res.err = f.err
			lc.mu.Lock()
			if cur := lc.entries[key]; cur != nil && !noStaleAfter(f.err, r.strict) {
				if s, ok := cur.staleResult(lc.o.now()); ok {
					res.body, res.stale, res.asOf = s.body, true, s.asOf
				}
			}
			lc.mu.Unlock()
		}
		lc.count(res.result)
		return res
	case <-timeout:
	case <-ctx.Done():
	}
	lc.mu.Lock()
	res := liveResult{pending: true, result: CachePending}
	if cur := lc.entries[key]; cur != nil {
		if s, ok := cur.staleResult(lc.o.now()); ok {
			res = s
		}
	}
	lc.mu.Unlock()
	lc.count(res.result)
	return res
}

// cached returns the last answer of r for an instance that cannot be asked (offline): stale, never older than 24 h.
func (lc *liveCache) cached(r liveReq, rights string) (liveResult, bool) {
	key := liveKey(r, rights)
	lc.mu.Lock()
	defer lc.mu.Unlock()
	e := lc.entries[key]
	if e == nil {
		return liveResult{}, false
	}
	e.usedAt = lc.o.now()
	lc.lru.MoveToFront(e.elem)
	return e.staleResult(e.usedAt)
}

// flightLocked returns the running fetch of e when it started in the instance's current generation, else starts
// one (a fetch from before an invalidation may hold old data). sem non-nil = a background refresh that holds a slot
// of sem until it ends. A request (sem nil) starts one only while the instance has fewer than liveRequestFlights
// request fetches running (unless e.req is unbounded); else it gets nil. lc.mu is held.
func (lc *liveCache) flightLocked(e *liveEntry, sem chan struct{}) *liveFlight {
	in := lc.instLocked(e.inst)
	if f := e.flight; f != nil && f.gen == in.gen {
		if sem != nil {
			<-sem // joined: the slot is not used
		}
		return f
	}
	request := sem == nil
	if request {
		if in.requests >= liveRequestFlights && !e.req.unbounded {
			return nil
		}
		in.requests++
	}
	lc.seq++
	f := &liveFlight{done: make(chan struct{}), gen: in.gen, seq: lc.seq}
	e.flight, e.startedAt = f, lc.o.now()
	r, key := e.req, e.key
	lc.wg.Add(1)
	go func() {
		defer lc.wg.Done()
		if sem != nil {
			defer func() { <-sem }()
		}
		if request {
			defer func() {
				lc.mu.Lock()
				in.requests--
				lc.mu.Unlock()
			}()
		}
		body, code := lc.doFetch(in.ctx, r)
		f.body, f.err, f.at = body, code, lc.o.now()
		lc.finish(key, in, f)
		close(f.done)
	}()
	return f
}

// doFetch runs r: its own fetch (the controller's entry) or the instance fetch.
func (lc *liveCache) doFetch(ctx context.Context, r liveReq) (json.RawMessage, string) {
	if r.fetch != nil {
		return r.fetch(ctx)
	}
	return lc.o.fetch(ctx, r)
}

// finish stores the result of f in its entry unless the entry has newer data, the entry is gone or the instance was
// forgotten. A fetch that started before the last invalidation stores its answer as expired (no fresh hit).
func (lc *liveCache) finish(key string, in *liveInst, f *liveFlight) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	e := lc.entries[key]
	if e == nil || lc.insts[e.inst] != in || in.ctx.Err() != nil {
		return
	}
	if e.flight == f {
		e.flight = nil
	}
	if f.seq < e.dataSeq {
		return // a later fetch already stored its answer
	}
	e.dataSeq = f.seq
	e.err = f.err
	if refusal(f.err) && e.body != nil { // made with rights the instance does not grant any more: never served again
		lc.bytes -= int64(len(e.body))
		e.size -= int64(len(e.body))
		e.body, e.bodyAt = nil, time.Time{}
	}
	if f.err == "" {
		size := int64(len(f.body))
		lc.bytes += size - int64(len(e.body))
		e.size += size - int64(len(e.body))
		e.body, e.bodyAt = f.body, f.at
		e.expired = f.gen != in.gen
		if e.size > lc.o.maxBytes { // larger than the whole cache: not kept
			lc.removeLocked(e)
			return
		}
		lc.evictLocked(e)
	}
}

// evictLocked removes the least recently used entries until the cache fits its cap; keep is never removed. lc.mu is
// held.
func (lc *liveCache) evictLocked(keep *liveEntry) {
	for el := lc.lru.Back(); el != nil && lc.bytes > lc.o.maxBytes; {
		prev := el.Prev()
		if e := el.Value.(*liveEntry); e != keep {
			lc.removeLocked(e)
		}
		el = prev
	}
}

func (lc *liveCache) removeLocked(e *liveEntry) {
	if lc.entries[e.key] != e {
		return
	}
	delete(lc.entries, e.key)
	lc.lru.Remove(e.elem)
	lc.bytes -= e.size
}

// invalidate marks every entry of the instance old: the next request asks the instance again; until it answers the
// old answer is served as stale. A running fetch is not joined any more.
func (lc *liveCache) invalidate(id string) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	lc.instLocked(id).gen++
	for _, e := range lc.entries {
		if e.inst == id {
			e.expired = true
		}
	}
}

// forget drops every entry of the instance and cancels its running fetches (instance removed, or its rights for this
// controller changed).
func (lc *liveCache) forget(id string) {
	lc.mu.Lock()
	in := lc.insts[id]
	delete(lc.insts, id)
	for _, e := range lc.entries {
		if e.inst == id {
			lc.removeLocked(e)
		}
	}
	lc.mu.Unlock()
	if in != nil {
		in.cancel()
	}
}

// Bytes is the memory the cache holds (answers, keys and a fixed overhead per entry).
func (lc *liveCache) Bytes() int64 {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	return lc.bytes
}

// run refreshes the recently requested keys before they expire and prunes old entries every liveRefreshEvery until
// ctx ends; then it cancels every fetch and waits for them.
func (lc *liveCache) run(ctx context.Context) {
	t := time.NewTicker(liveRefreshEvery)
	defer t.Stop()
	for done := false; !done; {
		select {
		case <-ctx.Done():
			done = true
		case <-t.C:
			lc.tick()
		}
	}
	lc.mu.Lock()
	lc.closed = true
	lc.mu.Unlock()
	lc.cancel()
	lc.wg.Wait()
}

// tick prunes and starts the due background refreshes: keys used within liveRefreshWindow whose answer reached 3/4
// of its TTL (or was invalidated) on a connected instance, at most liveRefreshPerInst at once per instance, and never
// more often than every 3/4 TTL per key.
func (lc *liveCache) tick() {
	now := lc.o.now()
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if lc.closed {
		return
	}
	conn := map[string]bool{}
	for _, e := range lc.entries {
		if lc.o.known != nil && !lc.o.known(e.inst) {
			lc.removeLocked(e)
			continue
		}
		used := now.Sub(e.usedAt)
		if used > liveStaleMax || (e.body != nil && now.Sub(e.bodyAt) > liveStaleMax) ||
			(e.body == nil && e.flight == nil && used > liveRefreshWindow) {
			lc.removeLocked(e)
			continue
		}
		early := e.ttl * 3 / 4
		if e.req.noRefresh || used > liveRefreshWindow || e.body == nil || e.flight != nil || now.Sub(e.startedAt) < early ||
			(!e.expired && now.Sub(e.bodyAt) < early) {
			continue
		}
		c, seen := conn[e.inst]
		if !seen {
			c = lc.o.connected == nil || lc.o.connected(e.inst)
			conn[e.inst] = c
		}
		if !c {
			continue
		}
		sem := lc.instLocked(e.inst).sem
		select {
		case sem <- struct{}{}:
			lc.flightLocked(e, sem)
		default: // this instance's refresh slots are busy; the next tick tries again
		}
	}
}
