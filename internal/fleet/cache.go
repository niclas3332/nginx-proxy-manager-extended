package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
)

// CachedOp is an operation whose answer the controller caches per instance (spec §7.1): one fixed call (Path +
// Query) fetched with the operation's read scopes.
type CachedOp struct {
	ID, Path, Query string
	Scopes          []authz.Scope
}

var (
	readHostsScopes  = []authz.Scope{authz.ScopeHostsRead}
	readCertsScopes  = []authz.Scope{authz.ScopeCertsRead}
	readHostingScope = []authz.Scope{authz.ScopeSitesRead, authz.ScopeAppsRead}
	readUptimeScopes = []authz.Scope{authz.ScopeUptimeRead}
	readNotifyScopes = []authz.Scope{authz.ScopeNotificationsRead}
	readLogsScopes   = []authz.Scope{authz.ScopeLogsRead}
)

// CachedOps are the cached operations. Paged lists cache their newest page.
var CachedOps = []CachedOp{
	{"list-hosts", "/api/v1/hosts", "", readHostsScopes},
	{"list-certificates", "/api/v1/certificates", "", readCertsScopes},
	{"list-dns-credentials", "/api/v1/dns-credentials", "", readCertsScopes},
	{"list-access-lists", "/api/v1/access-lists", "", readHostsScopes},
	{"list-networks", "/api/v1/networks", "", readHostsScopes},
	{"list-proxy-profiles", "/api/v1/proxy-profiles", "", readHostsScopes},
	{"list-sites", "/api/v1/sites", "", []authz.Scope{authz.ScopeSitesRead}},
	{"list-apps", "/api/v1/apps", "", []authz.Scope{authz.ScopeAppsRead}},
	{"list-git-sources", "/api/v1/git-sources", "", readHostingScope},
	{"list-builds", "/api/v1/builds", "limit=200", readHostingScope},
	{"list-uptime-monitors", "/api/v1/uptime/monitors", "", readUptimeScopes},
	{"list-status-pages", "/api/v1/status-pages", "", readUptimeScopes},
	{"list-notification-channels", "/api/v1/notifications/channels", "", readNotifyScopes},
	{"list-notification-rules", "/api/v1/notifications/rules", "", readNotifyScopes},
	{"list-scanner-blocks", "/api/v1/scanner/blocks", "limit=500&state=active", readLogsScopes},
	{"list-error-incidents", "/api/v1/errors/incidents", "limit=200", readLogsScopes},
	{"get-security-overview", "/api/v1/security", "", readHostingScope},
}

// CachedOpByID returns the cached operation with this ID.
func CachedOpByID(id string) (CachedOp, bool) {
	for _, op := range CachedOps {
		if op.ID == id {
			return op, true
		}
	}
	return CachedOp{}, false
}

func cachedOpIDs() []string {
	out := make([]string, len(CachedOps))
	for i, op := range CachedOps {
		out[i] = op.ID
	}
	return out
}

const (
	defaultFetchTimeout = 15 * time.Second
	defaultCacheMaxBody = 8 << 20
	cacheFetchesPerInst = 4
	maxProblemBody      = 64 << 10
)

// Entry is the cached answer of one operation of one instance. Err is the code of the last failed fetch ("" after
// a success); a failed fetch keeps the last body. Body is shared between callers: never modify it.
type Entry struct {
	Body      json.RawMessage
	ETag      string
	FetchedAt time.Time
	Err       string
}

// CacheOptions configures a Cache. Zero values use the defaults.
type CacheOptions struct {
	Repo *fleetstore.Repo
	// Do sends a request to the instance (Controller.Do).
	Do           func(ctx context.Context, instanceID string, req *http.Request) (*http.Response, error)
	Now          func() time.Time
	Log          *slog.Logger
	FetchTimeout time.Duration // per fetch; default 15 s
	MaxBody      int64         // largest stored answer; default 8 MiB
}

// Cache keeps the answers of the cached operations of every instance in memory and in fleet_cache, so a slow or
// offline instance still has its last lists. Fetches are conditional (If-None-Match); a 304 only moves FetchedAt in
// memory, the table is written when the ETag changes. Bodies are never logged.
type Cache struct {
	o      CacheOptions
	base   context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup // every fetch goroutine

	mu      sync.Mutex
	closed  bool
	entries map[cacheKey]Entry
	flights map[cacheKey]*flight
	insts   map[string]*cacheInst
}

type cacheKey struct{ inst, op string }

// cacheInst holds the fetches of one instance: Forget cancels them and waits for them.
type cacheInst struct {
	ctx    context.Context
	cancel context.CancelFunc
	sem    chan struct{} // at most cacheFetchesPerInst fetches at once
	wg     sync.WaitGroup
}

// flight is the running fetch of one (instance, operation). A Refresh that comes while it runs asks for a rerun
// (next) and waits for that one, so it never returns with an answer from before its call.
type flight struct {
	done chan struct{} // closed when the running fetch ended
	next chan struct{} // closed when the rerun ended; nil = no rerun asked for
}

var closedChan = func() chan struct{} { c := make(chan struct{}); close(c); return c }()

// NewCache returns an empty Cache; Load fills it from the table.
func NewCache(o CacheOptions) *Cache {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.FetchTimeout <= 0 {
		o.FetchTimeout = defaultFetchTimeout
	}
	if o.MaxBody <= 0 {
		o.MaxBody = defaultCacheMaxBody
	}
	base, cancel := context.WithCancel(context.Background())
	return &Cache{
		o: o, base: base, cancel: cancel,
		entries: map[cacheKey]Entry{}, flights: map[cacheKey]*flight{}, insts: map[string]*cacheInst{},
	}
}

// Load reads the stored answers (none without the fleet tables). Entries already in memory are newer and stay.
// Rows of unknown operations or of another fixed query are skipped.
func (c *Cache) Load(ctx context.Context) error {
	rows, err := c.o.Repo.ListCache(ctx)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range rows {
		op, ok := CachedOpByID(r.Operation)
		if !ok || op.Query != r.ParamsKey {
			continue
		}
		k := cacheKey{r.InstanceID, r.Operation}
		if _, ok := c.entries[k]; !ok {
			c.entries[k] = Entry{Body: json.RawMessage(r.Body), ETag: r.ETag, FetchedAt: r.FetchedAt}
		}
	}
	return nil
}

// Get returns the cached answer of the operation of the instance.
func (c *Cache) Get(instanceID, op string) (Entry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[cacheKey{instanceID, op}]
	return e, ok
}

// Refresh fetches the named operations of the instance (unknown IDs are skipped), at most 4 at once per instance
// and one fetch per (instance, operation): a call that comes while a fetch runs gets one more fetch after it. It
// returns when fetches that started after the call ended, or when ctx ended (the fetches go on).
func (c *Cache) Refresh(ctx context.Context, instanceID string, ops []string) {
	for _, w := range c.start(instanceID, ops) {
		select {
		case <-w:
		case <-ctx.Done():
			return
		}
	}
}

// refreshAsync starts the fetches like Refresh without waiting for them (the controller's refresh triggers: a
// waiting goroutine per changed notice would only pile up behind a slow list).
func (c *Cache) refreshAsync(instanceID string, ops []string) { c.start(instanceID, ops) }

// start requests a fetch of every known operation in ops once and returns the channels to wait on.
func (c *Cache) start(instanceID string, ops []string) []<-chan struct{} {
	seen := map[string]bool{}
	var waits []<-chan struct{}
	for _, id := range ops {
		op, ok := CachedOpByID(id)
		if !ok || seen[id] {
			continue
		}
		seen[id] = true
		waits = append(waits, c.request(instanceID, op))
	}
	return waits
}

// RefreshAll fetches every cached operation of the instance (see Refresh).
func (c *Cache) RefreshAll(ctx context.Context, instanceID string) {
	c.Refresh(ctx, instanceID, cachedOpIDs())
}

// Forget drops the instance's entries from memory and the table; its running fetches are cancelled first.
func (c *Cache) Forget(ctx context.Context, instanceID string) {
	c.mu.Lock()
	in := c.insts[instanceID]
	delete(c.insts, instanceID)
	for k := range c.entries {
		if k.inst == instanceID {
			delete(c.entries, k)
		}
	}
	c.mu.Unlock()
	if in != nil {
		in.cancel()
		in.wg.Wait()
	}
	if err := c.o.Repo.DeleteCache(ctx, instanceID); err != nil {
		c.o.Log.Warn("fleet: delete the cached lists of a removed instance", "instance_id", instanceID, "error", err)
	}
}

// stop cancels every fetch and waits for them; later Refresh calls return at once. The controller calls it when Run
// ends.
func (c *Cache) stop() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.cancel()
	c.wg.Wait()
}

// request starts a fetch of op or joins the running one (as its rerun) and returns the channel that closes when
// the fetch that started after this call ended.
func (c *Cache) request(instanceID string, op CachedOp) <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return closedChan
	}
	k := cacheKey{instanceID, op.ID}
	if f := c.flights[k]; f != nil {
		if f.next == nil {
			f.next = make(chan struct{})
		}
		return f.next
	}
	in := c.insts[instanceID]
	if in == nil {
		ctx, cancel := context.WithCancel(c.base)
		in = &cacheInst{ctx: ctx, cancel: cancel, sem: make(chan struct{}, cacheFetchesPerInst)}
		c.insts[instanceID] = in
	}
	f := &flight{done: make(chan struct{})}
	c.flights[k] = f
	c.wg.Add(1)
	in.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer in.wg.Done()
		for {
			c.fetch(in, instanceID, op)
			c.mu.Lock()
			close(f.done)
			if f.next != nil && in.ctx.Err() == nil {
				f.done, f.next = f.next, nil
				c.mu.Unlock()
				continue
			}
			if f.next != nil {
				close(f.next)
			}
			if c.flights[k] == f {
				delete(c.flights, k)
			}
			c.mu.Unlock()
			return
		}
	}()
	return f.done
}

// fetch runs one conditional fetch of op and stores the result.
func (c *Cache) fetch(in *cacheInst, instanceID string, op CachedOp) {
	select {
	case in.sem <- struct{}{}:
	case <-in.ctx.Done():
		return
	}
	defer func() { <-in.sem }()

	k := cacheKey{instanceID, op.ID}
	c.mu.Lock()
	old, had := c.entries[k]
	c.mu.Unlock()

	ctx, cancel := context.WithTimeout(in.ctx, c.o.FetchTimeout)
	defer cancel()
	target := "http://fleet" + op.Path
	if op.Query != "" {
		target += "?" + op.Query
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return
	}
	req.Header.Set(headerCache, "1")
	req.Header.Set(headerActor, "cache")
	scopes := make([]string, len(op.Scopes))
	for i, s := range op.Scopes {
		scopes[i] = string(s)
	}
	req.Header.Set(headerScopes, strings.Join(scopes, ","))
	if had && old.ETag != "" && old.Body != nil {
		req.Header.Set("If-None-Match", old.ETag)
	}

	resp, err := c.o.Do(ctx, instanceID, req)
	if err != nil {
		if errors.Is(err, ErrNotFound) || in.ctx.Err() != nil {
			return // the instance was removed or the controller stops
		}
		c.fail(in, k, "instance_unreachable")
		return
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		body, err := io.ReadAll(io.LimitReader(resp.Body, c.o.MaxBody+1))
		switch {
		case err != nil:
			if in.ctx.Err() == nil {
				c.fail(in, k, "instance_unreachable")
			}
			return
		case int64(len(body)) > c.o.MaxBody:
			c.fail(in, k, "list_too_large")
			return
		case !json.Valid(body):
			c.fail(in, k, "invalid_answer")
			return
		}
		etag := resp.Header.Get("ETag")
		now := c.o.Now()
		if !c.set(in, k, Entry{Body: body, ETag: etag, FetchedAt: now}) {
			return
		}
		if had && etag != "" && etag == old.ETag {
			return // same answer: the table keeps the first fetch time
		}
		err = c.o.Repo.PutCache(in.ctx, fleetstore.CacheRow{
			InstanceID: instanceID, Operation: op.ID, ParamsKey: op.Query, Body: string(body), ETag: etag, FetchedAt: now,
		})
		if err != nil && in.ctx.Err() == nil {
			c.o.Log.Warn("fleet: store a cached list", "instance_id", instanceID, "operation", op.ID, "error", err)
		}
	case http.StatusNotModified:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProblemBody))
		if !had || old.Body == nil {
			c.fail(in, k, "http_304")
			return
		}
		old.FetchedAt, old.Err = c.o.Now(), ""
		c.set(in, k, old)
	default:
		c.fail(in, k, problemCode(resp))
	}
}

// problemCode maps a failed answer of the instance to the entry's error code.
func problemCode(resp *http.Response) string {
	var p struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, maxProblemBody)).Decode(&p)
	switch {
	case resp.StatusCode == http.StatusForbidden && p.Code != "fleet_membership_invalid":
		// the fleet token of this controller lacks the read scope (not the caller of the controller)
		return "instance_missing_scope"
	case resp.StatusCode == http.StatusInsufficientStorage && p.Code == "response_too_large":
		return "list_too_large"
	case p.Code != "" && len(p.Code) <= 64 && validCode(p.Code):
		return p.Code
	}
	return "http_" + strconv.Itoa(resp.StatusCode)
}

func validCode(s string) bool {
	for _, r := range s {
		if (r < 'a' || r > 'z') && r != '_' && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// set stores e unless the instance was forgotten since the fetch started; it reports whether it stored.
func (c *Cache) set(in *cacheInst, k cacheKey, e Entry) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.insts[k.inst] != in || in.ctx.Err() != nil {
		return false
	}
	c.entries[k] = e
	return true
}

// fail records code as the error of the entry and keeps its last answer.
func (c *Cache) fail(in *cacheInst, k cacheKey, code string) {
	c.mu.Lock()
	if c.insts[k.inst] != in || in.ctx.Err() != nil {
		c.mu.Unlock()
		return
	}
	e := c.entries[k]
	e.Err = code
	c.entries[k] = e
	c.mu.Unlock()
	c.o.Log.Debug("fleet: cache fetch failed", "instance_id", k.inst, "operation", k.op, "code", code)
}
