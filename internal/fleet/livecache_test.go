package fleet

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// fakeInstances answers live fetches: the body names the instance and the caller's scopes; an instance in gate waits
// until its channel is closed.
type fakeInstances struct {
	mu    sync.Mutex
	calls map[string]int
	gate  map[string]chan struct{}
	n     int // answer counter, so every fetch gives a new body
}

func (f *fakeInstances) fetch(ctx context.Context, r liveReq) (json.RawMessage, string) {
	f.mu.Lock()
	f.calls[r.inst]++
	f.n++
	n := f.n
	g := f.gate[r.inst]
	f.mu.Unlock()
	if g != nil {
		select {
		case <-g:
		case <-ctx.Done():
			return nil, "instance_timeout"
		}
	}
	scopes := make([]string, len(r.caller.Scopes))
	for i, s := range r.caller.Scopes {
		scopes[i] = string(s)
	}
	b, _ := json.Marshal(map[string]any{"inst": r.inst, "scopes": strings.Join(scopes, ","), "n": n})
	return b, ""
}

func (f *fakeInstances) count(inst string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[inst]
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTestLiveCache(t *testing.T, maxBytes int64) (*liveCache, *fakeInstances, *fakeClock) {
	t.Helper()
	f := &fakeInstances{calls: map[string]int{}, gate: map[string]chan struct{}{}}
	clk := &fakeClock{t: time.UnixMilli(1_800_000_000_000)}
	lc := newLiveCache(liveCacheOptions{fetch: f.fetch, now: clk.now, maxBytes: maxBytes})
	t.Cleanup(func() { lc.cancel(); lc.wg.Wait() })
	return lc, f, clk
}

var testOp = LiveOp{ID: "get-analytics-summary", Path: "/api/v1/analytics/summary", Timeout: 5 * time.Second}

func testReq(inst string, scopes ...authz.Scope) liveReq {
	return liveReq{inst: inst, op: testOp, target: "http://fleet" + testOp.Path + "?range=24h", caller: Caller{Actor: "a", Scopes: scopes}}
}

func soon() time.Time { return time.Now().Add(2 * time.Second) }

// TestLiveCacheBudget: a slow instance does not hold back a fast one; it is pending until its fetch ends, then fresh.
func TestLiveCacheBudget(t *testing.T) {
	lc, f, _ := newTestLiveCache(t, 0)
	release := make(chan struct{})
	f.gate["slow"] = release
	rights := rightsFingerprint([]authz.Scope{authz.ScopeAnalyticsRead}, "full-admin")
	start := time.Now()
	deadline := start.Add(150 * time.Millisecond)
	var wg sync.WaitGroup
	var fast, slow liveResult
	wg.Add(2)
	go func() {
		defer wg.Done()
		fast = lc.get(context.Background(), deadline, testReq("fast", authz.ScopeAnalyticsRead), rights)
	}()
	go func() {
		defer wg.Done()
		slow = lc.get(context.Background(), deadline, testReq("slow", authz.ScopeAnalyticsRead), rights)
	}()
	wg.Wait()
	if el := time.Since(start); el > time.Second {
		t.Fatalf("the slow instance held the answer for %v", el)
	}
	if fast.body == nil || fast.pending || fast.stale || fast.result != CacheMiss {
		t.Fatalf("fast %+v", fast)
	}
	if !slow.pending || slow.body != nil || slow.result != CachePending {
		t.Fatalf("slow %+v", slow)
	}
	// the fetch goes on in the background and fills the cache
	close(release)
	waitUntil(t, func() bool {
		r := lc.get(context.Background(), time.Now(), testReq("slow", authz.ScopeAnalyticsRead), rights)
		return r.result == CacheFresh && r.body != nil
	})
	if n := f.count("slow"); n != 1 {
		t.Fatalf("slow asked %d times", n)
	}
	// a fresh answer never asks the instance
	if r := lc.get(context.Background(), soon(), testReq("fast", authz.ScopeAnalyticsRead), rights); r.result != CacheFresh || f.count("fast") != 1 {
		t.Fatalf("fast again %+v, %d calls", r, f.count("fast"))
	}
}

// TestLiveCacheStaleRefresh: an expired answer is served stale with its time while the instance is slow; the fetch
// fills the cache; the background refresh renews a recently used key before it expires.
func TestLiveCacheStaleRefresh(t *testing.T) {
	lc, f, clk := newTestLiveCache(t, 0)
	rights := rightsFingerprint([]authz.Scope{authz.ScopeAnalyticsRead}, "")
	req := testReq("i1", authz.ScopeAnalyticsRead)
	first := lc.get(context.Background(), soon(), req, rights)
	if first.body == nil || first.result != CacheMiss {
		t.Fatalf("first %+v", first)
	}
	at := clk.now()
	clk.add(20 * time.Second) // past the 15 s TTL
	release := make(chan struct{})
	f.mu.Lock()
	f.gate["i1"] = release
	f.mu.Unlock()
	got := lc.get(context.Background(), time.Now().Add(50*time.Millisecond), req, rights)
	if !got.stale || string(got.body) != string(first.body) || !got.asOf.Equal(at) || got.result != CacheStale || got.pending {
		t.Fatalf("stale %+v", got)
	}
	close(release)
	waitUntil(t, func() bool {
		r := lc.get(context.Background(), time.Now(), req, rights)
		return r.result == CacheFresh && string(r.body) != string(first.body)
	})
	// background refresh: used just now, 12 s later (past 3/4 of the TTL) the tick fetches it again
	before := f.count("i1")
	clk.add(12 * time.Second)
	lc.tick()
	waitUntil(t, func() bool { return f.count("i1") == before+1 })
	// not used for longer than the refresh window: no more refreshes
	clk.add(liveRefreshWindow + time.Minute)
	lc.wg.Wait()
	lc.tick()
	lc.wg.Wait()
	if f.count("i1") != before+1 {
		t.Fatalf("unused key refreshed: %d", f.count("i1"))
	}
}

// TestLiveCacheRightsIsolation: an answer fetched for one set of rights is never served to a caller with other rights
// (fewer scopes or another instance preset); the same rights in another order share it.
func TestLiveCacheRightsIsolation(t *testing.T) {
	lc, f, _ := newTestLiveCache(t, 0)
	full := []authz.Scope{authz.ScopeAnalyticsRead, authz.ScopeLogsRead}
	admin := lc.get(context.Background(), soon(), testReq("i1", full...), rightsFingerprint(full, "full-admin"))
	if !strings.Contains(string(admin.body), `"scopes":"analytics:read,logs:read"`) {
		t.Fatalf("admin %s", admin.body)
	}
	fewer := []authz.Scope{authz.ScopeAnalyticsRead}
	got := lc.get(context.Background(), soon(), testReq("i1", fewer...), rightsFingerprint(fewer, "full-admin"))
	if got.result == CacheFresh || strings.Contains(string(got.body), "logs:read") || f.count("i1") != 2 {
		t.Fatalf("fewer rights got %+v (%s), %d calls", got, got.body, f.count("i1"))
	}
	// an offline lookup with fewer rights finds nothing of the admin's answer either
	if _, ok := lc.cached(testReq("i1", authz.ScopeLogsRead), rightsFingerprint([]authz.Scope{authz.ScopeLogsRead}, "full-admin")); ok {
		t.Fatal("offline lookup served another caller's answer")
	}
	// the instance gives the controller other rights: not shared
	got = lc.get(context.Background(), soon(), testReq("i1", full...), rightsFingerprint(full, "readonly"))
	if got.result == CacheFresh || f.count("i1") != 3 {
		t.Fatalf("other preset %+v, %d calls", got, f.count("i1"))
	}
	// the same scopes in another order: the same rights
	swapped := []authz.Scope{authz.ScopeLogsRead, authz.ScopeAnalyticsRead, authz.ScopeLogsRead}
	got = lc.get(context.Background(), soon(), testReq("i1", swapped...), rightsFingerprint(swapped, "full-admin"))
	if got.result != CacheFresh || string(got.body) != string(admin.body) {
		t.Fatalf("same rights %+v", got)
	}
}

// TestLiveCacheInvalidate: a write (or change notice) makes the instance's answers old: the next call asks again and
// serves the old answer stale meanwhile; another instance keeps its fresh answers.
func TestLiveCacheInvalidate(t *testing.T) {
	lc, f, _ := newTestLiveCache(t, 0)
	rights := rightsFingerprint([]authz.Scope{authz.ScopeAnalyticsRead}, "")
	a, b := testReq("a", authz.ScopeAnalyticsRead), testReq("b", authz.ScopeAnalyticsRead)
	old := lc.get(context.Background(), soon(), a, rights)
	lc.get(context.Background(), soon(), b, rights)
	lc.invalidate("a")
	release := make(chan struct{})
	f.mu.Lock()
	f.gate["a"] = release
	f.mu.Unlock()
	got := lc.get(context.Background(), time.Now().Add(50*time.Millisecond), a, rights)
	if got.result != CacheStale || string(got.body) != string(old.body) || f.count("a") != 2 {
		t.Fatalf("after invalidate %+v, %d calls", got, f.count("a"))
	}
	if r := lc.get(context.Background(), soon(), b, rights); r.result != CacheFresh || f.count("b") != 1 {
		t.Fatalf("other instance %+v", r)
	}
	// a fetch that started before the invalidation is not joined and its answer is not fresh
	lc.invalidate("a")
	f.mu.Lock()
	f.gate["a"] = nil
	f.mu.Unlock()
	got = lc.get(context.Background(), soon(), a, rights)
	if got.result != CacheMiss || f.count("a") != 3 || string(got.body) == string(old.body) {
		t.Fatalf("after second invalidate %+v, %d calls", got, f.count("a"))
	}
	close(release) // the old fetch ends; it must not replace the newer answer
	lc.wg.Wait()
	if r := lc.get(context.Background(), soon(), a, rights); r.result != CacheFresh || string(r.body) != string(got.body) {
		t.Fatalf("old fetch replaced the answer: %+v", r)
	}
	// forget drops everything of the instance
	lc.forget("a")
	if _, ok := lc.cached(a, rights); ok {
		t.Fatal("forgotten instance still cached")
	}
}

// TestLiveCacheLRU: the cache stays within its memory cap by dropping the least recently used entries.
func TestLiveCacheLRU(t *testing.T) {
	lc, _, _ := newTestLiveCache(t, 4096)
	rights := rightsFingerprint([]authz.Scope{authz.ScopeAnalyticsRead}, "")
	req := func(i int) liveReq {
		r := testReq("i1", authz.ScopeAnalyticsRead)
		r.target += "&n=" + strings.Repeat("x", i%3) + string(rune('a'+i))
		return r
	}
	for i := range 20 {
		lc.get(context.Background(), soon(), req(i), rights)
		lc.get(context.Background(), soon(), req(0), rights) // keeps the first key in use
		if b := lc.Bytes(); b > 4096 {
			t.Fatalf("cache holds %d bytes", b)
		}
	}
	if _, ok := lc.cached(req(0), rights); !ok {
		t.Fatal("the most recently used entry was evicted")
	}
	if _, ok := lc.cached(req(1), rights); ok {
		t.Fatal("the least recently used entry was kept")
	}
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	end := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(end) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
