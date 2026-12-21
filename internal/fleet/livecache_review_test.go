package fleet

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// scripted is a fetch that answers with the code in *code (body when ""), waiting on gate when set.
type scripted struct {
	mu    sync.Mutex
	code  string
	gate  chan struct{}
	calls int
}

func (s *scripted) set(code string, gate chan struct{}) {
	s.mu.Lock()
	s.code, s.gate = code, gate
	s.mu.Unlock()
}

func (s *scripted) fetch(ctx context.Context) (json.RawMessage, string) {
	s.mu.Lock()
	s.calls++
	code, gate := s.code, s.gate
	s.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, "instance_timeout"
		}
	}
	if code != "" {
		return nil, code
	}
	return json.RawMessage(`{"ok":true}`), ""
}

// TestLiveCacheRefusalDropsStale (review I1): after the instance refused a request for its rights or authentication
// the old answer is never served again (neither with the refusal nor while a later fetch runs, nor offline); with
// unknown rights (strict) no old answer follows any failed fetch, while a known-rights instance keeps it.
func TestLiveCacheRefusalDropsStale(t *testing.T) {
	lc, _, clk := newTestLiveCache(t, 0)
	rights := rightsFingerprint([]authz.Scope{authz.ScopeAnalyticsRead}, "full-admin")
	sc := &scripted{}
	req := testReq("i1", authz.ScopeAnalyticsRead)
	req.fetch = sc.fetch
	if r := lc.get(context.Background(), soon(), req, rights); string(r.body) != `{"ok":true}` {
		t.Fatalf("first %+v", r)
	}
	clk.add(20 * time.Second)
	for _, code := range []string{"missing_scope", "http_403", "unauthenticated"} {
		sc.set(code, nil)
		if r := lc.get(context.Background(), soon(), req, rights); r.err != code || r.body != nil || r.stale {
			t.Fatalf("%s: %+v", code, r)
		}
	}
	// a later slow fetch: pending, not the old body
	gate := make(chan struct{})
	sc.set("", gate)
	if r := lc.get(context.Background(), time.Now().Add(30*time.Millisecond), req, rights); !r.pending || r.body != nil {
		t.Fatalf("after a refusal %+v", r)
	}
	close(gate)
	lc.wg.Wait()
	clk.add(20 * time.Second)
	sc.set("missing_scope", nil)
	lc.get(context.Background(), soon(), req, rights)
	if r, ok := lc.cached(req, rights); ok {
		t.Fatalf("offline after a refusal %+v", r)
	}

	// strict (no preset known) against known rights, both failing with a timeout code
	for _, strict := range []bool{true, false} {
		sc := &scripted{}
		r := testReq("i2", authz.ScopeAnalyticsRead)
		r.fetch, r.strict = sc.fetch, strict
		rights := rightsFingerprint([]authz.Scope{authz.ScopeAnalyticsRead}, map[bool]string{true: "", false: "full-admin"}[strict])
		lc.get(context.Background(), soon(), r, rights)
		clk.add(20 * time.Second)
		sc.set("instance_timeout", nil)
		got := lc.get(context.Background(), soon(), r, rights)
		if strict && (got.body != nil || got.stale) {
			t.Fatalf("strict: old answer after an error %+v", got)
		}
		if !strict && (!got.stale || string(got.body) != `{"ok":true}`) {
			t.Fatalf("known rights: stale answer missing %+v", got)
		}
	}
}

// TestLiveCacheRequestCap (review I2): requests start at most liveRequestFlights fetches per instance; above that a
// request answers pending at once without a fetch, a call without budget (unbounded) still starts one, and the slots
// come back when the fetches end. Background refreshes of a token principal's local entry never run (review M1).
func TestLiveCacheRequestCap(t *testing.T) {
	lc, _, clk := newTestLiveCache(t, 0)
	rights := rightsFingerprint([]authz.Scope{authz.ScopeAnalyticsRead}, "full-admin")
	gate := make(chan struct{})
	sc := &scripted{}
	sc.set("", gate)
	reqFor := func(i int) liveReq {
		r := testReq("i1", authz.ScopeAnalyticsRead)
		r.target += "&n=" + string(rune('a'+i))
		r.fetch = sc.fetch
		return r
	}
	for i := range liveRequestFlights {
		if r := lc.get(context.Background(), time.Now().Add(10*time.Millisecond), reqFor(i), rights); !r.pending {
			t.Fatalf("request %d %+v", i, r)
		}
	}
	start := time.Now()
	if r := lc.get(context.Background(), time.Now().Add(time.Second), reqFor(liveRequestFlights), rights); !r.pending {
		t.Fatalf("above the cap %+v", r)
	}
	if el := time.Since(start); el > 500*time.Millisecond {
		t.Fatalf("above the cap waited %v", el)
	}
	sc.mu.Lock()
	calls := sc.calls
	sc.mu.Unlock()
	if calls != liveRequestFlights {
		t.Fatalf("%d fetches, want %d", calls, liveRequestFlights)
	}
	// a running key is still joined; an unbounded call starts its own fetch
	if r := lc.get(context.Background(), time.Now().Add(10*time.Millisecond), reqFor(0), rights); !r.pending {
		t.Fatalf("join %+v", r)
	}
	u := reqFor(liveRequestFlights + 1)
	u.unbounded = true
	done := make(chan liveResult, 1)
	go func() { done <- lc.get(context.Background(), time.Time{}, u, rights) }()
	waitUntil(t, func() bool { sc.mu.Lock(); defer sc.mu.Unlock(); return sc.calls == liveRequestFlights+1 })
	close(gate)
	if r := <-done; string(r.body) != `{"ok":true}` {
		t.Fatalf("unbounded %+v", r)
	}
	lc.wg.Wait()
	if r := lc.get(context.Background(), soon(), reqFor(liveRequestFlights), rights); string(r.body) != `{"ok":true}` {
		t.Fatalf("after the fetches ended %+v", r)
	}

	// M1: a local entry without background refresh is not refreshed by the tick (its own fetch counter)
	ls := &scripted{}
	l := liveReq{inst: LocalLiveID, op: testOp, target: "/api/v1/analytics/summary", fetch: ls.fetch, noRefresh: true}
	lc.get(context.Background(), soon(), l, "local:x")
	clk.add(12 * time.Second)
	lc.tick()
	lc.wg.Wait()
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if ls.calls != 1 {
		t.Fatalf("noRefresh entry fetched %d times", ls.calls)
	}
}
