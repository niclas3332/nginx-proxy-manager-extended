package fleet

import (
	"context"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// TestLiveCacheSaltTTL: a get-threats request with a salt (keyed address hashes) stays fresh for SaltTTL, so the same
// request again is served from the cache, and it is never refreshed in the background; without a salt the normal
// TTL and background refresh apply.
func TestLiveCacheSaltTTL(t *testing.T) {
	lc, f, clk := newTestLiveCache(t, 0)
	op, ok := LiveOpByID("get-threats")
	if !ok || op.SaltTTL != 5*time.Minute {
		t.Fatalf("get-threats %+v", op)
	}
	rights := rightsFingerprint([]authz.Scope{authz.ScopeAnalyticsRead}, "full-admin")
	req := func(inst, query string) liveReq {
		return liveReq{inst: inst, op: op, target: "http://fleet" + op.Path + "?" + query, caller: Caller{Actor: "a", Scopes: []authz.Scope{authz.ScopeAnalyticsRead}}}
	}
	salted := req("i1", "range=24h&salt=00112233445566778899aabbccddeeff")
	plain := req("i2", "range=24h")
	for _, r := range []liveReq{salted, plain} {
		if got := lc.get(context.Background(), soon(), r, rights); got.result != CacheMiss {
			t.Fatalf("first %s %+v", r.inst, got)
		}
	}
	clk.add(4 * time.Minute)
	lc.tick()
	lc.wg.Wait()
	if f.count("i1") != 1 || f.count("i2") != 2 {
		t.Fatalf("background refresh: salted %d fetches (want 1), unsalted %d (want 2)", f.count("i1"), f.count("i2"))
	}
	if got := lc.get(context.Background(), soon(), salted, rights); got.result != CacheFresh || f.count("i1") != 1 {
		t.Fatalf("salted again after 4 min %+v, %d fetches", got, f.count("i1"))
	}
	clk.add(2 * time.Minute) // past SaltTTL
	if got := lc.get(context.Background(), soon(), salted, rights); got.result != CacheMiss || f.count("i1") != 2 {
		t.Fatalf("salted after 6 min %+v, %d fetches", got, f.count("i1"))
	}
}
