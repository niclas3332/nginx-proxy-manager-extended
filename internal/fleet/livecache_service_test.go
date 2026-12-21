package fleet_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
)

// slowAPI answers after delay.
type slowAPI struct {
	delay time.Duration
	calls atomic.Int32
}

func (s *slowAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.calls.Add(1)
	select {
	case <-time.After(s.delay):
	case <-r.Context().Done():
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"slow":true}`))
}

// TestLiveBudgetAndOfflineCache: a live call answers within the budget although one instance is slow (pending, then
// filled in the background), and an instance that goes offline keeps its last answer, marked stale.
func TestLiveBudgetAndOfflineCache(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	fast := &stubAPI{}
	h := newForwardHarness(t, ctx, "1.2.0", "1.2.3", fast)
	slow := &slowAPI{delay: 3 * time.Second}
	slowID := addMember(t, ctx, h, "1.2.1", slow)
	// both connections are up and reported their health (a reconnect during the slow call would end it and ask again)
	waitFor(t, ctx, "instances ready", func() bool {
		for _, id := range []string{h.id, slowID} {
			if st, _, connected, ok := h.ctrl.Lookup(id); !ok || !connected || st.Health == nil {
				return false
			}
		}
		return true
	})
	op, _ := fleet.LiveOpByID("get-uptime-overview")
	caller := fleet.Caller{Actor: "alice", Scopes: []authz.Scope{authz.ScopeUptimeRead}}

	start := time.Now()
	got := h.svc.Live(ctx, op, "all", op.Path, url.Values{}, nil, caller)
	if el := time.Since(start); el > fleet.DefaultLiveBudget+time.Second {
		t.Fatalf("live call took %v", el)
	}
	byID := map[string]fleet.LiveEntry{}
	for _, e := range got {
		byID[e.ID] = e
	}
	if e := byID[h.id]; e.State != fleet.ListOnline || string(e.Body) != `{"ok":true}` || e.Stale || e.AsOf.IsZero() {
		t.Fatalf("fast %+v", e)
	}
	if e := byID[slowID]; e.State != fleet.ListPending || e.Body != nil || e.Error != "" {
		t.Fatalf("slow %+v", e)
	}
	// the slow fetch goes on and fills the cache: a later call gets it without asking again
	waitFor(t, ctx, "slow answer cached", func() bool {
		for _, e := range h.svc.Live(ctx, op, slowID, op.Path, url.Values{}, nil, caller) {
			if e.ID == slowID && string(e.Body) == `{"slow":true}` && !e.Stale {
				return true
			}
		}
		return false
	})
	if n := slow.calls.Load(); n != 1 {
		t.Fatalf("slow instance asked %d times", n)
	}

	// the fast instance goes offline: its last answer stays, stale, with its time
	h.stopMember()
	waitFor(t, ctx, "instance offline", func() bool {
		_, _, connected, _ := h.ctrl.Lookup(h.id)
		return !connected
	})
	got = h.svc.Live(ctx, op, h.id, op.Path, url.Values{}, nil, caller)
	if len(got) != 1 || got[0].State != fleet.ListOffline || got[0].Error != "instance_offline" || !got[0].Stale ||
		string(got[0].Body) != `{"ok":true}` || got[0].AsOf.IsZero() {
		t.Fatalf("offline %+v", got)
	}
}

// TestLiveLocalBudget: the controller's own entry goes through the live cache and the budget like an instance. A slow
// local call never holds up a fast instance: the instance answers within the budget, the local entry is pending and
// its call goes on after the request ended; after a local write the old local answer comes back stale.
func TestLiveLocalBudget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	h := newForwardHarness(t, ctx, "1.2.0", "1.2.3", &stubAPI{})
	op, _ := fleet.LiveOpByID("get-analytics-summary")
	caller := fleet.Caller{Actor: "alice", Scopes: []authz.Scope{authz.ScopeAnalyticsRead}}
	p := authz.Principal{Kind: authz.PrincipalSession, UserID: "u1",
		Grants: []authz.Grant{{Scope: authz.ScopeAnalyticsRead, Kind: authz.KindAll, ID: "*"}}}
	rights := fleet.LocalRights(p, "https://npme.example")
	var calls atomic.Int32
	slowLocal := func(fctx context.Context) (json.RawMessage, string) {
		n := calls.Add(1)
		select {
		case <-time.After(3 * time.Second):
		case <-fctx.Done():
			return nil, "canceled"
		}
		return json.RawMessage(fmt.Sprintf(`{"local":%d}`, n)), ""
	}

	// one request as the get-fleet-live handler makes it: the local entry and the instances in parallel
	reqCtx, endReq := context.WithCancel(ctx)
	start := time.Now()
	var local fleet.LiveEntry
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		local = h.svc.LiveLocal(reqCtx, op, "/api/v1/analytics/summary?range=24h", nil, rights, true, slowLocal)
	}()
	remote := h.svc.Live(reqCtx, op, "all", op.Path, url.Values{"range": {"24h"}}, nil, caller)
	wg.Wait()
	endReq() // the request is over; the local call must go on
	if el := time.Since(start); el > fleet.DefaultLiveBudget+time.Second {
		t.Fatalf("live request took %v", el)
	}
	if len(remote) != 1 || remote[0].State != fleet.ListOnline || string(remote[0].Body) != `{"ok":true}` || remote[0].Stale {
		t.Fatalf("remote %+v", remote)
	}
	if local.ID != fleet.LocalLiveID || local.State != fleet.ListPending || local.Body != nil || local.Error != "" {
		t.Fatalf("local %+v", local)
	}
	// the local call fills the cache in the background: the next request gets it at once, without a second call
	waitFor(t, ctx, "local answer cached", func() bool {
		e := h.svc.LiveLocal(ctx, op, "/api/v1/analytics/summary?range=24h", nil, rights, true, slowLocal)
		return string(e.Body) == `{"local":1}` && !e.Stale && e.State == fleet.ListOnline
	})
	if n := calls.Load(); n != 1 {
		t.Fatalf("local called %d times", n)
	}
	// another principal (a token limited to one host) never gets this answer
	limited := authz.Principal{Kind: authz.PrincipalToken, UserID: "u1", TokenID: "t1",
		Grants: []authz.Grant{{Scope: authz.ScopeAnalyticsRead, Kind: authz.KindHost, ID: "h1"}}}
	if fleet.LocalRights(limited, "https://npme.example") == rights {
		t.Fatal("a resource-limited token shares the session's fingerprint")
	}

	// a write on this instance ends the fresh time: the old answer comes back stale while the new call runs
	writes := h.svc.LocalWrites(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusCreated) }))
	writes.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/v1/hosts", nil))
	start = time.Now()
	e := h.svc.LiveLocal(ctx, op, "/api/v1/analytics/summary?range=24h", nil, rights, true, slowLocal)
	if el := time.Since(start); el > fleet.DefaultLiveBudget+time.Second {
		t.Fatalf("stale local took %v", el)
	}
	if string(e.Body) != `{"local":1}` || !e.Stale || e.AsOf.IsZero() || e.State != fleet.ListOnline {
		t.Fatalf("after a write %+v", e)
	}
	waitFor(t, ctx, "new local answer", func() bool {
		e := h.svc.LiveLocal(ctx, op, "/api/v1/analytics/summary?range=24h", nil, rights, true, slowLocal)
		return string(e.Body) == `{"local":2}` && !e.Stale
	})
}

// TestSetPresetHealthAtOnce (review I1): a changed preset reaches the controller at once (not at the next health
// poll), so the live answers made with the old rights are dropped right away.
func TestSetPresetHealthAtOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	h := newForwardHarness(t, ctx, "1.2.0", "1.2.3", &stubAPI{})
	waitFor(t, ctx, "first health", func() bool {
		st, _, _, _ := h.ctrl.Lookup(h.id)
		return st.Health != nil
	})
	start := time.Now()
	if err := h.member.SetPreset(ctx, authz.Principal{Kind: authz.PrincipalSession, UserID: "u", Label: "admin"}, "analytics-readonly"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, "new preset on the controller", func() bool {
		st, _, _, _ := h.ctrl.Lookup(h.id)
		return st.Health != nil && st.Health.Preset == "analytics-readonly"
	})
	// the member's health poll is 5 s: an answer well before it came from the immediate send
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("preset reached the controller after %v", el)
	}
}
