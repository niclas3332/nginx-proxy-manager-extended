package fleet_test

import (
	"context"
	"net/http"
	"net/url"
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
