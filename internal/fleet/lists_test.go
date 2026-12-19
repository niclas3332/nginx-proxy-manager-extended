package fleet_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
)

// offlineController runs a controller whose only instance "edge" cannot be reached and whose list-hosts answer
// is stored in fleet_cache (fetched at stored); it returns the service once the instance's worker exists.
func offlineController(t *testing.T, ctx context.Context) (svc *fleet.Service, stored time.Time) {
	t.Helper()
	repo := cacheRepo(t)
	if err := repo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	inst := fleetstore.Instance{ID: "i1", Name: "edge", URL: "https://127.0.0.1:1/api/fleet/connect", HostKey: "SHA256:x", Priority: 1}
	if err := repo.CreateInstance(ctx, &inst); err != nil {
		t.Fatal(err)
	}
	stored = time.UnixMilli(1_700_000_000_000).UTC()
	if err := repo.PutCache(ctx, fleetstore.CacheRow{InstanceID: "i1", Operation: "list-hosts", Body: `{"hosts":[{"id":"h1"}]}`,
		ETag: `"a"`, FetchedAt: stored}); err != nil {
		t.Fatal(err)
	}
	var ctrl *fleet.Controller
	cache := fleet.NewCache(fleet.CacheOptions{Repo: repo, Do: func(ctx context.Context, id string, req *http.Request) (*http.Response, error) {
		return ctrl.Do(ctx, id, req)
	}})
	ctrl = fleet.NewController(fleet.ControllerOptions{Repo: repo, Identity: testKey(t), Cache: cache,
		BackoffMin: time.Hour, BackoffMax: time.Hour, TouchEvery: time.Hour})
	cctx, stop := context.WithCancel(ctx)
	ran := make(chan struct{})
	go func() { ctrl.Run(cctx); close(ran) }()
	t.Cleanup(func() { stop(); <-ran })
	waitFor(t, ctx, "worker started", func() bool { return len(ctrl.Status()) == 1 })
	return fleet.NewService(fleet.ServiceOptions{Repo: repo, Controller: ctrl}), stored
}

func TestListEntriesOfflineServesCache(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	svc, stored := offlineController(t, ctx)
	op, _ := fleet.CachedOpByID("list-hosts")
	got := svc.ListEntries(op, "all", []authz.Scope{authz.ScopeHostsRead})
	if len(got) != 1 {
		t.Fatalf("entries %+v", got)
	}
	e := got[0]
	if e.ID != "i1" || e.Name != "edge" || e.State != "offline" || e.Error != "" || string(e.Body) != `{"hosts":[{"id":"h1"}]}` ||
		!e.FetchedAt.Equal(stored) {
		t.Fatalf("entry %+v", e)
	}
	if got := svc.ListEntries(op, "other", []authz.Scope{authz.ScopeHostsRead}); len(got) != 0 {
		t.Fatalf("unknown instance: %+v", got)
	}
	// a live call never waits for an offline instance
	live, _ := fleet.LiveOpByID("get-uptime-overview")
	le := svc.Live(ctx, live, "i1", live.Path, url.Values{}, nil, fleet.Caller{Actor: "admin", Scopes: []authz.Scope{authz.ScopeUptimeRead}})
	if len(le) != 1 || le[0].State != "offline" || le[0].Error != "instance_offline" || le[0].Body != nil {
		t.Fatalf("live %+v", le)
	}
}

func TestListEntriesNeedsGlobalScope(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	svc, _ := offlineController(t, ctx)
	op, _ := fleet.CachedOpByID("list-hosts")
	got := svc.ListEntries(op, "all", []authz.Scope{authz.ScopeUptimeRead})
	if len(got) != 1 || got[0].Error != "missing_scope" || got[0].Body != nil || !got[0].FetchedAt.IsZero() {
		t.Fatalf("entries %+v", got)
	}
	if got := svc.ListEntries(op, "all", nil); len(got) != 0 {
		t.Fatalf("no global scope: %+v", got)
	}
}

// TestLiveForwardsQuery runs a live call against a connected instance: the answer is embedded, the query and the
// instance's cursor reach it, and an instance without a cursor key is skipped when cursors are given.
func TestLiveForwardsQuery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	api := &stubAPI{}
	h := newForwardHarness(t, ctx, "1.2.0", "1.2.3", api)
	op, _ := fleet.LiveOpByID("list-audit")
	caller := fleet.Caller{Actor: "alice", Scopes: []authz.Scope{authz.ScopeAuditRead}}
	got := h.svc.Live(ctx, op, "all", op.Path, url.Values{"limit": {"5"}}, map[string]string{h.id: "c1"}, caller)
	if len(got) != 1 || got[0].ID != h.id || got[0].State != "online" || got[0].Error != "" || string(got[0].Body) != `{"ok":true}` {
		t.Fatalf("entries %+v", got)
	}
	_, p, _ := api.last()
	if p.Label != "home (alice)" || !p.CanAny(authz.ScopeAuditRead) || p.CanAny(authz.ScopeHostsRead) {
		t.Fatalf("principal %+v", p)
	}
	if q := api.lastQuery(); q != "cursor=c1&limit=5" {
		t.Fatalf("query %q", q)
	}
	if got := h.svc.Live(ctx, op, "all", op.Path, url.Values{}, map[string]string{"other": "x"}, caller); len(got) != 0 {
		t.Fatalf("instance without cursor key: %+v", got)
	}
}
