package fleet_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hostwatch"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// blockInstance is a managed instance of TestFleetBlocks: its scanner runs, its automatic blocks go to the controller,
// and its socket can go offline (down + drop).
type blockInstance struct {
	name string
	s    *store.Store
	repo *fleetstore.Repo
	key  ssh.Signer
	sc   *scanner.Service
	m    *fleet.Member
	srv  *httptest.Server
	down atomic.Bool

	mu    sync.Mutex
	conns []net.Conn // hijacked connections (the controller's WebSocket)
}

func newBlockInstance(t *testing.T, ctx context.Context, name string) *blockInstance {
	t.Helper()
	in := &blockInstance{name: name, s: open(t), key: testKey(t)}
	n, _, repo := notifyOn(t, in.s, nil)
	in.repo = repo
	in.sc = scannerOn(t, in.s)
	applier := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: repo, Notify: n, Blocks: in.sc, Log: quiet()})
	in.m = fleet.NewMember(fleet.MemberOptions{
		Repo: repo, Identity: in.key, Tokens: authz.NewTokens(in.s, time.Now), Version: "dev", Shares: applier, Log: quiet(),
		Name:   func(context.Context) string { return name },
		Health: func(context.Context) fleet.Health { return fleet.Health{NginxRunning: true, DataFreeBytes: 5 << 30} },
	})
	// like the server: every automatic block goes to the controller, copies are read-only while managed
	in.sc.SetOnAutoBlock(in.m.ReportBlock)
	in.sc.SetFleetManaged(in.m.Managed)
	h := fleet.NewSocket(fleet.SocketOptions{Repo: repo, Identity: in.key, Limiter: auth.NewLoginLimiter(time.Now),
		Pair: in.m.Pair, Member: in.m}).Handler()
	in.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if in.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		h.ServeHTTP(w, r)
	}))
	in.srv.Config.ConnState = func(c net.Conn, st http.ConnState) {
		if st == http.StateHijacked {
			in.mu.Lock()
			in.conns = append(in.conns, c)
			in.mu.Unlock()
		}
	}
	in.srv.StartTLS()
	mctx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { in.m.Run(mctx) })
	wg.Go(func() { in.sc.Run(mctx) })
	t.Cleanup(func() { stop(); wg.Wait(); in.srv.Close() })
	return in
}

// offline refuses new controller connections and drops the open ones; online lets them in again.
func (in *blockInstance) offline() {
	in.down.Store(true)
	in.mu.Lock()
	for _, c := range in.conns {
		_ = c.Close()
	}
	in.conns = nil
	in.mu.Unlock()
}

func (in *blockInstance) holds(id string) bool { _, ok := in.sc.FleetCopies()[id]; return ok }

func (in *blockInstance) pair(t *testing.T, ctx context.Context, ctrl *fleet.Controller) fleetstore.Instance {
	t.Helper()
	secret, _, err := fleet.NewPairing(ctx, in.repo, time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := ctrl.Add(ctx, userActor.Principal, fleet.ConnText{URL: in.srv.URL + "/api/fleet/connect",
		HostKeyFP: fleet.Fingerprint(in.key.PublicKey()), Secret: secret}.Encode(), in.name)
	if err != nil {
		t.Fatalf("add %s: %v", in.name, err)
	}
	waitFor(t, ctx, in.name+" online", func() bool { _, _, connected, ok := ctrl.Lookup(inst.ID); return ok && connected })
	return inst
}

// TestFleetBlocks runs fleet blocks over real fleet connections with a controller and two instances: a fleet block of
// the controller reaches both instances and is read-only there; ending it releases it everywhere; an automatic block
// of instance A becomes a fleet block that B holds and that replaces A's own block; an instance that is offline during
// the create gets the block on reconnect; an expired block goes everywhere; an address an instance never blocks is
// counted as not applied; a preset without scanner:write releases the copies with a skip text; an address the
// controller never blocks is refused.
func TestFleetBlocks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if !fleet.SharedWith(nil, fleet.KindFleetBlocks, "x") {
		t.Fatal("the fleet blocks without a share row are not shared with every instance")
	}
	tmp := httptest.NewTLSServer(http.NotFoundHandler()) // every httptest TLS server has the same certificate
	client := tmp.Client()
	tmp.Close()

	a, b := newBlockInstance(t, ctx, "alpha"), newBlockInstance(t, ctx, "beta")

	cs := open(t)
	cn, _, crepo := notifyOn(t, cs, nil)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	csc := scannerOn(t, cs)
	ctrlKey := testKey(t)
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: crepo, Identity: ctrlKey, Version: "dev", HTTPClient: client, Log: quiet(),
		Name:       func(context.Context) string { return "home" },
		BackoffMin: 100 * time.Millisecond, BackoffMax: 300 * time.Millisecond,
		Shares: fleet.NewShareSource(fleet.ShareSourceOptions{Notify: cn, Repo: crepo, HostKeys: fleet.HostKeysFunc(hostList(nil)),
			Identity: ctrlKey, Log: quiet()}),
	})
	svc := fleet.NewService(fleet.ServiceOptions{Repo: crepo, Identity: ctrlKey, Controller: ctrl, Scanner: csc,
		BlockExpiryEvery: 100 * time.Millisecond, Log: quiet()})
	csc.SetOnAutoBlock(svc.ReportBlock)
	cctx, cstop := context.WithCancel(ctx)
	cran := make(chan struct{})
	go func() { svc.Run(cctx); close(cran) }()
	defer func() { cstop(); <-cran }()

	ia, ib := a.pair(t, ctx, ctrl), b.pair(t, ctx, ctrl)
	both := func(id string) func() bool { return func() bool { return a.holds(id) && b.holds(id) } }
	neither := func(id string) func() bool { return func() bool { return !a.holds(id) && !b.holds(id) } }

	// a fleet block of the controller: on the controller at once, on both instances within one reconcile
	fb, created, err := svc.CreateFleetBlock(ctx, userActor.Principal, fleet.FleetBlockInput{Target: "203.0.113.9", Rule: "manual", Note: "n"})
	if err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	if _, ok := csc.FleetCopies()[fb.ID]; !ok {
		t.Fatal("the controller does not hold its own fleet block")
	}
	waitFor(t, ctx, "the block on both instances", both(fb.ID))
	if again, created, err := svc.CreateFleetBlock(ctx, userActor.Principal, fleet.FleetBlockInput{Target: "203.0.113.9", Rule: "manual"}); err != nil ||
		created || again.ID != fb.ID {
		t.Fatalf("second create of the same target: %+v %v %v", again, created, err)
	}
	rows, err := a.sc.ListBlocks(ctx, scanner.BlockFilter{State: "active"})
	if err != nil || len(rows) != 1 || rows[0].ID != fb.ID || rows[0].Reason != "fleet:manual" || rows[0].CreatedBy != "fleet: home" {
		t.Fatalf("copy on alpha: %+v %v", rows, err)
	}
	if _, err := a.sc.Unblock(ctx, userActor.Principal, "192.0.2.1", fb.ID, false); !errors.Is(err, scanner.ErrFleetManaged) {
		t.Fatalf("unblock of a copy on a managed instance: %v", err)
	}

	// ending it releases it everywhere
	if _, err := svc.EndFleetBlock(ctx, userActor.Principal, fb.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := csc.FleetCopies()[fb.ID]; ok {
		t.Fatal("the controller still holds the ended block")
	}
	waitFor(t, ctx, "the block released on both instances", neither(fb.ID))
	if _, err := svc.EndFleetBlock(ctx, userActor.Principal, fb.ID, nil); err == nil {
		t.Fatal("ending an unknown fleet block")
	}

	// an automatic block of alpha (rule default_server) becomes a fleet block beta holds; alpha holds the copy instead
	// of its own block
	auto := netip.MustParseAddr("203.0.113.20")
	for range 5 {
		a.sc.Observe(&analytics.Request{TS: time.Now().UnixMilli(), Path: "/", Status: 200, UA: "x", IP: auto})
	}
	var reported fleetstore.FleetBlock
	waitFor(t, ctx, "the reported block on the controller", func() bool {
		list, _ := svc.FleetBlocks(ctx)
		for _, x := range list {
			if x.Target == auto.String() {
				reported = x
				return true
			}
		}
		return false
	})
	if reported.Rule != scanner.RuleDefaultServer || reported.Source != "alpha" || reported.ExpiresAt <= time.Now().UnixMilli() {
		t.Fatalf("reported block %+v", reported)
	}
	waitFor(t, ctx, "the reported block on both instances", both(reported.ID))
	rows, err = a.sc.ListBlocks(ctx, scanner.BlockFilter{State: "active", IP: auto.String()})
	if err != nil || len(rows) != 1 || rows[0].ID != reported.ID || rows[0].Reason != "fleet:default_server" {
		t.Fatalf("alpha's blocks of the address: %+v %v", rows, err)
	}

	// beta offline during the create gets the block on reconnect
	b.offline()
	waitFor(t, ctx, "beta offline", func() bool { _, _, connected, _ := ctrl.Lookup(ib.ID); return !connected })
	late, _, err := svc.CreateFleetBlock(ctx, userActor.Principal, fleet.FleetBlockInput{Target: "2001:db8:1::/48", Rule: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, "the range on alpha", func() bool { return a.holds(late.ID) })
	if b.holds(late.ID) {
		t.Fatal("beta got the block while offline")
	}
	b.down.Store(false)
	waitFor(t, ctx, "the range on beta after the reconnect", func() bool { return b.holds(late.ID) })

	// an expired fleet block goes everywhere
	short, _, err := svc.CreateFleetBlock(ctx, userActor.Principal, fleet.FleetBlockInput{Target: "203.0.113.40", Rule: "manual",
		Until: time.Now().Add(1500 * time.Millisecond)})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, "the short block on both instances", both(short.ID))
	waitFor(t, ctx, "the short block expired", func() bool {
		list, _ := svc.FleetBlocks(ctx)
		return !slices.ContainsFunc(list, func(x fleetstore.FleetBlock) bool { return x.ID == short.ID }) && neither(short.ID)()
	})
	if _, ok := csc.FleetCopies()[short.ID]; ok {
		t.Fatal("the controller still holds the expired block")
	}
	for _, in := range []*blockInstance{a, b} {
		if rows, err := in.sc.ListBlocks(ctx, scanner.BlockFilter{State: "active", IP: "203.0.113.40"}); err != nil || len(rows) != 0 {
			t.Fatalf("%s still blocks the expired address: %+v %v", in.name, rows, err)
		}
	}

	// an address alpha never blocks: not applied there (counted), held by beta
	if _, _, err := a.sc.AddAllow(ctx, userActor.Principal, "192.0.2.1", "198.51.100.7", false); err != nil {
		t.Fatal(err)
	}
	allowed, _, err := svc.CreateFleetBlock(ctx, userActor.Principal, fleet.FleetBlockInput{Target: "198.51.100.7", Rule: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, "beta holds the allowed address", func() bool { return b.holds(allowed.ID) })
	waitFor(t, ctx, "the not-applied note of alpha", func() bool {
		st, _, _, _ := ctrl.Lookup(ia.ID)
		return slices.Contains(st.Skipped, "1 fleet blocks are not applied: their addresses are never blocked on this instance.")
	})
	if a.holds(allowed.ID) {
		t.Fatal("alpha applied a block of an address it never blocks")
	}
	obj := fleet.ShareObject{Kind: fleet.KindFleetBlocks, ID: fleet.FleetBlocksObject, Name: fleet.FleetBlocksName, Shareable: true}
	views, err := svc.Shares(ctx, []fleet.ShareObject{obj})
	if err != nil || len(views[0].Status) != 2 || views[0].Status[0].Status != fleet.ShareCopied || views[0].Status[1].Status != fleet.ShareCopied {
		t.Fatalf("share view %+v %v", views, err)
	}

	// beta without scanner:write: its copies go at once, the next sync sends none and the controller shows why
	if err := b.m.SetPreset(ctx, userActor.Principal, "analytics-readonly"); err != nil {
		t.Fatal(err)
	}
	if len(b.sc.FleetCopies()) != 0 {
		t.Fatalf("beta keeps copies without scanner:write: %v", b.sc.FleetCopies())
	}
	later, _, err := svc.CreateFleetBlock(ctx, userActor.Principal, fleet.FleetBlockInput{Target: "203.0.113.50", Rule: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, "the new block on alpha", func() bool { return a.holds(later.ID) })
	waitFor(t, ctx, "the reason on the controller", func() bool {
		v, err := svc.Shares(ctx, []fleet.ShareObject{obj})
		if err != nil {
			return false
		}
		for _, s := range v[0].Status {
			if s.InstanceID == ib.ID {
				return s.Status == fleet.ShareSkipped && strings.Contains(s.Reason, "scanner:write")
			}
		}
		return false
	})
	if len(b.sc.FleetCopies()) != 0 {
		t.Fatalf("beta got copies without scanner:write: %v", b.sc.FleetCopies())
	}

	// an address the controller never blocks
	if _, _, err := svc.CreateFleetBlock(ctx, userActor.Principal, fleet.FleetBlockInput{Target: "10.0.0.1", Rule: "manual"}); !errors.Is(err, scanner.ErrNotBlockable) {
		t.Fatalf("never-blocked address: %v", err)
	}
}

// Fix round 1 (review Important 2): a hostname of the controller's allow_hosts that newly resolves into an address of
// an active fleet block withdraws that fleet block fleet-wide at once (the scanner's re-check hook, not the 30 s
// pass), so an instance without settings:write (no fleet allow list) releases its copy too. Reports of an instance
// the fleet_blocks share excludes make no fleet block (Minor 1).
func TestFleetBlocksWithdrawnWhenNeverBlocked(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	tmp := httptest.NewTLSServer(http.NotFoundHandler())
	client := tmp.Client()
	tmp.Close()

	a := newBlockInstance(t, ctx, "alpha")

	cs := open(t)
	cn, _, crepo := notifyOn(t, cs, nil)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	answer := "192.0.2.200"
	w := hostwatch.New(cs, func(_ context.Context, name string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		return []netip.Addr{netip.MustParseAddr(answer)}, nil
	}, nil, quiet())
	csc := scanner.New(scanner.Options{Store: cs, BlockDir: t.TempDir(), Log: quiet()})
	csc.SetWatcher(w)
	if err := csc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	ctrlKey := testKey(t)
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: crepo, Identity: ctrlKey, Version: "dev", HTTPClient: client, Log: quiet(),
		Name:   func(context.Context) string { return "home" },
		Shares: fleet.NewShareSource(fleet.ShareSourceOptions{Notify: cn, Repo: crepo, HostKeys: fleet.HostKeysFunc(hostList(nil)), Identity: ctrlKey, Log: quiet()}),
	})
	// the 30 s pass is off for the test (1 h): only the re-check hook can withdraw
	svc := fleet.NewService(fleet.ServiceOptions{Repo: crepo, Identity: ctrlKey, Controller: ctrl, Scanner: csc, BlockExpiryEvery: time.Hour, Log: quiet()})
	csc.SetOnRecheck(svc.RecheckFleetBlocks)
	cctx, cstop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { svc.Run(cctx) })
	wg.Go(func() { csc.Run(cctx) })
	defer func() { cstop(); wg.Wait() }()

	ia := a.pair(t, ctx, ctrl)
	// alpha takes fleet blocks but has no settings:write, so it gets neither the fleet allow list nor its hostnames
	if err := a.m.SetPreset(ctx, userActor.Principal, "ai-agent"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := csc.AddAllowHost(ctx, userActor.Principal, "192.0.2.1", "home.example.org", false); err != nil {
		t.Fatal(err)
	}
	fb, _, err := svc.CreateFleetBlock(ctx, userActor.Principal, fleet.FleetBlockInput{Target: "203.0.113.60", Rule: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.SharesChanged()
	waitFor(t, ctx, "the block on alpha", func() bool { return a.holds(fb.ID) })

	// the name now resolves into the blocked address
	mu.Lock()
	answer = "203.0.113.60"
	mu.Unlock()
	w.ResolveNow(ctx, []string{"home.example.org"})
	waitFor(t, ctx, "the fleet block withdrawn", func() bool {
		list, _ := svc.FleetBlocks(ctx)
		return len(list) == 0
	})
	waitFor(t, ctx, "alpha released its copy", func() bool { return !a.holds(fb.ID) })
	if rows, err := a.sc.ListBlocks(ctx, scanner.BlockFilter{State: "active", IP: "203.0.113.60"}); err != nil || len(rows) != 0 {
		t.Fatalf("alpha still blocks the address: %+v %v", rows, err)
	}

	// alpha excluded from the fleet_blocks share: its automatic blocks stay local
	if err := crepo.PutShare(ctx, fleetstore.Share{Kind: fleet.KindFleetBlocks, ObjectID: fleet.FleetBlocksObject, Mode: fleet.ShareSelected,
		Instances: []string{}}); err != nil {
		t.Fatal(err)
	}
	ctrl.SharesChanged()
	auto := netip.MustParseAddr("203.0.113.70")
	for range 5 {
		a.sc.Observe(&analytics.Request{TS: time.Now().UnixMilli(), Path: "/", Status: 200, UA: "x", IP: auto})
	}
	waitFor(t, ctx, "alpha's local block", func() bool {
		rows, _ := a.sc.ListBlocks(ctx, scanner.BlockFilter{State: "active", IP: auto.String()})
		return len(rows) == 1
	})
	time.Sleep(500 * time.Millisecond) // the report is sent at once; give the controller time to (wrongly) store it
	if list, _ := svc.FleetBlocks(ctx); len(list) != 0 {
		t.Fatalf("a report of an excluded instance became a fleet block: %+v (instance %s)", list, ia.ID)
	}
}
