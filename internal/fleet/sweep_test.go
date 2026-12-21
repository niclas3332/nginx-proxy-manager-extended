package fleet_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

// sweepSource records what an instance takes for its host_sweep notices (the sizes of non-empty takes and the
// addresses).
type sweepSource struct {
	src   fleet.SweepSource
	mu    sync.Mutex
	takes []int
	ips   map[string]bool
}

func (r *sweepSource) TakeSweep(max int) []scanner.SweepReport {
	rs := r.src.TakeSweep(max)
	if len(rs) > 0 {
		r.mu.Lock()
		r.takes = append(r.takes, len(rs))
		for _, x := range rs {
			r.ips[x.IP] = true
		}
		r.mu.Unlock()
	}
	return rs
}

func (r *sweepSource) state() ([]int, map[string]bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ips := make(map[string]bool, len(r.ips))
	for k, v := range r.ips {
		ips[k] = v
	}
	return append([]int(nil), r.takes...), ips
}

// sweepSink records the host names the controller's union got per address (after the scanner took them).
type sweepSink struct {
	sink  fleet.SweepSink
	mu    sync.Mutex
	names map[string]map[string]bool
}

func (r *sweepSink) ObserveFleetSweep(rs []scanner.SweepReport, received time.Time) {
	r.sink.ObserveFleetSweep(rs, received)
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, x := range rs {
		if r.names[x.IP] == nil {
			r.names[x.IP] = map[string]bool{}
		}
		for _, h := range x.Hosts {
			r.names[x.IP][h.Name] = true
		}
	}
}

func (r *sweepSink) count(ip string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.names[ip])
}

func (r *sweepSink) addrs(prefix string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for ip := range r.names {
		if strings.HasPrefix(ip, prefix) {
			n++
		}
	}
	return n
}

// newSweepInstance is newBlockInstance with host sweep reports every 100 ms.
func newSweepInstance(t *testing.T, ctx context.Context, name string) (*blockInstance, *sweepSource) {
	t.Helper()
	in := &blockInstance{name: name, s: open(t), key: testKey(t)}
	n, _, repo := notifyOn(t, in.s, nil)
	in.repo = repo
	in.sc = scannerOn(t, in.s)
	rec := &sweepSource{src: in.sc, ips: map[string]bool{}}
	applier := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: repo, Notify: n, Blocks: in.sc, Log: quiet()})
	in.m = fleet.NewMember(fleet.MemberOptions{
		Repo: repo, Identity: in.key, Tokens: authz.NewTokens(in.s, time.Now), Version: "dev", Shares: applier, Log: quiet(),
		Name:   func(context.Context) string { return name },
		Health: func(context.Context) fleet.Health { return fleet.Health{NginxRunning: true, DataFreeBytes: 5 << 30} },
		Sweep:  rec, SweepEvery: 100 * time.Millisecond,
	})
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
	return in, rec
}

// visit makes one request of ip to every domain (each domain is its own host).
func visit(sc *scanner.Service, ip netip.Addr, domains ...string) {
	for _, d := range domains {
		sc.Observe(&analytics.Request{TS: time.Now().UnixMilli(), HostID: "h-" + d, Domain: d, Path: "/", Status: 200, UA: "x", IP: ip})
	}
}

func names(prefix string, from, to int) []string {
	var out []string
	for i := from; i <= to; i++ {
		out = append(out, fmt.Sprintf("%s%d.example.com", prefix, i))
	}
	return out
}

// TestFleetSweep runs the fleet-wide host sweep over real fleet connections with a controller and two instances: 600
// dirty addresses go out as 500 and 100 in two ticks (split into lines below 64 KiB); 4 hosts on alpha and 4 other
// hosts on beta make one fleet block host_sweep that both hold within 10 s; a host both saw counts once (7 < 8); an
// address alpha never blocks is never reported by alpha; an instance whose controller is offline blocks at 8 alone.
func TestFleetSweep(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	tmp := httptest.NewTLSServer(http.NotFoundHandler()) // every httptest TLS server has the same certificate
	client := tmp.Client()
	tmp.Close()

	a, arec := newSweepInstance(t, ctx, "alpha")
	b, _ := newSweepInstance(t, ctx, "beta")

	cs := open(t)
	cn, _, crepo := notifyOn(t, cs, nil)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	csc := scannerOn(t, cs)
	sink := &sweepSink{sink: csc, names: map[string]map[string]bool{}}
	ctrlKey := testKey(t)
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: crepo, Identity: ctrlKey, Version: "dev", HTTPClient: client, Log: quiet(),
		Name:       func(context.Context) string { return "home" },
		BackoffMin: 100 * time.Millisecond, BackoffMax: 300 * time.Millisecond,
		Shares: fleet.NewShareSource(fleet.ShareSourceOptions{Notify: cn, Repo: crepo, HostKeys: fleet.HostKeysFunc(hostList(nil)),
			Identity: ctrlKey, Log: quiet()}),
		Sweep: sink, SweepSelf: csc, SweepEvery: 100 * time.Millisecond,
	})
	svc := fleet.NewService(fleet.ServiceOptions{Repo: crepo, Identity: ctrlKey, Controller: ctrl, Scanner: csc, Log: quiet()})
	csc.SetOnAutoBlock(svc.ReportBlock)
	csc.SetFleetBlocker(svc.SweepBlocker())
	cctx, cstop := context.WithCancel(ctx)
	var cwg sync.WaitGroup
	cwg.Go(func() { svc.Run(cctx) })
	cwg.Go(func() { csc.Run(cctx) })
	defer func() { cstop(); cwg.Wait() }()

	// before the connection: an address alpha never blocks, and 600 dirty addresses with two long host names each
	allowed := netip.MustParseAddr("198.51.100.7")
	if _, _, err := a.sc.AddAllow(ctx, userActor.Principal, "192.0.2.1", allowed.String(), false); err != nil {
		t.Fatal(err)
	}
	visit(a.sc, allowed, names("allowed-a", 1, 4)...)
	long := strings.Repeat("x", 60)
	for i := 1; i <= 600; i++ {
		visit(a.sc, netip.MustParseAddr(fmt.Sprintf("2001:db8:6::%x", i)), long+"-one.example.com", long+"-two.example.com")
	}

	a.pair(t, ctx, ctrl)
	ib := b.pair(t, ctx, ctrl)

	waitFor(t, ctx, "two takes of alpha", func() bool { takes, _ := arec.state(); return len(takes) >= 2 })
	if takes, _ := arec.state(); takes[0] != 500 || takes[1] != 100 {
		t.Fatalf("takes of alpha %v, want 500 then 100", takes)
	}
	waitFor(t, ctx, "the 600 addresses at the controller", func() bool { return sink.addrs("2001:db8:6::") == 600 })

	// a host both instances saw counts once: 4 + 4 with one shared name stays below 8; the never-blocked address of
	// alpha reaches the controller only with beta's 4 hosts
	shared := netip.MustParseAddr("203.0.113.71")
	visit(a.sc, shared, names("s", 1, 4)...)
	visit(b.sc, shared, names("s", 4, 7)...)
	visit(b.sc, allowed, names("allowed-b", 1, 4)...)
	waitFor(t, ctx, "the union of the shared address", func() bool {
		return sink.count(shared.String()) == 7 && sink.count(allowed.String()) == 4
	})

	// 4 hosts on alpha and 4 other hosts on beta: one fleet block host_sweep on both within 10 s
	sweeper := netip.MustParseAddr("203.0.113.70")
	visit(a.sc, sweeper, names("d", 1, 4)...)
	visit(b.sc, sweeper, names("d", 5, 8)...)
	wctx, wcancel := context.WithTimeout(ctx, 10*time.Second)
	defer wcancel()
	var fb fleetstore.FleetBlock
	waitFor(t, wctx, "the fleet block of the sweep", func() bool {
		list, _ := svc.FleetBlocks(ctx)
		for _, x := range list {
			if x.Target == sweeper.String() {
				fb = x
				return true
			}
		}
		return false
	})
	waitFor(t, wctx, "the sweep block on both instances", func() bool { return a.holds(fb.ID) && b.holds(fb.ID) })
	if fb.Rule != scanner.RuleHostSweep || len(fb.Patterns) != 5 || fb.ExpiresAt <= time.Now().UnixMilli() {
		t.Fatalf("fleet block %+v", fb)
	}
	for _, p := range fb.Patterns {
		if !strings.HasPrefix(p, "d") || !strings.HasSuffix(p, ".example.com") {
			t.Fatalf("pattern %q of the fleet block", p)
		}
	}
	rows, err := a.sc.ListBlocks(ctx, scanner.BlockFilter{State: "active", IP: sweeper.String()})
	if err != nil || len(rows) != 1 || rows[0].ID != fb.ID || rows[0].Reason != "fleet:host_sweep" {
		t.Fatalf("alpha's blocks of the sweeper: %+v %v", rows, err)
	}

	// the shared and the allowed address were queued before the sweeper (if at all), so their checks are done
	list, err := svc.FleetBlocks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range list {
		if x.Target == shared.String() || x.Target == allowed.String() {
			t.Fatalf("fleet block of %s: %+v", x.Target, x)
		}
	}
	for _, ip := range []netip.Addr{shared, allowed} {
		if rows, err := csc.ListBlocks(ctx, scanner.BlockFilter{State: "active", IP: ip.String()}); err != nil || len(rows) != 0 {
			t.Fatalf("the controller blocks %s: %+v %v", ip, rows, err)
		}
	}
	if _, ips := arec.state(); ips[allowed.String()] {
		t.Fatal("alpha reported an address it never blocks")
	}

	// beta without its controller blocks a sweep of 8 hosts on its own
	b.offline()
	waitFor(t, ctx, "beta offline", func() bool { _, _, connected, _ := ctrl.Lookup(ib.ID); return !connected })
	alone := netip.MustParseAddr("203.0.113.72")
	visit(b.sc, alone, names("u", 1, 8)...)
	waitFor(t, ctx, "beta's own block", func() bool {
		rows, err := b.sc.ListBlocks(ctx, scanner.BlockFilter{State: "active", IP: alone.String()})
		return err == nil && len(rows) == 1 && rows[0].Reason == "rule:host_sweep"
	})
}
