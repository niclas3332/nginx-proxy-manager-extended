package fleet_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hostwatch"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

// fakeLookup answers from a fixed map.
func fakeLookup(m map[string]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, name string) ([]netip.Addr, error) {
		if a, ok := m[name]; ok {
			return []netip.Addr{netip.MustParseAddr(a)}, nil
		}
		return nil, fmt.Errorf("no such host")
	}
}

// TestAllowHostsAndAutoShare: the fleet allow list's hostnames reach instance C and are resolved there; Review Focus 3:
// instance B's address (the A record of its URL host, resolved by the controller) is in the controller's automatic
// list, reaches C through the allow-list share, and C's scanner never blocks it (no host sweep from B's address while
// another address with the same requests is blocked); an instance without settings:write gets no automatic list but
// keeps the controller address it saw itself.
func TestAllowHostsAndAutoShare(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const bAddr, officeAddr = "198.51.100.20", "203.0.113.50"

	// instance B: a member without a scanner; the controller reaches it as b.example.net
	bs := open(t)
	bn, _, brepo := notifyOn(t, bs, nil)
	bKey := testKey(t)
	bApplier := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: brepo, Notify: bn, Log: quiet()})
	bm := fleet.NewMember(fleet.MemberOptions{Repo: brepo, Identity: bKey, Tokens: authz.NewTokens(bs, time.Now), Version: "dev",
		Shares: bApplier, Log: quiet()})
	bsrv := httptest.NewTLSServer(fleet.NewSocket(fleet.SocketOptions{Repo: brepo, Identity: bKey,
		Limiter: auth.NewLoginLimiter(time.Now), Pair: bm.Pair, Member: bm}).Handler())
	defer bsrv.Close()

	// instance C: a member with a scanner, a host watcher and the automatic list like the server wires it
	cs := open(t)
	cn, _, crepoC := notifyOn(t, cs, nil)
	cKey := testKey(t)
	cw := hostwatch.New(cs, fakeLookup(map[string]string{"office.example.org": officeAddr}), nil, quiet())
	csc := scanner.New(scanner.Options{Store: cs, BlockDir: t.TempDir(), Log: quiet()})
	csc.SetWatcher(cw)
	if err := csc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	cAuto := fleet.NewAutoSet(crepoC, csc.SetFleetAuto)
	cApplier := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: crepoC, Notify: cn, Log: quiet(),
		Allow: func(cidrs, names, auto []string) {
			csc.SetSharedAllow(cidrs)
			csc.SetSharedHosts(names)
			cAuto.SetShared(auto)
		}})
	cm := fleet.NewMember(fleet.MemberOptions{Repo: crepoC, Identity: cKey, Tokens: authz.NewTokens(cs, time.Now), Version: "dev",
		Shares: cApplier, Log: quiet()})
	csrv := httptest.NewTLSServer(fleet.NewSocket(fleet.SocketOptions{Repo: crepoC, Identity: cKey,
		Limiter: auth.NewLoginLimiter(time.Now), Pair: cm.Pair, Member: cm, OnControllerAddr: func(string) { cAuto.Refresh() }}).Handler())
	defer csrv.Close()

	// the controller dials b.example.net at B's test server; its host watcher resolves the name to bAddr
	tr := csrv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	tr.TLSClientConfig.ServerName = "example.com" // the test certificate's name
	bHostPort := "b.example.net:" + bsrv.URL[strings.LastIndex(bsrv.URL, ":")+1:]
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == bHostPort {
			addr = bsrv.Listener.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	client := &http.Client{Transport: tr}

	ks := open(t)
	kn, _, krepo := notifyOn(t, ks, nil)
	if err := krepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	kKey := testKey(t)
	kw := hostwatch.New(ks, fakeLookup(map[string]string{"b.example.net": bAddr}), nil, quiet())
	var (
		ownMu   sync.Mutex
		ownAuto []string
	)
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: krepo, Identity: kKey, Version: "dev", HTTPClient: client, Log: quiet(), HostWatch: kw,
		Name: func(context.Context) string { return "home" },
		Shares: fleet.NewShareSource(fleet.ShareSourceOptions{Notify: kn, Repo: krepo, HostKeys: fleet.HostKeysFunc(hostList(nil)),
			Identity: kKey, Log: quiet()}),
		OnAutoAddrs: func(a []string) {
			ownMu.Lock()
			ownAuto = a
			ownMu.Unlock()
		},
	})
	svc := fleet.NewService(fleet.ServiceOptions{Repo: krepo, Identity: kKey, Controller: ctrl, Log: quiet()})
	if _, added, err := svc.AddFleetAllowHost(ctx, userActor.Principal, "Office.Example.org", false); err != nil || !added {
		t.Fatalf("add hostname: %v %v", added, err)
	}

	run := func(f func(context.Context)) {
		rctx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { f(rctx); close(done) }()
		t.Cleanup(func() { stop(); <-done })
	}
	run(bm.Run)
	run(cm.Run)
	run(cw.Run)
	run(csc.Run)
	run(kw.Run)
	run(ctrl.Run)

	for _, x := range []struct {
		m    *fleet.Member
		url  string
		name string
	}{{bm, "https://" + bHostPort + "/api/fleet/connect", "b"}, {cm, csrv.URL + "/api/fleet/connect", "c"}} {
		repo := brepo
		key := bKey
		if x.name == "c" {
			repo, key = crepoC, cKey
		}
		secret, _, err := fleet.NewPairing(ctx, repo, time.Now(), "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ctrl.Add(ctx, userActor.Principal, fleet.ConnText{URL: x.url, HostKeyFP: fleet.Fingerprint(key.PublicKey()), Secret: secret}.Encode(), x.name); err != nil {
			t.Fatalf("add %s: %v", x.name, err)
		}
	}

	// the shared hostname is resolved on C
	waitFor(t, ctx, "the shared hostname on C", func() bool {
		return slices.Equal(csc.SharedHosts(), []string{"office.example.org"}) && !csc.Blockable(netip.MustParseAddr(officeAddr))
	})
	// Review Focus 3: B's address reaches C as an automatic address
	waitFor(t, ctx, "B's address on C", func() bool { return !csc.Blockable(netip.MustParseAddr(bAddr)) })
	ownMu.Lock()
	own := ownAuto
	ownMu.Unlock()
	if !slices.Contains(own, bAddr) {
		t.Fatalf("the controller's own automatic list: %v", own)
	}
	if !slices.Contains(csc.FleetAuto(), "127.0.0.1") {
		t.Fatalf("C's automatic list lacks the controller address: %v", csc.FleetAuto())
	}

	// eight different hosts from B's address and from another address: only the other address is blocked
	other := netip.MustParseAddr("203.0.113.77")
	for i := range 10 {
		for _, ip := range []netip.Addr{netip.MustParseAddr(bAddr), other} {
			csc.Observe(&analytics.Request{TS: time.Now().UnixMilli(), HostID: fmt.Sprintf("h%d", i), Domain: fmt.Sprintf("d%d.example.com", i),
				Path: "/", Status: 200, IP: ip})
		}
	}
	waitFor(t, ctx, "the host sweep block of the other address", func() bool { return csc.ActiveCount() == 1 })
	if l, never, err := csc.Covering(ctx, netip.MustParseAddr(bAddr)); err != nil || len(l) != 0 || !never {
		t.Fatalf("B's address on C: blocks %v never %v err %v", l, never, err)
	}

	// without settings:write C drops the shared list and the automatic list, but keeps its controller address
	if err := cm.SetPreset(ctx, userActor.Principal, "analytics-readonly"); err != nil {
		t.Fatal(err)
	}
	ctrl.SharesChanged()
	waitFor(t, ctx, "C without the shared lists", func() bool {
		return slices.Equal(csc.FleetAuto(), []string{"127.0.0.1"}) && len(csc.SharedHosts()) == 0
	})
	if !csc.Blockable(netip.MustParseAddr(bAddr)) || !csc.Blockable(netip.MustParseAddr(officeAddr)) {
		t.Fatal("the shared entries still apply without settings:write")
	}

	// review fix: a list with only automatic addresses reaches C without the right (stored without them), and once the
	// right is back the next reconcile sends them again (the stored hash alone would match)
	if err := svc.RemoveFleetAllowHost(ctx, userActor.Principal, "office.example.org", false); err != nil {
		t.Fatal(err)
	}
	ctrl.SharesChanged()
	waitFor(t, ctx, "the automatic-only copy on C", func() bool {
		copies, _, err := cApplier.State(ctx)
		return err == nil && slices.ContainsFunc(copies, func(c fleet.CopyState) bool { return c.Kind == fleet.KindAllowList })
	})
	if !csc.Blockable(netip.MustParseAddr(bAddr)) {
		t.Fatal("automatic addresses apply without settings:write")
	}
	if err := cm.SetPreset(ctx, userActor.Principal, "full-admin"); err != nil {
		t.Fatal(err)
	}
	ctrl.SharesChanged()
	waitFor(t, ctx, "B's address on C after the right is back", func() bool { return !csc.Blockable(netip.MustParseAddr(bAddr)) })
}
