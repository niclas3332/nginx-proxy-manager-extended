package fleet_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

// realIP sets X-Real-IP on every request, like nginx in front of the fleet socket sets the client address.
type realIP struct {
	rt http.RoundTripper
	ip string
}

func (r realIP) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("X-Real-IP", r.ip)
	return r.rt.RoundTrip(req)
}

// TestPeerAddrsNeverBlocked: instance C never blocks the address another instance (B) connects from as a fleet peer,
// although C holds no allow list copy (its fleet token lacks settings:write) and the controller never saw that address
// (B's outgoing address differs from the address of its URL). The address is own traffic too (OwnAddr), and it goes when
// B leaves the peer list.
func TestPeerAddrsNeverBlocked(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const bOut = "198.51.100.30" // B's outgoing address as C's nginx sees it

	// instance C: a member with a scanner and the automatic list like the server wires it
	cs := open(t)
	cn, _, crepo := notifyOn(t, cs, nil)
	cKey := testKey(t)
	csc := scanner.New(scanner.Options{Store: cs, BlockDir: t.TempDir(), Log: quiet()})
	if err := csc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	cAuto := fleet.NewAutoSet(crepo, csc.SetFleetAuto)
	cApplier := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: crepo, Notify: cn, Log: quiet(),
		Allow: func(cidrs, names, auto []string) {
			csc.SetSharedAllow(cidrs)
			csc.SetSharedHosts(names)
			cAuto.SetShared(auto)
		}})
	cm := fleet.NewMember(fleet.MemberOptions{Repo: crepo, Identity: cKey, Tokens: authz.NewTokens(cs, time.Now), Version: "dev",
		Shares: cApplier, Log: quiet(), OnPeerAddrs: cAuto.SetPeers})
	csrv := httptest.NewTLSServer(fleet.NewSocket(fleet.SocketOptions{Repo: crepo, Identity: cKey,
		Limiter: auth.NewLoginLimiter(time.Now), Pair: cm.Pair, Member: cm, OnControllerAddr: func(string) { cAuto.Refresh() },
		OnPeerAddr: cm.PeerAddrSeen}).Handler())
	defer csrv.Close()

	// instance B: its peer dials reach C with X-Real-IP bOut
	bs := open(t)
	bn, _, brepo := notifyOn(t, bs, nil)
	bKey := testKey(t)
	bApplier := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: brepo, Notify: bn, Log: quiet()})
	bClient := &http.Client{Transport: realIP{rt: csrv.Client().Transport, ip: bOut}}
	bm := fleet.NewMember(fleet.MemberOptions{Repo: brepo, Identity: bKey, Tokens: authz.NewTokens(bs, time.Now), Version: "dev",
		Shares: bApplier, HTTPClient: bClient, Log: quiet()})
	bsrv := httptest.NewTLSServer(fleet.NewSocket(fleet.SocketOptions{Repo: brepo, Identity: bKey,
		Limiter: auth.NewLoginLimiter(time.Now), Pair: bm.Pair, Member: bm}).Handler())
	defer bsrv.Close()

	ks := open(t)
	kn, _, krepo := notifyOn(t, ks, nil)
	if err := krepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	kKey := testKey(t)
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: krepo, Identity: kKey, Version: "dev", HTTPClient: csrv.Client(), Log: quiet(),
		Name: func(context.Context) string { return "home" },
		Shares: fleet.NewShareSource(fleet.ShareSourceOptions{Notify: kn, Repo: krepo, HostKeys: fleet.HostKeysFunc(hostList(nil)),
			Identity: kKey, Log: quiet()}),
	})

	run := func(f func(context.Context)) {
		rctx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { f(rctx); close(done) }()
		t.Cleanup(func() { stop(); <-done })
	}
	run(bm.Run)
	run(cm.Run)
	run(csc.Run)
	run(ctrl.Run)

	var bID string
	for _, x := range []struct {
		name, url, preset string
	}{{"b", bsrv.URL + "/api/fleet/connect", ""}, {"c", csrv.URL + "/api/fleet/connect", "analytics-readonly"}} {
		repo, key := brepo, bKey
		if x.name == "c" {
			repo, key = crepo, cKey
		}
		secret, _, err := fleet.NewPairing(ctx, repo, time.Now(), x.preset)
		if err != nil {
			t.Fatal(err)
		}
		inst, err := ctrl.Add(ctx, userActor.Principal, fleet.ConnText{URL: x.url, HostKeyFP: fleet.Fingerprint(key.PublicKey()), Secret: secret}.Encode(), x.name)
		if err != nil {
			t.Fatalf("add %s: %v", x.name, err)
		}
		if x.name == "b" {
			bID = inst.ID
		}
	}

	bAddr := netip.MustParseAddr(bOut)
	waitFor(t, ctx, "B's peer address on C", func() bool { return !csc.Blockable(bAddr) })
	if !slices.Contains(csc.FleetAuto(), bOut) || !csc.OwnAddr(bAddr) {
		t.Fatalf("C's automatic list %v, own %v", csc.FleetAuto(), csc.OwnAddr(bAddr))
	}
	if _, _, err := csc.Block(ctx, userActor.Principal, "", scanner.BlockInput{IP: bOut}, true); err == nil {
		t.Fatal("C accepts a manual block of B's peer address")
	}

	// B leaves the fleet: its address is no longer protected on C
	if err := ctrl.Remove(ctx, userActor.Principal, bID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, "B's address released on C", func() bool { return csc.Blockable(bAddr) })
}
