package fleet_test

import (
	"context"
	"fmt"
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

// realIPByHost sets X-Real-IP per destination host, like the nginx of each instance sets the controller's address as
// that instance sees it.
type realIPByHost struct {
	rt http.RoundTripper
	ip map[string]string // host:port → address
}

func (r realIPByHost) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	if ip := r.ip[req.URL.Host]; ip != "" {
		req.Header.Set("X-Real-IP", ip)
	}
	return r.rt.RoundTrip(req)
}

// TestControllerSelfAddr: the controller's own public address as its instances see it is one of the controller's
// automatic fleet addresses (never blocked, own traffic) once at least two instances and more than half of the reports
// name it; one report alone, a split vote or a private address never count.
func TestControllerSelfAddr(t *testing.T) {
	const self = "203.0.113.9"
	for _, c := range []struct {
		name string
		seen []string // the controller's address as each instance sees it
		want string   // the self address in the automatic list ("" = none)
	}{
		{"two of two", []string{self, self}, self},
		{"one report alone", []string{self}, ""},
		{"split", []string{self, "198.51.100.9"}, ""},
		{"private", []string{"10.1.2.3", "10.1.2.3"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			run := func(f func(context.Context)) {
				rctx, stop := context.WithCancel(ctx)
				done := make(chan struct{})
				go func() { f(rctx); close(done) }()
				t.Cleanup(func() { stop(); <-done })
			}

			// the members; each one's nginx sees the controller as c.seen[i]
			type pairing struct{ url, fp, secret string }
			var pairs []pairing
			seen := map[string]string{}
			var rt http.RoundTripper
			for i, addr := range c.seen {
				ms := open(t)
				mn, _, mrepo := notifyOn(t, ms, nil)
				mKey := testKey(t)
				ma := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: mrepo, Notify: mn, Log: quiet()})
				m := fleet.NewMember(fleet.MemberOptions{Repo: mrepo, Identity: mKey, Tokens: authz.NewTokens(ms, time.Now), Version: "dev",
					Shares: ma, Log: quiet()})
				srv := httptest.NewTLSServer(fleet.NewSocket(fleet.SocketOptions{Repo: mrepo, Identity: mKey,
					Limiter: auth.NewLoginLimiter(time.Now), Pair: m.Pair, Member: m}).Handler())
				t.Cleanup(srv.Close)
				if rt == nil {
					rt = srv.Client().Transport // the test certificate is the same for every test server
				}
				run(m.Run)
				secret, _, err := fleet.NewPairing(ctx, mrepo, time.Now(), "")
				if err != nil {
					t.Fatalf("pairing %d: %v", i, err)
				}
				seen[srv.Listener.Addr().String()] = addr
				pairs = append(pairs, pairing{url: srv.URL + "/api/fleet/connect", fp: fleet.Fingerprint(mKey.PublicKey()), secret: secret})
			}

			// the controller with a scanner and the automatic list like the server wires it
			ks := open(t)
			kn, _, krepo := notifyOn(t, ks, nil)
			if err := krepo.SetRole(ctx, fleet.RoleController); err != nil {
				t.Fatal(err)
			}
			ksc := scanner.New(scanner.Options{Store: ks, BlockDir: t.TempDir(), Log: quiet()})
			if err := ksc.Load(ctx); err != nil {
				t.Fatal(err)
			}
			kAuto := fleet.NewAutoSet(krepo, ksc.SetFleetAuto)
			kAuto.Init(ctx)
			kKey := testKey(t)
			ctrl := fleet.NewController(fleet.ControllerOptions{
				Repo: krepo, Identity: kKey, Version: "dev", Log: quiet(),
				HTTPClient: &http.Client{Transport: realIPByHost{rt: rt, ip: seen}},
				Name:       func(context.Context) string { return "home" },
				Shares: fleet.NewShareSource(fleet.ShareSourceOptions{Notify: kn, Repo: krepo, HostKeys: fleet.HostKeysFunc(hostList(nil)),
					Identity: kKey, Log: quiet()}),
				OnAutoAddrs: kAuto.SetOwn, OnSelfAddr: kAuto.SetSelf,
			})
			run(ksc.Run)
			run(ctrl.Run)
			var ids []string
			for i, p := range pairs {
				inst, err := ctrl.Add(ctx, userActor.Principal, fleet.ConnText{URL: p.url, HostKeyFP: p.fp, Secret: p.secret}.Encode(),
					fmt.Sprintf("m%d", i))
				if err != nil {
					t.Fatalf("add m%d: %v", i, err)
				}
				ids = append(ids, inst.ID)
			}

			// every instance reported the address it sees
			waitFor(t, ctx, "the reports of every instance", func() bool {
				n := 0
				for _, a := range ctrl.ControllerAddresses() {
					n += a.Instances
				}
				return n == len(c.seen)
			})
			if c.want == "" {
				for _, a := range c.seen {
					if slices.Contains(ksc.FleetAuto(), a) {
						t.Fatalf("the automatic list holds %s: %v", a, ksc.FleetAuto())
					}
				}
				if a := netip.MustParseAddr(c.seen[0]); a.IsPrivate() {
					return // private addresses are never blocked anyway
				}
				if !ksc.Blockable(netip.MustParseAddr(c.seen[0])) {
					t.Fatalf("%s is never blocked", c.seen[0])
				}
				return
			}
			want := netip.MustParseAddr(c.want)
			waitFor(t, ctx, "the self address in the automatic list", func() bool {
				return slices.Contains(ksc.FleetAuto(), c.want)
			})
			if !slices.ContainsFunc(ksc.OwnPrefixes(), func(p netip.Prefix) bool { return p.Contains(want) }) {
				t.Fatalf("own prefixes lack %s: %v", c.want, ksc.OwnPrefixes())
			}
			if ksc.Blockable(want) {
				t.Fatalf("%s can be blocked", c.want)
			}
			// one instance leaves: one report alone no longer decides
			if err := ctrl.Remove(ctx, userActor.Principal, ids[0]); err != nil {
				t.Fatal(err)
			}
			waitFor(t, ctx, "the self address gone", func() bool { return !slices.Contains(ksc.FleetAuto(), c.want) })
		})
	}
}

// TestControllerSelfAddrStored: the controller keeps its own address across a restart (kv fleet.self_addr): it applies
// before any instance reports again, and it goes when a removal leaves no majority.
func TestControllerSelfAddrStored(t *testing.T) {
	const self = "203.0.113.9"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := func(f func(context.Context)) (stop func()) {
		rctx, c := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { f(rctx); close(done) }()
		var once bool
		stop = func() {
			if !once {
				once = true
				c()
				<-done
			}
		}
		t.Cleanup(stop)
		return stop
	}

	type pairing struct{ url, fp, secret string }
	var pairs []pairing
	var stops []func()
	seen := map[string]string{}
	var rt http.RoundTripper
	for i := range 2 {
		ms := open(t)
		mn, _, mrepo := notifyOn(t, ms, nil)
		mKey := testKey(t)
		ma := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: mrepo, Notify: mn, Log: quiet()})
		m := fleet.NewMember(fleet.MemberOptions{Repo: mrepo, Identity: mKey, Tokens: authz.NewTokens(ms, time.Now), Version: "dev",
			Shares: ma, Log: quiet()})
		srv := httptest.NewTLSServer(fleet.NewSocket(fleet.SocketOptions{Repo: mrepo, Identity: mKey,
			Limiter: auth.NewLoginLimiter(time.Now), Pair: m.Pair, Member: m}).Handler())
		t.Cleanup(srv.Close)
		if rt == nil {
			rt = srv.Client().Transport
		}
		stopM := start(m.Run)
		stops = append(stops, func() { stopM(); srv.CloseClientConnections(); srv.Close() })
		secret, _, err := fleet.NewPairing(ctx, mrepo, time.Now(), "")
		if err != nil {
			t.Fatalf("pairing %d: %v", i, err)
		}
		seen[srv.Listener.Addr().String()] = self
		pairs = append(pairs, pairing{url: srv.URL + "/api/fleet/connect", fp: fleet.Fingerprint(mKey.PublicKey()), secret: secret})
	}

	ks := open(t)
	kn, _, krepo := notifyOn(t, ks, nil)
	if err := krepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	kKey := testKey(t)
	// controller starts a controller with a new scanner and automatic list on the same store, like a restart
	controller := func() (*fleet.Controller, *scanner.Service, func()) {
		ksc := scanner.New(scanner.Options{Store: ks, BlockDir: t.TempDir(), Log: quiet()})
		if err := ksc.Load(ctx); err != nil {
			t.Fatal(err)
		}
		auto := fleet.NewAutoSet(krepo, ksc.SetFleetAuto)
		auto.Init(ctx)
		ctrl := fleet.NewController(fleet.ControllerOptions{
			Repo: krepo, Identity: kKey, Version: "dev", Log: quiet(),
			HTTPClient: &http.Client{Transport: realIPByHost{rt: rt, ip: seen}},
			Name:       func(context.Context) string { return "home" },
			Shares: fleet.NewShareSource(fleet.ShareSourceOptions{Notify: kn, Repo: krepo, HostKeys: fleet.HostKeysFunc(hostList(nil)),
				Identity: kKey, Log: quiet()}),
			OnAutoAddrs: auto.SetOwn, OnSelfAddr: auto.SetSelf,
		})
		stopS := start(ksc.Run)
		stopC := start(ctrl.Run)
		return ctrl, ksc, func() { stopC(); stopS() }
	}

	ctrl, ksc, stopCtrl := controller()
	var ids []string
	for i, p := range pairs {
		inst, err := ctrl.Add(ctx, userActor.Principal, fleet.ConnText{URL: p.url, HostKeyFP: p.fp, Secret: p.secret}.Encode(), fmt.Sprintf("m%d", i))
		if err != nil {
			t.Fatalf("add m%d: %v", i, err)
		}
		ids = append(ids, inst.ID)
	}
	waitFor(t, ctx, "the self address", func() bool { return slices.Contains(ksc.FleetAuto(), self) })

	// restart with every instance unreachable: the stored address applies without a report
	stopCtrl()
	for _, s := range stops {
		s()
	}
	ctrl, ksc, _ = controller()
	waitFor(t, ctx, "the stored self address after the restart", func() bool { return slices.Contains(ksc.FleetAuto(), self) })
	if n := len(ctrl.ControllerAddresses()); n != 0 {
		t.Fatalf("reports after the restart: %d", n)
	}

	// a removal that leaves no majority drops it
	if err := ctrl.Remove(ctx, userActor.Principal, ids[0]); err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, "the self address gone", func() bool { return !slices.Contains(ksc.FleetAuto(), self) })
	if !ksc.Blockable(netip.MustParseAddr(self)) {
		t.Fatal("the address is still never blocked")
	}
}
