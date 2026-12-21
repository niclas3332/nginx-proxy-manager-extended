package fleet_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

// TestFleetBlockCopyOrigin: every copy of a fleet block carries the instance that made it (the controller's ID and
// name of the instance, the fleet block's start): an automatic block of alpha names alpha on alpha's and the
// controller's copy; a block an admin made on the controller names the controller (local).
func TestFleetBlockCopyOrigin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	tmp := httptest.NewTLSServer(http.NotFoundHandler()) // every httptest TLS server has the same certificate
	client := tmp.Client()
	tmp.Close()

	a := newBlockInstance(t, ctx, "alpha")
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
	ia := a.pair(t, ctx, ctrl)

	originOf := func(sc *scanner.Service, id string) *scanner.BlockOrigin {
		rows, err := sc.ListBlocks(ctx, scanner.BlockFilter{State: "active"})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if r.ID == id {
				return r.Origin
			}
		}
		return nil
	}
	check := func(what string, o *scanner.BlockOrigin, id, name string, at int64) {
		t.Helper()
		if o == nil || o.InstanceID != id || o.InstanceName != name || o.BlockedAt.UnixMilli() != at {
			t.Fatalf("%s: origin %+v, want %s %s %d", what, o, id, name, at)
		}
	}

	// an automatic block of alpha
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
	waitFor(t, ctx, "alpha holds the copy", func() bool { return a.holds(reported.ID) })
	check("alpha's copy", originOf(a.sc, reported.ID), ia.ID, "alpha", reported.CreatedAt)
	check("the controller's copy", originOf(csc, reported.ID), ia.ID, "alpha", reported.CreatedAt)

	// a block an admin made on the controller
	fb, _, err := svc.CreateFleetBlock(ctx, userActor.Principal, fleet.FleetBlockInput{Target: "203.0.113.9", Rule: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, "alpha holds the manual block", func() bool { return a.holds(fb.ID) })
	check("alpha's copy of the manual block", originOf(a.sc, fb.ID), fleet.LocalLiveID, "home", fb.CreatedAt)
}
