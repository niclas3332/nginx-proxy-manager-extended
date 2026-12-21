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
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

// A request to a honeypot host on instance alpha (ban forever) becomes a fleet block with rule
// honeypot:trap.example.com and no end; beta holds it with reason fleet:honeypot:trap.example.com.
func TestFleetHoneypotBlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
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
	a.pair(t, ctx, ctrl)
	b.pair(t, ctx, ctrl)

	a.sc.SetHosts(hosts.State{Hosts: []hosts.Host{{ID: "pot", Name: "trap", Kind: hosts.KindHoneypot, Enabled: true,
		Domains: []string{"trap.example.com"}, Network: hosts.NetworkPolicy{Mode: "everyone"},
		Honeypot: &hosts.HoneypotConfig{Response: hosts.HoneypotClose, Ban: hosts.HoneypotBanEver}}}})
	ip := netip.MustParseAddr("203.0.113.30")
	a.sc.Observe(&analytics.Request{TS: time.Now().UnixMilli(), HostID: "pot", Path: "/", Status: 444, UA: "x", IP: ip})

	var fb fleetstore.FleetBlock
	waitFor(t, ctx, "the honeypot block on the controller", func() bool {
		list, _ := svc.FleetBlocks(ctx)
		for _, x := range list {
			if x.Target == ip.String() {
				fb = x
				return true
			}
		}
		return false
	})
	if fb.Rule != "honeypot:trap.example.com" || fb.Source != "alpha" || fb.ExpiresAt != 0 {
		t.Fatalf("fleet block %+v", fb)
	}
	waitFor(t, ctx, "the honeypot block on beta", func() bool { return b.holds(fb.ID) })
	rows, err := b.sc.ListBlocks(ctx, scanner.BlockFilter{State: "active", IP: ip.String()})
	if err != nil || len(rows) != 1 || rows[0].Reason != "fleet:honeypot:trap.example.com" || !rows[0].ExpiresAt.IsZero() {
		t.Fatalf("beta's block %+v %v", rows, err)
	}
}
