package fleet_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
)

// TestRulesShare runs the blocking rules share over a real fleet connection: without a share row the controller's
// rules apply on the instance; a threshold the controller saves arrives within one reconcile; an override on the
// instance keeps host sweep off there while the controller has it on; mode selected [] brings back the instance's own
// rules; a preset without settings:write drops the copy with a skip text; the controller removal clears the copy and
// the overrides.
func TestRulesShare(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	host, ctrlKey := testKey(t), testKey(t)
	if !fleet.SharedWith(nil, fleet.KindRules, "x") {
		t.Fatal("the blocking rules without a share row are not shared with every instance")
	}

	// instance: own threshold 7
	is := open(t)
	local := scanner.DefaultSettings()
	local.Threshold = 7
	if err := scanner.SaveSettings(ctx, is, local); err != nil {
		t.Fatal(err)
	}
	in, _, instRepo := notifyOn(t, is, nil)
	isc := scannerOn(t, is)
	applier := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: instRepo, Notify: in, Log: quiet(),
		Rules: isc.SetFleetRulesFrom, ClearRuleOverrides: isc.ClearRuleOverrides, CheckRules: isc.CheckFleetRules})
	m := fleet.NewMember(fleet.MemberOptions{
		Repo: instRepo, Identity: host, Tokens: authz.NewTokens(is, time.Now), Version: "dev", Shares: applier, Log: quiet(),
		Health: func(context.Context) fleet.Health { return fleet.Health{NginxRunning: true, DataFreeBytes: 5 << 30} },
	})
	sock := fleet.NewSocket(fleet.SocketOptions{Repo: instRepo, Identity: host, Limiter: auth.NewLoginLimiter(time.Now), Pair: m.Pair, Member: m})
	srv := httptest.NewTLSServer(sock.Handler())
	defer srv.Close()
	mctx, mstop := context.WithCancel(ctx)
	mran := make(chan struct{})
	go func() { m.Run(mctx); close(mran) }()
	defer func() { mstop(); <-mran }()

	// controller: own threshold 9
	cs := open(t)
	ctrlSet := scanner.DefaultSettings()
	ctrlSet.Threshold = 9
	if err := scanner.SaveSettings(ctx, cs, ctrlSet); err != nil {
		t.Fatal(err)
	}
	csc := scannerOn(t, cs)
	cn, _, crepo := notifyOn(t, cs, nil)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: crepo, Identity: ctrlKey, Version: "dev", HTTPClient: srv.Client(), Log: quiet(),
		Name: func(context.Context) string { return "home" },
		Shares: fleet.NewShareSource(fleet.ShareSourceOptions{Notify: cn, Repo: crepo, HostKeys: fleet.HostKeysFunc(hostList(nil)),
			Identity: ctrlKey, Log: quiet(), Rules: func() scanner.Rules { s, _ := csc.Settings(); return s.Rules() }}),
	})
	svc := fleet.NewService(fleet.ServiceOptions{Repo: crepo, Identity: ctrlKey, Controller: ctrl, Log: quiet()})
	csc.AddOnSettingsSaved(svc.SharesChanged)
	cctx, cstop := context.WithCancel(ctx)
	cran := make(chan struct{})
	go func() { ctrl.Run(cctx); close(cran) }()
	defer func() { cstop(); <-cran }()

	secret, _, err := fleet.NewPairing(ctx, instRepo, time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := ctrl.Add(ctx, userActor.Principal, fleet.ConnText{URL: srv.URL + "/api/fleet/connect",
		HostKeyFP: fleet.Fingerprint(host.PublicKey()), Secret: secret}.Encode(), "edge")
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	threshold := func() int { return isc.EffectiveSettings().Threshold }
	waitFor(t, ctx, "the controller's rules on the instance", func() bool { return threshold() == 9 })
	if v, err := isc.Rules(ctx); err != nil || v.Source != "fleet" || v.Controller != "home" {
		t.Fatalf("rules view %+v %v", v, err)
	}
	if own, _ := isc.Settings(); own.Threshold != 7 {
		t.Fatalf("the copy changed the instance's own settings: %d", own.Threshold)
	}

	// override host_sweep on the instance: off there, on at the controller
	if err := isc.SetRuleOverrides(ctx, userActor.Principal, "192.0.2.1", []string{scanner.RuleHostSweep}, false); err != nil {
		t.Fatal(err)
	}
	if isc.EffectiveSettings().HostSweep.Enabled || !isc.FleetRules().HostSweep.Enabled || !csc.EffectiveSettings().HostSweep.Enabled {
		t.Fatal("the override does not keep host sweep off on the instance only")
	}

	// the controller saves threshold 12: the instance has it within one reconcile, the override stays
	ctrlSet.Threshold = 12
	if _, err := csc.UpdateSettings(ctx, userActor.Principal, "192.0.2.1", ctrlSet, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, "threshold 12 on the instance", func() bool { return threshold() == 12 })
	if isc.EffectiveSettings().HostSweep.Enabled {
		t.Fatal("the new copy dropped the override")
	}

	// mode selected []: the instance uses its own rules again
	if err := crepo.PutShare(ctx, fleetstore.Share{Kind: fleet.KindRules, ObjectID: fleet.RulesObject, Mode: fleet.ShareSelected,
		Instances: []string{}}); err != nil {
		t.Fatal(err)
	}
	ctrl.SharesChanged()
	waitFor(t, ctx, "the own rules", func() bool { return isc.FleetRules() == nil && threshold() == 7 })
	if !isc.EffectiveSettings().HostSweep.Enabled {
		t.Fatal("an override applies without the fleet's rules")
	}

	// back to all, then a preset without settings:write: the copy goes, the controller shows the reason
	if err := crepo.DeleteShare(ctx, fleet.KindRules, fleet.RulesObject); err != nil {
		t.Fatal(err)
	}
	ctrl.SharesChanged()
	waitFor(t, ctx, "the copy again", func() bool { return threshold() == 12 })
	if err := m.SetPreset(ctx, userActor.Principal, "analytics-readonly"); err != nil {
		t.Fatal(err)
	}
	if isc.FleetRules() != nil || threshold() != 7 {
		t.Fatalf("the copy still applies without settings:write: threshold %d", threshold())
	}
	ctrl.SharesChanged()
	obj := fleet.ShareObject{Kind: fleet.KindRules, ID: fleet.RulesObject, Name: fleet.RulesName, Shareable: true}
	waitFor(t, ctx, "the reason on the controller", func() bool {
		v, err := svc.Shares(ctx, []fleet.ShareObject{obj})
		return err == nil && len(v[0].Status) == 1 && v[0].Status[0].Status == fleet.ShareSkipped &&
			strings.Contains(v[0].Status[0].Reason, "settings:write")
	})
	if st, _, _, _ := ctrl.Lookup(inst.ID); !slices.ContainsFunc(st.Skipped, func(s string) bool {
		return strings.HasPrefix(s, `Rules "Blocking rules": `)
	}) {
		t.Fatalf("skipped %q", st.Skipped)
	}
	if isc.FleetRules() != nil || threshold() != 7 {
		t.Fatal("the sync applied the rules without settings:write")
	}
	if err := m.SetPreset(ctx, userActor.Principal, "full-admin"); err != nil {
		t.Fatal(err)
	}
	ctrl.SharesChanged()
	waitFor(t, ctx, "the copy with full-admin", func() bool { return threshold() == 12 })

	// invalid shared rules are skipped with a text; the copy held stays (carry-over of the Task 1 review)
	bad := scanner.DefaultSettings().Rules()
	bad.Threshold = 0
	if err := applier.Apply(ctx, fleet.ShareSet{ScannerRules: &fleet.SharedRules{Rules: bad, Hash: "bad"}}, nil); err != nil {
		t.Fatal(err)
	}
	state, skipped, err := applier.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 1 || !strings.HasPrefix(skipped[0], `Rules "Blocking rules": the rules are invalid: `) {
		t.Fatalf("skipped %q", skipped)
	}
	if threshold() != 12 || !slices.ContainsFunc(state, func(c fleet.CopyState) bool { return c.Kind == fleet.KindRules && c.Hash != "bad" }) {
		t.Fatalf("the invalid rules replaced the copy: threshold %d state %+v", threshold(), state)
	}

	// a copy that would need a 17th distinct request rate with this instance's hosts is skipped; the held copy stays
	var many hosts.State
	for i := 1; i <= 16; i++ {
		many.Hosts = append(many.Hosts, hosts.Host{ID: fmt.Sprintf("h%d", i), Kind: hosts.KindProxy, Enabled: true,
			Limits: hosts.HostLimits{Rate: hosts.LimitSetting{Mode: hosts.LimitOwn, Value: i}}})
	}
	isc.SetHosts(many)
	rateOff := scanner.DefaultSettings().Rules()
	rateOff.RequestRate.Enabled = false
	if err := applier.Apply(ctx, fleet.ShareSet{ScannerRules: &fleet.SharedRules{Rules: rateOff, Hash: "rate-off"}}, nil); err != nil {
		t.Fatal(err)
	}
	if isc.EffectiveSettings().RequestRate.Enabled {
		t.Fatal("the copy with request_rate off was not applied")
	}
	rateOn := scanner.DefaultSettings().Rules() // the global 50 next to 16 own rates
	if err := applier.Apply(ctx, fleet.ShareSet{ScannerRules: &fleet.SharedRules{Rules: rateOn, Hash: "rate-on"}}, nil); err != nil {
		t.Fatal(err)
	}
	state, skipped, err = applier.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(skipped, func(s string) bool {
		return strings.HasPrefix(s, `Rules "Blocking rules": the rules are invalid here: `) && strings.Contains(s, "Too many different request rates")
	}) {
		t.Fatalf("skipped %q", skipped)
	}
	if isc.EffectiveSettings().RequestRate.Enabled ||
		!slices.ContainsFunc(state, func(c fleet.CopyState) bool { return c.Kind == fleet.KindRules && c.Hash == "rate-off" }) {
		t.Fatalf("the copy with too many rates replaced the held one: state %+v", state)
	}
	isc.SetHosts(hosts.State{})

	// the controller removal: own rules, no overrides, no copy
	if err := m.RemoveController(ctx, userActor.Principal); err != nil {
		t.Fatal(err)
	}
	if isc.FleetRules() != nil || threshold() != 7 || len(isc.RuleOverrides()) != 0 {
		t.Fatalf("after removal: fleet %v threshold %d overrides %v", isc.FleetRules(), threshold(), isc.RuleOverrides())
	}
	if v, ok, err := is.KVGet(ctx, "scanner.rule_overrides"); err != nil || ok {
		t.Fatalf("stored overrides after removal: %q %v %v", v, ok, err)
	}
	if r, _, err := fleet.RulesAtStart(ctx, instRepo); err != nil || r != nil {
		t.Fatalf("copy after removal: %v %v", r, err)
	}
}
