package fleet_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// scannerOn loads a scanner service on s.
func scannerOn(t *testing.T, s *store.Store) *scanner.Service {
	t.Helper()
	sc := scanner.New(scanner.Options{Store: s, BlockDir: t.TempDir(), Log: quiet()})
	if err := sc.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return sc
}

// allowHook records the calls of ShareApplierOptions.Allow and passes them to the scanner.
type allowHook struct {
	mu    sync.Mutex
	calls [][]string
	sc    *scanner.Service
}

func (h *allowHook) set(c, _, _ []string) { // hostnames and automatic addresses: not used here
	h.mu.Lock()
	h.calls = append(h.calls, c)
	h.mu.Unlock()
	if h.sc != nil {
		h.sc.SetSharedAllow(c)
	}
}

func (h *allowHook) last() ([]string, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.calls) == 0 {
		return nil, 0
	}
	return h.calls[len(h.calls)-1], len(h.calls)
}

func blockable(sc *scanner.Service, ip string) bool { return sc.Blockable(netip.MustParseAddr(ip)) }

// TestAllowListShare runs the fleet allow list over a real fleet connection: without a share row the copy reaches the
// instance and the scanner gets it; a local entry that the fleet list also holds keeps protecting its address after the
// controller removes it from the fleet list (Review Focus 4); mode selected [B] deletes instance A's copy (the hook
// gets nil); the controller removal moves the copy into the local allow list.
func TestAllowListShare(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	host, ctrlKey := testKey(t), testKey(t)
	if !fleet.SharedWith(nil, fleet.KindAllowList, "x") {
		t.Fatal("the allow list without a share row is not shared with every instance")
	}

	is := open(t)
	in, _, instRepo := notifyOn(t, is, nil)
	isc := scannerOn(t, is)
	if _, _, err := isc.AddAllow(ctx, userActor.Principal, "192.0.2.1", "198.51.100.7", false); err != nil {
		t.Fatal(err)
	}
	hook := &allowHook{sc: isc}
	applier := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: instRepo, Notify: in, Allow: hook.set, Log: quiet()})
	m := fleet.NewMember(fleet.MemberOptions{
		Repo: instRepo, Identity: host, Tokens: authz.NewTokens(is, time.Now), Version: "dev", Shares: applier, Log: quiet(),
		Health: func(context.Context) fleet.Health { return fleet.Health{NginxRunning: true, DataFreeBytes: 5 << 30} },
		MergeAllow: func(ctx context.Context, c []string) ([]string, error) {
			return isc.MergeAllow(ctx, authz.Principal{Kind: authz.PrincipalSystem, Label: "fleet"}, "fleet", c)
		},
	})
	sock := fleet.NewSocket(fleet.SocketOptions{Repo: instRepo, Identity: host, Limiter: auth.NewLoginLimiter(time.Now), Pair: m.Pair, Member: m})
	srv := httptest.NewTLSServer(sock.Handler())
	defer srv.Close()
	mctx, mstop := context.WithCancel(ctx)
	mran := make(chan struct{})
	go func() { m.Run(mctx); close(mran) }()
	defer func() { mstop(); <-mran }()

	cs := open(t)
	cn, _, crepo := notifyOn(t, cs, nil)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: crepo, Identity: ctrlKey, Version: "dev", HTTPClient: srv.Client(), Log: quiet(),
		Name: func(context.Context) string { return "home" },
		Shares: fleet.NewShareSource(fleet.ShareSourceOptions{Notify: cn, Repo: crepo, HostKeys: fleet.HostKeysFunc(hostList(nil)),
			Identity: ctrlKey, Log: quiet()}),
	})
	var ctrlList []string
	svc := fleet.NewService(fleet.ServiceOptions{Repo: crepo, Identity: ctrlKey, Controller: ctrl, Log: quiet(),
		OnAllowChanged: func(c []string) { ctrlList = c }})
	for _, c := range []string{"198.51.100.7", "203.0.113.0/24"} {
		if _, added, err := svc.AddFleetAllow(ctx, userActor.Principal, c, false, nil); err != nil || !added {
			t.Fatalf("add %s: %v %v", c, added, err)
		}
	}
	want := []string{"198.51.100.7/32", "203.0.113.0/24"}
	if !slices.Equal(ctrlList, want) {
		t.Fatalf("the fleet list does not apply on the controller: %v", ctrlList)
	}
	cctx, cstop := context.WithCancel(ctx)
	cran := make(chan struct{})
	go func() { ctrl.Run(cctx); close(cran) }()
	defer func() { cstop(); <-cran }()

	secret, _, err := fleet.NewPairing(ctx, instRepo, time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.Add(ctx, userActor.Principal, fleet.ConnText{URL: srv.URL + "/api/fleet/connect",
		HostKeyFP: fleet.Fingerprint(host.PublicKey()), Secret: secret}.Encode(), "edge"); err != nil {
		t.Fatalf("add: %v", err)
	}
	waitFor(t, ctx, "the copy on the instance", func() bool { return slices.Equal(isc.SharedAllow(), want) })
	if c, name := m.AllowCopy(); !slices.Equal(c, want) || name != "home" {
		t.Fatalf("copy %v from %q", c, name)
	}
	if blockable(isc, "203.0.113.5") {
		t.Fatal("a shared entry does not protect its address on the instance")
	}

	// Review Focus 4: the controller drops the entry that is also a local entry of the instance
	if err := svc.RemoveFleetAllow(ctx, userActor.Principal, "198.51.100.7", false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, "the shorter copy", func() bool { return slices.Equal(isc.SharedAllow(), []string{"203.0.113.0/24"}) })
	if blockable(isc, "198.51.100.7") {
		t.Fatal("the local entry no longer protects the address after the shared one was removed")
	}

	// mode selected [B]: instance A's copy is deleted
	if err := crepo.PutShare(ctx, fleetstore.Share{Kind: fleet.KindAllowList, ObjectID: fleet.AllowListObject, Mode: fleet.ShareSelected,
		Instances: []string{"B"}}); err != nil {
		t.Fatal(err)
	}
	ctrl.SharesChanged()
	waitFor(t, ctx, "the copy deleted", func() bool { c, n := hook.last(); return n > 0 && c == nil })
	if c, _ := m.AllowCopy(); c != nil || !blockable(isc, "203.0.113.5") {
		t.Fatalf("copy after the share was narrowed: %v", c)
	}

	// back to all, then the controller removal keeps the copy as local entries
	if err := crepo.DeleteShare(ctx, fleet.KindAllowList, fleet.AllowListObject); err != nil {
		t.Fatal(err)
	}
	ctrl.SharesChanged()
	waitFor(t, ctx, "the copy again", func() bool { return len(isc.SharedAllow()) == 1 })
	if err := m.RemoveController(ctx, userActor.Principal); err != nil {
		t.Fatal(err)
	}
	set, _ := isc.Settings()
	if !slices.Equal(set.AllowCIDRs, []string{"198.51.100.7/32", "203.0.113.0/24"}) || len(isc.SharedAllow()) != 0 {
		t.Fatalf("after removal: local %v shared %v", set.AllowCIDRs, isc.SharedAllow())
	}
	if blockable(isc, "203.0.113.5") {
		t.Fatal("the kept entry does not protect its address")
	}
}

// An invalid entry in the shared allow list: the list is skipped with a text, nothing is applied.
func TestAllowListInvalidSkipped(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	n, _, repo := notifyOn(t, s, nil)
	hook := &allowHook{}
	a := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: repo, Notify: n, Allow: hook.set, Log: quiet()})
	set := fleet.ShareSet{Allow: &fleet.SharedAllow{CIDRs: []string{"198.51.100.0/24", "not-an-address"}, Hash: "h1"}}
	if err := a.Apply(ctx, set, nil); err != nil {
		t.Fatal(err)
	}
	state, skipped, err := a.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], "the allow list is invalid: ") {
		t.Fatalf("skipped %q", skipped)
	}
	if len(state) != 0 {
		t.Fatalf("an invalid list was stored: %+v", state)
	}
	if _, calls := hook.last(); calls != 0 {
		t.Fatal("the scanner got an invalid list")
	}
}

// 95 local entries + 10 fleet entries: the local list holds 100, the last 5 are dropped and returned.
func TestKeepAllowMergesUpToCap(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	set := scanner.DefaultSettings()
	for i := range 95 {
		set.AllowCIDRs = append(set.AllowCIDRs, fmt.Sprintf("10.0.%d.0/24", i))
	}
	if err := scanner.SaveSettings(ctx, s, set); err != nil {
		t.Fatal(err)
	}
	sc := scannerOn(t, s)
	var shared []string
	for i := range 10 {
		shared = append(shared, fmt.Sprintf("198.51.100.%d", i))
	}
	dropped, err := fleet.KeepAllow(ctx, shared, func(ctx context.Context, c []string) ([]string, error) {
		return sc.MergeAllow(ctx, authz.Principal{Kind: authz.PrincipalSystem, Label: "fleet"}, "fleet", c)
	}, quiet())
	if err != nil {
		t.Fatal(err)
	}
	got, _ := sc.Settings()
	if len(got.AllowCIDRs) != 100 || got.AllowCIDRs[95] != "198.51.100.0/32" {
		t.Fatalf("local list (%d): %v", len(got.AllowCIDRs), got.AllowCIDRs[95:])
	}
	if !slices.Equal(dropped, []string{"198.51.100.5/32", "198.51.100.6/32", "198.51.100.7/32", "198.51.100.8/32", "198.51.100.9/32"}) {
		t.Fatalf("dropped %v", dropped)
	}
}

// A fleet add writes one scanner.allow_added entry after the after hook (the CrowdSec delete) with its details; a re-add
// is recorded only when the hook changed something, a dry run never calls the hook.
func TestAddFleetAllowAudit(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if err := fleetstore.Migrate(ctx, s.DB, s.Dialect); err != nil {
		t.Fatal(err)
	}
	repo := fleetstore.NewRepo(s, nil)
	if err := repo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	key := testKey(t)
	al := audit.NewLogger(s, time.Now)
	svc := fleet.NewService(fleet.ServiceOptions{Repo: repo, Identity: key, Audit: al, Log: quiet(),
		Controller: fleet.NewController(fleet.ControllerOptions{Repo: repo, Identity: key, Log: quiet()})})
	entries := func() []audit.Entry {
		t.Helper()
		l, err := al.Find(ctx, audit.ListOptions{ActionPrefix: "scanner.allow_added", Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	deleted := 0
	after := func(target netip.Prefix, added bool) map[string]any {
		if target.String() != "203.0.113.0/24" {
			t.Errorf("target %v", target)
		}
		if deleted == 0 {
			return nil
		}
		return map[string]any{"crowdsec_deleted": deleted}
	}
	if _, _, err := svc.AddFleetAllow(ctx, userActor.Principal, "203.0.113.0/24", true, func(netip.Prefix, bool) map[string]any {
		t.Error("after ran on a dry run")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	deleted = 2
	if _, added, err := svc.AddFleetAllow(ctx, userActor.Principal, "203.0.113.0/24", false, after); err != nil || !added {
		t.Fatalf("add: %v %v", added, err)
	}
	if l := entries(); len(l) != 1 || l[0].Details["fleet"] != true || l[0].Details["crowdsec_deleted"] != float64(2) {
		t.Fatalf("audit after add: %+v", l)
	}
	deleted = 0 // re-add, nothing at CrowdSec: no entry
	if _, added, err := svc.AddFleetAllow(ctx, userActor.Principal, "203.0.113.0/24", false, after); err != nil || added {
		t.Fatalf("re-add: %v %v", added, err)
	}
	if l := entries(); len(l) != 1 {
		t.Fatalf("re-add without a CrowdSec change was audited: %+v", l)
	}
	deleted = 1 // re-add that deleted a decision: recorded with added false
	if _, _, err := svc.AddFleetAllow(ctx, userActor.Principal, "203.0.113.0/24", false, after); err != nil {
		t.Fatal(err)
	}
	if l := entries(); len(l) != 2 || l[0].Details["added"] != false || l[0].Details["crowdsec_deleted"] != float64(1) {
		t.Fatalf("re-add with a CrowdSec delete: %+v", l)
	}
}

// A fleet token without settings:write on all resources gets no allow list copy (final review Important 1): a preset
// change removes the copy at once, the next sync skips the list with a reason the controller shows, and a preset with
// the right gets the list again at the next sync.
func TestAllowListNeedsSettingsWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	host, ctrlKey := testKey(t), testKey(t)

	is := open(t)
	in, _, instRepo := notifyOn(t, is, nil)
	isc := scannerOn(t, is)
	hook := &allowHook{sc: isc}
	applier := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: instRepo, Notify: in, Allow: hook.set, Log: quiet()})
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

	cs := open(t)
	cn, _, crepo := notifyOn(t, cs, nil)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: crepo, Identity: ctrlKey, Version: "dev", HTTPClient: srv.Client(), Log: quiet(),
		Name: func(context.Context) string { return "home" },
		Shares: fleet.NewShareSource(fleet.ShareSourceOptions{Notify: cn, Repo: crepo, HostKeys: fleet.HostKeysFunc(hostList(nil)),
			Identity: ctrlKey, Log: quiet()}),
	})
	svc := fleet.NewService(fleet.ServiceOptions{Repo: crepo, Identity: ctrlKey, Controller: ctrl, Log: quiet()})
	if _, _, err := svc.AddFleetAllow(ctx, userActor.Principal, "203.0.113.0/24", false, nil); err != nil {
		t.Fatal(err)
	}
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
	waitFor(t, ctx, "the copy with full-admin", func() bool { return len(isc.SharedAllow()) == 1 })

	if err := m.SetPreset(ctx, userActor.Principal, "analytics-readonly"); err != nil {
		t.Fatal(err)
	}
	if len(isc.SharedAllow()) != 0 || !blockable(isc, "203.0.113.5") {
		t.Fatalf("the shared entry still applies without settings:write: %v", isc.SharedAllow())
	}
	if c, _ := m.AllowCopy(); c != nil {
		t.Fatalf("copy kept without settings:write: %v", c)
	}
	ctrl.SharesChanged()
	waitFor(t, ctx, "the reason on the controller", func() bool {
		st, _, _, _ := ctrl.Lookup(inst.ID)
		return slices.ContainsFunc(st.Skipped, func(s string) bool { return strings.Contains(s, "settings:write") })
	})
	if len(isc.SharedAllow()) != 0 || !blockable(isc, "203.0.113.5") {
		t.Fatalf("the sync applied the list without settings:write: %v", isc.SharedAllow())
	}

	if err := m.SetPreset(ctx, userActor.Principal, "full-admin"); err != nil {
		t.Fatal(err)
	}
	ctrl.SharesChanged()
	waitFor(t, ctx, "the copy again", func() bool { return len(isc.SharedAllow()) == 1 })
	if blockable(isc, "203.0.113.5") {
		t.Fatal("the shared entry does not protect its address after the right came back")
	}
}
