package fleet_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/notify"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

type hostList []hosts.Host

func (l hostList) ListHosts(context.Context) ([]hosts.Host, error) { return l, nil }

type mutableHosts struct{ list []hosts.Host }

func (m *mutableHosts) ListHosts(context.Context) ([]hosts.Host, error) { return m.list, nil }

var userActor = proxy.Actor{Principal: authz.SessionPrincipal("u1", "admin"), IP: "192.0.2.1"}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// notifyOn opens a notify service on s (with the fleet tables) and the share applier of that instance.
func notifyOn(t *testing.T, s *store.Store, hl fleet.HostLister) (*notify.Service, *fleet.ShareApplier, *fleetstore.Repo) {
	t.Helper()
	if err := fleetstore.Migrate(context.Background(), s.DB, s.Dialect); err != nil {
		t.Fatal(err)
	}
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	n := notify.New(notify.Options{Store: s, Box: box, Audit: audit.NewLogger(s, time.Now), Hosts: hl, Log: quiet()})
	repo := fleetstore.NewRepo(s, nil)
	a := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: repo, Notify: n, HostIDs: fleet.HostIDsFunc(hl), Log: quiet()})
	n.SetManagedCheck(a.IsManaged)
	return n, a, repo
}

func webhookShare(name, hash string) fleet.SharedChannel {
	return fleet.SharedChannel{OriginID: "c1", Name: name, Type: "webhook", Enabled: true,
		Config: map[string]string{"format": "json"}, Secrets: map[string]string{"url": "https://hooks.example.test/a"}, Hash: hash}
}

func TestShareApplyAndGuard(t *testing.T) {
	ctx := context.Background()
	n, a, repo := notifyOn(t, open(t), nil)
	set := fleet.ShareSet{
		Channels: []fleet.SharedChannel{webhookShare("Phone", "h1")},
		Rules:    []fleet.SharedRule{{OriginID: "r1", Name: "All", Enabled: true, EventTypes: []string{"*"}, ChannelOriginIDs: []string{"c1"}, Hash: "hr"}},
	}
	if err := a.Apply(ctx, set, nil); err != nil {
		t.Fatal(err)
	}
	chans, _ := n.ListChannels(ctx)
	rules, _ := n.ListRules(ctx)
	if len(chans) != 1 || chans[0].Name != "Phone" || len(rules) != 1 || len(rules[0].ChannelIDs) != 1 || rules[0].ChannelIDs[0] != chans[0].ID {
		t.Fatalf("after apply: %+v %+v", chans, rules)
	}
	cc, _ := repo.ListCopies(ctx, fleet.KindChannel)
	rc, _ := repo.ListCopies(ctx, fleet.KindRule)
	if len(cc) != 1 || len(rc) != 1 || cc[0].LocalID != chans[0].ID || cc[0].Hash != "h1" {
		t.Fatalf("copies: %+v %+v", cc, rc)
	}
	localID := chans[0].ID

	in := notify.Channel{Name: "Mine", Type: "webhook", Enabled: true, Config: map[string]string{"format": "json"}}
	if _, err := n.UpdateChannel(ctx, userActor, localID, in, false); !errors.Is(err, notify.ErrFleetManaged) {
		t.Fatalf("update copy: %v", err)
	}
	if _, err := n.DeleteRule(ctx, userActor, rules[0].ID, false); !errors.Is(err, notify.ErrFleetManaged) {
		t.Fatalf("delete copy: %v", err)
	}

	set.Channels[0] = webhookShare("Phone 2", "h2")
	if err := a.Apply(ctx, fleet.ShareSet{Channels: set.Channels}, nil); err != nil {
		t.Fatal(err)
	}
	chans, _ = n.ListChannels(ctx)
	if len(chans) != 1 || chans[0].ID != localID || chans[0].Name != "Phone 2" {
		t.Fatalf("after rename: %+v", chans)
	}
	state, _, err := a.State(ctx)
	if err != nil || len(state) != 2 {
		t.Fatalf("state %+v %v", state, err)
	}
	for _, c := range state {
		if c.Kind == fleet.KindChannel && c.Hash != "h2" {
			t.Fatalf("channel hash %q", c.Hash)
		}
	}

	if err := a.Apply(ctx, fleet.ShareSet{}, []fleet.CopyRef{{Kind: fleet.KindChannel, OriginID: "c1"}, {Kind: fleet.KindRule, OriginID: "r1"}}); err != nil {
		t.Fatal(err)
	}
	chans, _ = n.ListChannels(ctx)
	rules, _ = n.ListRules(ctx)
	cc, _ = repo.ListCopies(ctx, fleet.KindChannel)
	if len(chans) != 0 || len(rules) != 0 || len(cc) != 0 {
		t.Fatalf("after delete: %+v %+v %+v", chans, rules, cc)
	}
}

func TestShareRuleHostKeySkip(t *testing.T) {
	ctx := context.Background()
	hl := hostList{{ID: "h1", Name: "Shop", Kind: hosts.KindProxy, Domains: []string{"a.example.test"}}}
	n, a, _ := notifyOn(t, open(t), hl)
	set := fleet.ShareSet{
		Channels: []fleet.SharedChannel{webhookShare("Phone", "h1")},
		Rules: []fleet.SharedRule{
			{OriginID: "r1", Name: "Elsewhere", Enabled: true, EventTypes: []string{"*"}, HostKeys: []string{"proxy/missing.example.test"}, ChannelOriginIDs: []string{"c1"}, Hash: "x"},
			{OriginID: "r2", Name: "Shop", Enabled: true, EventTypes: []string{"*"}, HostKeys: []string{fleet.HostKeyOf(hl[0])}, ChannelOriginIDs: []string{"c1"}, Hash: "y"},
		},
	}
	if err := a.Apply(ctx, set, nil); err != nil {
		t.Fatal(err)
	}
	rules, _ := n.ListRules(ctx)
	if len(rules) != 1 || rules[0].Name != "Shop" || len(rules[0].HostIDs) != 1 || rules[0].HostIDs[0] != "h1" {
		t.Fatalf("rules %+v", rules)
	}
	state, skipped, err := a.State(ctx)
	if err != nil || len(state) != 2 {
		t.Fatalf("state %+v %v", state, err)
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], `"Elsewhere"`) || !strings.Contains(skipped[0], "missing.example.test") {
		t.Fatalf("skipped %q", skipped)
	}
}

// TestRemoveControllerKeepsCopies runs the share flow over a real fleet connection: the controller's channels
// (a webhook and a Web Push channel with one browser), its rule and a later rename reach the instance; after
// the controller is removed the copies are normal local objects.
func TestRemoveControllerKeepsCopies(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	host, ctrlKey := testKey(t), testKey(t)

	is := open(t)
	in, applier, instRepo := notifyOn(t, is, nil)
	tokens := authz.NewTokens(is, time.Now)
	m := fleet.NewMember(fleet.MemberOptions{
		Repo: instRepo, Identity: host, Tokens: tokens, Version: "dev", Shares: applier, Log: quiet(),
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
	cn, _, _ := notifyOn(t, cs, nil)
	hook, err := cn.CreateChannel(ctx, userActor, notify.Channel{Name: "Hook", Type: "webhook", Enabled: true,
		Config: map[string]string{"format": "json"}, Secrets: map[string]string{"url": "https://hooks.example.test/a"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	push, err := cn.CreateChannel(ctx, userActor, notify.Channel{Name: "Browsers", Type: "webpush", Enabled: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	uaPriv, _ := ecdh.P256().GenerateKey(rand.Reader)
	authKey := make([]byte, 16)
	_, _ = rand.Read(authKey)
	b64 := base64.RawURLEncoding
	if _, err := cn.AddSubscription(ctx, userActor, push.ID, notify.SubscriptionInput{Endpoint: "https://push.example.test/s/1",
		P256DH: b64.EncodeToString(uaPriv.PublicKey().Bytes()), Auth: b64.EncodeToString(authKey), Name: "Phone"}); err != nil {
		t.Fatal(err)
	}
	if _, err := cn.CreateRule(ctx, userActor, notify.Rule{Name: "All", Enabled: true, EventTypes: []string{"*"},
		ChannelIDs: []string{hook.ID, push.ID}}, false); err != nil {
		t.Fatal(err)
	}
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: fleetstore.NewRepo(cs, nil), Identity: ctrlKey, Version: "dev", HTTPClient: srv.Client(), Log: quiet(),
		Name: func(context.Context) string { return "home" }, Shares: fleet.NewNotifyShareSource(cn, fleet.HostKeysFunc(hostList(nil)), ctrlKey, nil),
	})
	cn.SetOnChange(ctrl.SharesChanged)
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
	var pushCopy notify.Channel
	waitFor(t, ctx, "copies on the instance", func() bool {
		chans, _ := in.ListChannels(ctx)
		rules, _ := in.ListRules(ctx)
		for _, c := range chans {
			if c.Type == "webpush" {
				pushCopy = c
			}
		}
		if len(chans) != 2 || len(rules) != 1 || len(rules[0].ChannelIDs) != 2 || pushCopy.ID == "" {
			return false
		}
		subs, _ := in.ListSubscriptions(ctx, pushCopy.ID)
		return len(subs) == 1 && subs[0].Label == "Phone"
	})
	if _, ok := pushCopy.Secrets[notify.FleetVAPIDSecret]; !ok {
		t.Fatalf("webpush copy without the controller VAPID key: %v", pushCopy.Secrets)
	}

	if _, err := cn.UpdateChannel(ctx, userActor, hook.ID, notify.Channel{Name: "Hook 2", Type: "webhook", Enabled: true,
		Config: map[string]string{"format": "json"}}, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, "rename on the instance", func() bool {
		chans, _ := in.ListChannels(ctx)
		for _, c := range chans {
			if c.Name == "Hook 2" {
				return true
			}
		}
		return false
	})

	if err := m.RemoveController(ctx, userActor.Principal); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{fleet.KindChannel, fleet.KindRule, fleet.KindSubscription} {
		if l, _ := instRepo.ListCopies(ctx, kind); len(l) != 0 {
			t.Fatalf("%s copies after removal: %+v", kind, l)
		}
	}
	chans, _ := in.ListChannels(ctx)
	if len(chans) != 2 {
		t.Fatalf("channels after removal: %+v", chans)
	}
	for _, c := range chans {
		upd := notify.Channel{Name: c.Name + " (local)", Type: c.Type, Enabled: true, Config: c.Config}
		if _, err := in.UpdateChannel(ctx, userActor, c.ID, upd, false); err != nil {
			t.Fatalf("update %s after removal: %v", c.Type, err)
		}
	}
}

// A rule copied with a reduced host filter is resolved again at the next reconcile: its stored hash differs from
// the controller's, so the controller resends it, and a host created later joins the filter.
func TestSharePartialRuleResolvedAgain(t *testing.T) {
	ctx := context.Background()
	a1 := hosts.Host{ID: "hA", Name: "A", Kind: hosts.KindProxy, Domains: []string{"a.example.test"}}
	b1 := hosts.Host{ID: "hB", Name: "B", Kind: hosts.KindProxy, Domains: []string{"b.example.test"}}
	hl := &mutableHosts{list: []hosts.Host{a1}}
	n, a, _ := notifyOn(t, open(t), hl)
	rule := fleet.SharedRule{OriginID: "r1", Name: "Both", Enabled: true, EventTypes: []string{"*"},
		HostKeys: []string{fleet.HostKeyOf(a1), fleet.HostKeyOf(b1)}, ChannelOriginIDs: []string{"c1"}, Hash: "hr"}
	if err := a.Apply(ctx, fleet.ShareSet{Channels: []fleet.SharedChannel{webhookShare("Phone", "h1")}, Rules: []fleet.SharedRule{rule}}, nil); err != nil {
		t.Fatal(err)
	}
	rules, _ := n.ListRules(ctx)
	if len(rules) != 1 || len(rules[0].HostIDs) != 1 || rules[0].HostIDs[0] != "hA" {
		t.Fatalf("reduced rule: %+v", rules)
	}
	state, skipped, err := a.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range state {
		if c.Kind == fleet.KindRule && c.Hash == "hr" {
			t.Fatal("partly applied rule stored with the controller hash: it would never be resent")
		}
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], "b.example.test") {
		t.Fatalf("skipped %q", skipped)
	}

	hl.list = append(hl.list, b1)
	if err := a.Apply(ctx, fleet.ShareSet{Rules: []fleet.SharedRule{rule}}, nil); err != nil {
		t.Fatal(err)
	}
	rules, _ = n.ListRules(ctx)
	if len(rules) != 1 || !slices.Equal(slices.Sorted(slices.Values(rules[0].HostIDs)), []string{"hA", "hB"}) {
		t.Fatalf("rule after host B appeared: %+v", rules)
	}
	if _, skipped, _ := a.State(ctx); len(skipped) != 0 {
		t.Fatalf("skipped after full apply %q", skipped)
	}
}

// A browser subscribed to a local channel is never taken by the fleet apply, and a user cannot take a copied one.
func TestShareSubscriptionEndpointGuard(t *testing.T) {
	ctx := context.Background()
	n, a, _ := notifyOn(t, open(t), nil)
	b64 := base64.RawURLEncoding
	keys := func() (string, string) {
		uaPriv, _ := ecdh.P256().GenerateKey(rand.Reader)
		authKey := make([]byte, 16)
		_, _ = rand.Read(authKey)
		return b64.EncodeToString(uaPriv.PublicKey().Bytes()), b64.EncodeToString(authKey)
	}
	localCh, err := n.CreateChannel(ctx, userActor, notify.Channel{Name: "Local", Type: "webpush", Enabled: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	p1, a1 := keys()
	const shared, copied = "https://push.example.test/s/shared", "https://push.example.test/s/copied"
	if _, err := n.AddSubscription(ctx, userActor, localCh.ID, notify.SubscriptionInput{Endpoint: shared, P256DH: p1, Auth: a1, Name: "Mine"}); err != nil {
		t.Fatal(err)
	}
	p2, a2 := keys()
	set := fleet.ShareSet{
		Channels: []fleet.SharedChannel{{OriginID: "c1", Name: "Browsers", Type: "webpush", Enabled: true, Hash: "h"}},
		Subs: []fleet.SharedSub{
			{OriginID: "s1", ChannelOriginID: "c1", Label: "Same", Endpoint: shared, P256dh: p1, Auth: a1, Hash: "x"},
			{OriginID: "s2", ChannelOriginID: "c1", Label: "Other", Endpoint: copied, P256dh: p2, Auth: a2, Hash: "y"},
		},
	}
	if err := a.Apply(ctx, set, nil); err != nil {
		t.Fatal(err)
	}
	if subs, _ := n.ListSubscriptions(ctx, localCh.ID); len(subs) != 1 || subs[0].Label != "Mine" {
		t.Fatalf("local subscription taken: %+v", subs)
	}
	_, skipped, _ := a.State(ctx)
	if len(skipped) != 1 || !strings.Contains(skipped[0], `"Same"`) {
		t.Fatalf("skipped %q", skipped)
	}
	if _, err := n.AddSubscription(ctx, userActor, localCh.ID, notify.SubscriptionInput{Endpoint: copied, P256DH: p2, Auth: a2}); !errors.Is(err, notify.ErrFleetManaged) {
		t.Fatalf("user took a copied subscription: %v", err)
	}
}

// Share hashes are keyed by the identity: the same identity gives the same hash, another one a different hash, and no
// hash equals the plain SHA-256 of the item.
func TestShareHashKeyed(t *testing.T) {
	ctx := context.Background()
	n, _, _ := notifyOn(t, open(t), nil)
	if _, err := n.CreateChannel(ctx, userActor, notify.Channel{Name: "Hook", Type: "webhook", Enabled: true,
		Config: map[string]string{"format": "json"}, Secrets: map[string]string{"url": "https://hooks.example.test/a"}}, false); err != nil {
		t.Fatal(err)
	}
	a, b := testKey(t), testKey(t)
	snap := func(id ssh.Signer) string {
		set, err := fleet.NewNotifyShareSource(n, fleet.HostKeysFunc(hostList(nil)), id, nil).Snapshot(ctx, "x")
		if err != nil || len(set.Channels) != 1 {
			t.Fatalf("snapshot: %v %+v", err, set)
		}
		return set.Channels[0].Hash
	}
	h1, h2, h3 := snap(a), snap(a), snap(b)
	if h1 != h2 {
		t.Fatalf("same identity, different hashes: %s %s", h1, h2)
	}
	if h1 == h3 {
		t.Fatal("another identity gives the same hash")
	}
}

func TestSharedWithDefaults(t *testing.T) {
	row := func(mode string, inst ...string) *fleetstore.Share {
		return &fleetstore.Share{Mode: mode, Instances: inst}
	}
	for _, c := range []struct {
		name string
		s    *fleetstore.Share
		kind string
		want bool
	}{
		{"channel no row", nil, fleet.KindChannel, true},
		{"cert no row", nil, fleet.KindCertificate, false},
		{"access list no row", nil, fleet.KindAccessList, false},
		{"dns no row", nil, fleet.KindDNSCredential, false},
		{"all", row("all"), fleet.KindCertificate, true},
		{"none channel", row("none"), fleet.KindChannel, false},
		{"selected in", row("selected", "B"), fleet.KindChannel, true},
		{"selected out", row("selected", "A"), fleet.KindChannel, false},
	} {
		if got := fleet.SharedWith(c.s, c.kind, "B"); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestSnapshotExcludesChannel(t *testing.T) {
	ctx := context.Background()
	n, _, repo := notifyOn(t, open(t), nil)
	ch, err := n.CreateChannel(ctx, userActor, notify.Channel{Name: "Hook", Type: "webhook", Enabled: true,
		Config: map[string]string{"format": "json"}, Secrets: map[string]string{"url": "https://hooks.example.test/a"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.CreateRule(ctx, userActor, notify.Rule{Name: "R", Enabled: true, EventTypes: []string{"*"}, ChannelIDs: []string{ch.ID}}, false); err != nil {
		t.Fatal(err)
	}
	if err := repo.PutShare(ctx, fleetstore.Share{Kind: fleet.KindChannel, ObjectID: ch.ID, Mode: "selected", Instances: []string{"B"}}); err != nil {
		t.Fatal(err)
	}
	src := fleet.NewNotifyShareSource(n, fleet.HostKeysFunc(hostList(nil)), testKey(t), repo)
	b, err := src.Snapshot(ctx, "B")
	if err != nil || len(b.Channels) != 1 || len(b.Rules) != 1 {
		t.Fatalf("B: %v %+v", err, b)
	}
	a, err := src.Snapshot(ctx, "A")
	if err != nil || len(a.Channels) != 0 || len(a.Rules) != 0 || len(a.Subs) != 0 {
		t.Fatalf("A: %v %+v", err, a)
	}
	if err := repo.DropShareInstance(ctx, "B"); err != nil {
		t.Fatal(err)
	}
	if sh, ok, _ := repo.GetShare(ctx, fleet.KindChannel, ch.ID); !ok || len(sh.Instances) != 0 {
		t.Fatalf("after drop: %+v %v", sh, ok)
	}
}
