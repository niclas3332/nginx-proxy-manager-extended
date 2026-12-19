package fleet_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func authorizedKey(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func TestMemberAuthKey(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	repo := fleetstore.NewRepo(s, nil)
	self, ctrl, peer, other := testKey(t), testKey(t), testKey(t), testKey(t)
	if err := repo.PutJSON(ctx, "fleet.membership", fleet.Membership{ControllerName: "c", ControllerKey: authorizedKey(ctrl.PublicKey())}); err != nil {
		t.Fatal(err)
	}
	if err := repo.PutJSON(ctx, "fleet.peers", []fleet.Peer{
		{ID: "a", Name: "self", URL: "https://a.example/api/fleet/connect", HostKey: fleet.Fingerprint(self.PublicKey()), Priority: 1},
		{ID: "b", Name: "peer", URL: "https://b.example/api/fleet/connect", HostKey: fleet.Fingerprint(peer.PublicKey()), Priority: 2},
	}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetRole(ctx, "managed"); err != nil {
		t.Fatal(err)
	}
	m := fleet.NewMember(fleet.MemberOptions{Repo: repo, Identity: self, Tokens: authz.NewTokens(s, time.Now)})
	if err := m.Load(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		key  ssh.PublicKey
		role string
		ok   bool
	}{
		{ctrl.PublicKey(), "controller", true},
		{peer.PublicKey(), "peer", true},
		{self.PublicKey(), "", false},
		{other.PublicKey(), "", false},
	} {
		if role, ok := m.AuthKey(c.key); role != c.role || ok != c.ok {
			t.Errorf("AuthKey(%s) = %q %v, want %q %v", fleet.Fingerprint(c.key), role, ok, c.role, c.ok)
		}
	}
}

func TestMemberPairCreatesToken(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		repo := fleetstore.NewRepo(s, nil)
		tokens := authz.NewTokens(s, time.Now)
		host, ctrl := testKey(t), testKey(t)
		secret, _, err := fleet.NewPairing(ctx, repo, time.Now(), "")
		if err != nil {
			t.Fatal(err)
		}
		m := fleet.NewMember(fleet.MemberOptions{
			Repo: repo, Identity: host, Tokens: tokens, Version: "1.2.0",
			Name:        func(context.Context) string { return "inst" },
			AdminUserID: func(context.Context) (string, error) { return "u1", nil },
		})
		sock := fleet.NewSocket(fleet.SocketOptions{
			Repo: repo, Identity: host, Limiter: auth.NewLoginLimiter(time.Now), Pair: m.Pair, Member: m,
		})
		srv := httptest.NewTLSServer(sock.Handler())
		defer srv.Close()
		body := `{"secret":"` + secret + `","controller_name":"ctl","controller_key":"` + authorizedKey(ctrl.PublicKey()) + `"}`
		res, err := srv.Client().Post(srv.URL+"/api/fleet/pair", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("pair status %d", res.StatusCode)
		}

		var mem fleet.Membership
		if ok, err := repo.GetJSON(ctx, "fleet.membership", &mem); err != nil || !ok {
			t.Fatalf("membership %v %v", ok, err)
		}
		if mem.ControllerName != "ctl" || mem.Preset != "full-admin" || mem.TokenID == "" {
			t.Fatalf("membership %+v", mem)
		}
		if role, _ := repo.Role(ctx); role != "managed" {
			t.Fatalf("role %q", role)
		}
		p, err := tokens.PrincipalFor(ctx, mem.TokenID, "fleet")
		if err != nil {
			t.Fatal(err)
		}
		for _, sc := range authz.AllScopes {
			if !p.Can(sc, authz.KindAll, "*") {
				t.Errorf("fleet token lacks %s", sc)
			}
		}
		if role, ok := m.AuthKey(ctrl.PublicKey()); role != "controller" || !ok {
			t.Fatalf("controller key not accepted after pairing: %q %v", role, ok)
		}
	})
}

func TestMemberSetPreset(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		repo := fleetstore.NewRepo(s, nil)
		tokens := authz.NewTokens(s, time.Now)
		host, ctrl := testKey(t), testKey(t)
		secret, _, err := fleet.NewPairing(ctx, repo, time.Now(), "analytics-readonly")
		if err != nil {
			t.Fatal(err)
		}
		m := fleet.NewMember(fleet.MemberOptions{
			Repo: repo, Identity: host, Tokens: tokens, Version: "1.2.0",
			AdminUserID: func(context.Context) (string, error) { return "u1", nil },
		})
		pctx, err := fleet.PairingContext(ctx, repo, time.Now(), secret)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Pair(pctx, fleet.PairRequest{Secret: secret, ControllerName: "ctl", ControllerKey: authorizedKey(ctrl.PublicKey())}); err != nil {
			t.Fatal(err)
		}
		old, _ := m.Membership()
		if err := m.SetPreset(ctx, authz.Principal{Kind: authz.PrincipalSystem}, "full-admin"); err != nil {
			t.Fatal(err)
		}
		cur, _ := m.Membership()
		if cur.Preset != "full-admin" || cur.TokenID == old.TokenID {
			t.Fatalf("membership %+v (old %+v)", cur, old)
		}
		if _, err := tokens.PrincipalFor(ctx, old.TokenID, "fleet"); err == nil {
			t.Fatal("old token still valid")
		}
		p, err := tokens.PrincipalFor(ctx, cur.TokenID, "fleet")
		if err != nil || !p.Can(authz.ScopeSettingsWrite, authz.KindAll, "*") {
			t.Fatalf("new token: %v", err)
		}
		var stored fleet.Membership
		if ok, _ := repo.GetJSON(ctx, "fleet.membership", &stored); !ok || stored.TokenID != cur.TokenID {
			t.Fatalf("stored %+v", stored)
		}
		if err := m.SetPreset(ctx, authz.Principal{}, "deploy-site"); err == nil {
			t.Fatal("placeholder preset accepted")
		}
	})
}

func TestMemberPairTwiceRefused(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		repo := fleetstore.NewRepo(s, nil)
		tokens := authz.NewTokens(s, time.Now)
		host, ctrl1, ctrl2 := testKey(t), testKey(t), testKey(t)
		m := fleet.NewMember(fleet.MemberOptions{Repo: repo, Identity: host, Tokens: tokens,
			AdminUserID: func(context.Context) (string, error) { return "u1", nil }})
		pair := func(c ssh.Signer, name string) error {
			secret, _, err := fleet.NewPairing(ctx, repo, time.Now(), "")
			if err != nil {
				t.Fatal(err)
			}
			pctx, err := fleet.PairingContext(ctx, repo, time.Now(), secret)
			if err != nil {
				t.Fatal(err)
			}
			_, err = m.Pair(pctx, fleet.PairRequest{Secret: secret, ControllerName: name, ControllerKey: authorizedKey(c.PublicKey())})
			return err
		}
		if err := pair(ctrl1, "first"); err != nil {
			t.Fatal(err)
		}
		first, _ := m.Membership()
		if err := pair(ctrl2, "second"); !errors.Is(err, fleet.ErrAlreadyManaged) {
			t.Fatalf("second pairing: %v", err)
		}
		cur, ok := m.Membership()
		if !ok || cur != first {
			t.Fatalf("membership changed: %+v", cur)
		}
		var stored fleet.Membership
		if ok, _ := repo.GetJSON(ctx, "fleet.membership", &stored); !ok || stored.TokenID != first.TokenID {
			t.Fatalf("stored %+v", stored)
		}
		if _, err := tokens.PrincipalFor(ctx, first.TokenID, "fleet"); err != nil {
			t.Fatalf("first token revoked: %v", err)
		}
		if role, _ := repo.Role(ctx); role != "managed" {
			t.Fatalf("role %q", role)
		}
	})
}

// recorder records published fleet events.
type recorder struct {
	mu        sync.Mutex
	published []events.Event
	resolved  []string
}

func (r *recorder) Publish(e events.Event) {
	r.mu.Lock()
	r.published = append(r.published, e)
	r.mu.Unlock()
}

func (r *recorder) Resolve(typ, key string) {
	r.mu.Lock()
	r.resolved = append(r.resolved, typ+"|"+key)
	r.mu.Unlock()
}

func (r *recorder) count(typ string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, e := range r.published {
		if e.Type == typ {
			n++
		}
	}
	return n
}

// TestMemberPeersOneAlert runs two managed instances that reach each other but never see the controller:
// after the delay only the instance with priority 1 raises fleet.controller_offline.
func TestMemberPeersOneAlert(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctrl := testKey(t)
	type inst struct {
		key  ssh.Signer
		repo *fleetstore.Repo
		srv  *httptest.Server
		m    *fleet.Member
		rec  *recorder
	}
	// every httptest TLS server uses the same certificate, so one client trusts all of them
	tmp := httptest.NewTLSServer(http.NotFoundHandler())
	client := tmp.Client()
	tmp.Close()
	var insts [2]*inst
	for i := range insts {
		s := open(t)
		in := &inst{key: testKey(t), repo: fleetstore.NewRepo(s, nil), rec: &recorder{}}
		in.m = fleet.NewMember(fleet.MemberOptions{
			Repo: in.repo, Identity: in.key, Tokens: authz.NewTokens(s, time.Now), Events: in.rec, HTTPClient: client,
			OfflineDelay: 2 * time.Second, HeartbeatEvery: 200 * time.Millisecond, AliveWindow: time.Second,
			DecideEvery: 100 * time.Millisecond, BackoffMin: 50 * time.Millisecond, BackoffMax: 200 * time.Millisecond,
		})
		sock := fleet.NewSocket(fleet.SocketOptions{Repo: in.repo, Identity: in.key, Limiter: auth.NewLoginLimiter(time.Now), Member: in.m})
		in.srv = httptest.NewTLSServer(sock.Handler())
		t.Cleanup(in.srv.Close)
		insts[i] = in
	}
	peers := []fleet.Peer{
		{ID: "p1", Name: "one", URL: insts[0].srv.URL + "/api/fleet/connect", HostKey: fleet.Fingerprint(insts[0].key.PublicKey()), Priority: 1},
		{ID: "p2", Name: "two", URL: insts[1].srv.URL + "/api/fleet/connect", HostKey: fleet.Fingerprint(insts[1].key.PublicKey()), Priority: 2},
	}
	var wg sync.WaitGroup
	for _, in := range insts {
		if err := in.repo.PutJSON(ctx, "fleet.membership", fleet.Membership{ControllerName: "ctl", ControllerKey: authorizedKey(ctrl.PublicKey())}); err != nil {
			t.Fatal(err)
		}
		if err := in.repo.PutJSON(ctx, "fleet.peers", peers); err != nil {
			t.Fatal(err)
		}
		if err := in.repo.SetRole(ctx, "managed"); err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() { defer wg.Done(); in.m.Run(ctx) }()
	}

	deadline := time.Now().Add(10 * time.Second)
	for insts[0].rec.count(events.FleetControllerOffline) == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	cancel()
	wg.Wait()
	if n := insts[0].rec.count(events.FleetControllerOffline); n != 1 {
		t.Fatalf("priority 1 published %d controller_offline events", n)
	}
	if n := insts[1].rec.count(events.FleetControllerOffline); n != 0 {
		t.Fatalf("priority 2 published %d controller_offline events (it sees priority 1)", n)
	}
	if n := insts[0].rec.count(events.FleetPeerOffline); n != 0 {
		t.Fatalf("peer two is alive but was reported offline")
	}
}

// TestMemberWithController pairs a real Member with a real Controller: the member stores the pushed peer
// list, reports health, and leaves the fleet when the controller removes it.
func TestMemberWithController(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	host, ctrlKey := testKey(t), testKey(t)
	hostFP := fleet.Fingerprint(host.PublicKey())

	is := open(t)
	if err := fleetstore.Migrate(ctx, is.DB, is.Dialect); err != nil {
		t.Fatal(err)
	}
	instRepo := fleetstore.NewRepo(is, nil)
	tokens := authz.NewTokens(is, time.Now)
	m := fleet.NewMember(fleet.MemberOptions{
		Repo: instRepo, Identity: host, Tokens: tokens, Version: "dev", Audit: audit.NewLogger(is, time.Now),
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
	if err := fleetstore.Migrate(ctx, cs.DB, cs.Dialect); err != nil {
		t.Fatal(err)
	}
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: fleetstore.NewRepo(cs, nil), Identity: ctrlKey, Version: "dev", HTTPClient: srv.Client(),
		Name: func(context.Context) string { return "home" },
	})
	cctx, cstop := context.WithCancel(ctx)
	cran := make(chan struct{})
	go func() { ctrl.Run(cctx); close(cran) }()
	defer func() { cstop(); <-cran }()

	secret, _, err := fleet.NewPairing(ctx, instRepo, time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	admin := authz.Principal{Kind: authz.PrincipalSession, UserID: "u", Label: "admin"}
	inst, err := ctrl.Add(ctx, admin, fleet.ConnText{URL: srv.URL + "/api/fleet/connect", HostKeyFP: hostFP, Secret: secret}.Encode(), "edge")
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	waitFor(t, ctx, "online with health and peers", func() bool {
		st := ctrl.Status()
		var peers []fleet.Peer
		_, _ = instRepo.GetJSON(ctx, "fleet.peers", &peers)
		return len(st) == 1 && st[0].State == fleet.StateOnline && st[0].Health != nil && st[0].Health.NginxRunning &&
			len(peers) == 1 && peers[0].ID == inst.ID && m.Status().Connected
	})

	var mem fleet.Membership
	if _, err := instRepo.GetJSON(ctx, "fleet.membership", &mem); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Remove(ctx, admin, inst.ID); err != nil {
		t.Fatal(err)
	}
	if role, _ := instRepo.Role(ctx); role != "off" {
		t.Fatalf("role after leave %q", role)
	}
	if ok, _ := instRepo.GetJSON(ctx, "fleet.membership", &fleet.Membership{}); ok {
		t.Fatal("membership kept after leave")
	}
	if _, err := tokens.PrincipalFor(ctx, mem.TokenID, "fleet"); !errors.Is(err, authz.ErrTokenInvalid) {
		t.Fatalf("fleet token after leave: %v", err)
	}
	if _, ok := m.AuthKey(ctrlKey.PublicKey()); ok {
		t.Fatal("controller key still accepted after leave")
	}
	waitFor(t, ctx, "controller connection closed", func() bool { return !m.Status().Connected })
}

func waitFor(t *testing.T, ctx context.Context, what string, cond func() bool) {
	t.Helper()
	for !cond() {
		select {
		case <-ctx.Done():
			t.Fatalf("timeout waiting for %s", what)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// TestMemberRemoveController removes the controller with a context that is already cancelled (like a leave
// request whose connection dropped): the removal still finishes, the key is refused and the token revoked.
func TestMemberRemoveController(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if err := fleetstore.Migrate(ctx, s.DB, s.Dialect); err != nil {
		t.Fatal(err)
	}
	repo := fleetstore.NewRepo(s, nil)
	tokens := authz.NewTokens(s, time.Now)
	host, ctrl := testKey(t), testKey(t)
	secret, _, err := fleet.NewPairing(ctx, repo, time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	m := fleet.NewMember(fleet.MemberOptions{Repo: repo, Identity: host, Tokens: tokens})
	sock := fleet.NewSocket(fleet.SocketOptions{Repo: repo, Identity: host, Limiter: auth.NewLoginLimiter(time.Now), Pair: m.Pair, Member: m})
	srv := httptest.NewTLSServer(sock.Handler())
	defer srv.Close()
	body := `{"secret":"` + secret + `","controller_name":"ctl","controller_key":"` + authorizedKey(ctrl.PublicKey()) + `"}`
	res, err := srv.Client().Post(srv.URL+"/api/fleet/pair", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	var mem fleet.Membership
	if ok, _ := repo.GetJSON(ctx, "fleet.membership", &mem); !ok {
		t.Fatal("not paired")
	}

	dead, cancel := context.WithCancel(ctx)
	cancel()
	if err := m.RemoveController(dead, authz.Principal{Kind: authz.PrincipalSystem, Label: "test"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.AuthKey(ctrl.PublicKey()); ok {
		t.Fatal("controller key still accepted")
	}
	if _, err := tokens.PrincipalFor(ctx, mem.TokenID, "fleet"); !errors.Is(err, authz.ErrTokenInvalid) {
		t.Fatalf("fleet token not revoked: %v", err)
	}
	if role, _ := repo.Role(ctx); role != "off" {
		t.Fatalf("role %q", role)
	}
	if err := m.RemoveController(ctx, authz.Principal{}); !errors.Is(err, fleet.ErrNotManaged) {
		t.Fatalf("second removal: %v", err)
	}
}

func TestLoadRecreatesMissingFleetToken(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		repo := fleetstore.NewRepo(s, nil)
		tokens := authz.NewTokens(s, time.Now)
		host, ctrl := testKey(t), testKey(t)
		secret, _, err := fleet.NewPairing(ctx, repo, time.Now(), "full-admin")
		if err != nil {
			t.Fatal(err)
		}
		m := fleet.NewMember(fleet.MemberOptions{
			Repo: repo, Identity: host, Tokens: tokens, Version: "1.2.0",
			AdminUserID: func(context.Context) (string, error) { return "u1", nil },
		})
		pctx, err := fleet.PairingContext(ctx, repo, time.Now(), secret)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Pair(pctx, fleet.PairRequest{Secret: secret, ControllerName: "ctl", ControllerKey: authorizedKey(ctrl.PublicKey())}); err != nil {
			t.Fatal(err)
		}
		old, _ := m.Membership()
		if err := tokens.RevokeFleet(ctx, old.TokenID); err != nil {
			t.Fatal(err)
		}
		if err := m.Load(ctx); err != nil {
			t.Fatal(err)
		}
		cur, _ := m.Membership()
		if cur.TokenID == old.TokenID {
			t.Fatal("membership still names the revoked token")
		}
		p, err := tokens.PrincipalFor(ctx, cur.TokenID, "fleet")
		if err != nil || !p.Can(authz.ScopeSettingsWrite, authz.KindAll, "*") {
			t.Fatalf("new token: %v", err)
		}
		var stored fleet.Membership
		if ok, _ := repo.GetJSON(ctx, "fleet.membership", &stored); !ok || stored.TokenID != cur.TokenID {
			t.Fatalf("stored %+v", stored)
		}
	})
}
