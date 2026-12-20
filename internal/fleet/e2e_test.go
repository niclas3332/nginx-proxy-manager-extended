package fleet_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// TestFleetEndToEnd runs one controller and two managed instances in process, each instance on its own TLS
// fleet socket. It pairs both, waits until they are online and hear each other, then stops the controller:
// exactly one fleet.controller_offline is published, by the instance with priority 1. A restarted controller
// (new process, same data) resolves it.
func TestFleetEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// every httptest TLS server uses the same certificate, so one client trusts all of them
	tmp := httptest.NewTLSServer(http.NotFoundHandler())
	client := tmp.Client()
	tmp.Close()

	type member struct {
		name string
		key  ssh.Signer
		repo *fleetstore.Repo
		m    *fleet.Member
		srv  *httptest.Server
		rec  *recorder
	}
	var members [2]*member
	var mwg sync.WaitGroup
	mctx, mstop := context.WithCancel(ctx)
	defer func() { mstop(); mwg.Wait() }()
	for i, name := range []string{"alpha", "beta"} {
		s := open(t)
		if err := fleetstore.Migrate(ctx, s.DB, s.Dialect); err != nil {
			t.Fatal(err)
		}
		mb := &member{name: name, key: testKey(t), repo: fleetstore.NewRepo(s, nil), rec: &recorder{}}
		mb.m = fleet.NewMember(fleet.MemberOptions{
			Repo: mb.repo, Identity: mb.key, Tokens: authz.NewTokens(s, time.Now), Version: "dev",
			Events: mb.rec, HTTPClient: client,
			Name:   func(context.Context) string { return name },
			Health: func(context.Context) fleet.Health { return fleet.Health{NginxRunning: true, DataFreeBytes: 5 << 30} },
			// The delay stays at its default (3 min) while pairing, so a slow first connect cannot raise an
			// alert; it drops to 300 ms once everything is online (SetOfflineDelay below).
			HeartbeatEvery: 50 * time.Millisecond, DecideEvery: 50 * time.Millisecond,
			BackoffMin: 50 * time.Millisecond, BackoffMax: 200 * time.Millisecond,
		})
		sock := fleet.NewSocket(fleet.SocketOptions{
			Repo: mb.repo, Identity: mb.key, Limiter: auth.NewLoginLimiter(time.Now), Pair: mb.m.Pair, Member: mb.m,
		})
		mb.srv = httptest.NewTLSServer(sock.Handler())
		t.Cleanup(mb.srv.Close)
		mwg.Add(1)
		go func() { defer mwg.Done(); mb.m.Run(mctx) }()
		members[i] = mb
	}

	cs := open(t)
	if err := fleetstore.Migrate(ctx, cs.DB, cs.Dialect); err != nil {
		t.Fatal(err)
	}
	ctrlRepo, ctrlKey := fleetstore.NewRepo(cs, nil), testKey(t)
	startController := func() (*fleet.Controller, func()) {
		c := fleet.NewController(fleet.ControllerOptions{
			Repo: ctrlRepo, Identity: ctrlKey, Version: "dev", HTTPClient: client, Events: events.Nop{},
			Name:       func(context.Context) string { return "home" },
			BackoffMin: 50 * time.Millisecond, BackoffMax: 200 * time.Millisecond,
		})
		cctx, cstop := context.WithCancel(ctx)
		ran := make(chan struct{})
		go func() { c.Run(cctx); close(ran) }()
		var once sync.Once
		return c, func() { once.Do(func() { cstop(); <-ran }) }
	}
	ctrl, stopCtrl := startController()
	defer func() { stopCtrl() }()

	// Pair alpha first (priority 1), then beta (priority 2).
	admin := authz.Principal{Kind: authz.PrincipalSession, UserID: "u", Label: "admin"}
	for i, mb := range members {
		secret, _, err := fleet.NewPairing(ctx, mb.repo, time.Now(), "")
		if err != nil {
			t.Fatal(err)
		}
		text := fleet.ConnText{URL: mb.srv.URL + "/api/fleet/connect", HostKeyFP: fleet.Fingerprint(mb.key.PublicKey()), Secret: secret}.Encode()
		inst, err := ctrl.Add(ctx, admin, text, "")
		if err != nil {
			t.Fatalf("add %s: %v", mb.name, err)
		}
		if inst.Name != mb.name || inst.Priority != i+1 {
			t.Fatalf("instance %+v", inst)
		}
	}

	allUp := func(c *fleet.Controller) func() bool {
		return func() bool {
			st := c.Status()
			if len(st) != 2 {
				return false
			}
			for _, s := range st {
				if s.State != fleet.StateOnline {
					return false
				}
			}
			for _, mb := range members {
				ms := mb.m.Status()
				if !ms.Connected || len(ms.Peers) != 1 || !ms.Peers[0].Alive {
					return false
				}
			}
			return true
		}
	}
	waitFor(t, ctx, "both instances online and hearing each other", allUp(ctrl))
	for _, mb := range members {
		mb.m.SetOfflineDelay(300 * time.Millisecond)
	}
	// A few decide ticks with the short delay while the controller is up: nothing may be raised.
	time.Sleep(300 * time.Millisecond)
	if n := members[0].rec.count(events.FleetControllerOffline) + members[1].rec.count(events.FleetControllerOffline); n != 0 {
		t.Fatalf("controller_offline published %d times while the controller is up", n)
	}

	// Stop the controller: its connections close, the instances only keep their peer connections.
	stopCtrl()
	stopped := time.Now()
	total := func() int {
		return members[0].rec.count(events.FleetControllerOffline) + members[1].rec.count(events.FleetControllerOffline)
	}
	waitFor(t, ctx, "fleet.controller_offline", func() bool { return total() > 0 })
	took := time.Since(stopped)
	// Target: within 2 s (delay 300 ms + one decide tick). 5 s leaves room for a slow runner under -race.
	if took > 5*time.Second {
		t.Fatalf("controller_offline after %v", took)
	}
	t.Logf("controller_offline published %v after the controller stopped", took.Round(time.Millisecond))
	// Many more decide ticks and heartbeats: the second instance stays quiet, nobody reports a peer.
	time.Sleep(500 * time.Millisecond)
	if n := members[0].rec.count(events.FleetControllerOffline); n != 1 {
		t.Fatalf("priority 1 published %d controller_offline events, want 1", n)
	}
	if n := members[1].rec.count(events.FleetControllerOffline); n != 0 {
		t.Fatalf("priority 2 published %d controller_offline events, want 0 (it sees priority 1)", n)
	}
	for _, mb := range members {
		if n := mb.rec.count(events.FleetPeerOffline); n != 0 {
			t.Fatalf("%s reported %d peers offline, but both are alive", mb.name, n)
		}
		if !mb.m.Status().ControllerOffline {
			t.Fatalf("%s does not see the controller offline", mb.name)
		}
	}

	// Restart the controller with the same data: it reconnects and the alert is resolved.
	ctrl, stopCtrl = startController()
	waitFor(t, ctx, "instances online again", allUp(ctrl))
	resolved := func() bool {
		members[0].rec.mu.Lock()
		defer members[0].rec.mu.Unlock()
		return slices.Contains(members[0].rec.resolved, events.FleetControllerOffline+"|controller")
	}
	waitFor(t, ctx, "fleet.controller_offline resolved", resolved)
	if n := total(); n != 1 {
		t.Fatalf("controller_offline published %d times in total, want 1", n)
	}
}

// hostsAPI is the REST API of the managed instance in TestFleetDashboardEndToEnd: GET /api/v1/hosts lists the
// stored host names, POST /api/v1/hosts adds one. Other paths answer 404.
type hostsAPI struct {
	mu    sync.Mutex
	names []string
}

func (s *hostsAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path != "/api/v1/hosts" {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"status":404,"code":"not_found"}`)
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.mu.Lock()
		type host struct {
			Name string `json:"name"`
		}
		out := struct {
			Hosts []host `json:"hosts"`
		}{Hosts: []host{}}
		for _, n := range s.names {
			out.Hosts = append(out.Hosts, host{n})
		}
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(out)
	case http.MethodPost:
		var in struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Name == "" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = io.WriteString(w, `{"status":422,"code":"invalid_input"}`)
			return
		}
		s.mu.Lock()
		s.names = append(s.names, in.Name)
		s.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"ok":true}`)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// cachedHosts returns the instance's list-hosts entry as the controller serves it, with the host names of its body.
func cachedHosts(t *testing.T, svc *fleet.Service, id string) (fleet.ListEntry, []string) {
	t.Helper()
	op, _ := fleet.CachedOpByID("list-hosts")
	entries := svc.ListEntries(op, id, []authz.Scope{authz.ScopeHostsRead})
	if len(entries) != 1 {
		t.Fatalf("list-hosts entries %+v", entries)
	}
	e := entries[0]
	if e.Body == nil {
		return e, nil
	}
	var body struct {
		Hosts []struct {
			Name string `json:"name"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(e.Body, &body); err != nil {
		t.Fatalf("cached body %s: %v", e.Body, err)
	}
	names := make([]string, len(body.Hosts))
	for i, h := range body.Hosts {
		names[i] = h.Name
	}
	return e, names
}

// TestFleetDashboardEndToEnd runs a controller with the list cache and one managed instance in process. The
// instance's API (a hosts stub) is wrapped in its Notices middleware like in the server. It checks the paths that
// keep the controller's merged lists current: the first fetch after the connect, the refresh after a proxied write
// (Forward + AfterWrite), a changed notice after a write on the instance itself, and the cached body that stays
// when the instance goes offline.
func TestFleetDashboardEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	tmp := httptest.NewTLSServer(http.NotFoundHandler())
	client := tmp.Client()
	tmp.Close()

	// The managed instance "edge" (default notice debounce of 1 s, like in production).
	api := &hostsAPI{names: []string{"a.example.com"}}
	notices := fleet.NewNotices(0)
	memberAPI := notices.Middleware(api)
	ms := open(t)
	if err := fleetstore.Migrate(ctx, ms.DB, ms.Dialect); err != nil {
		t.Fatal(err)
	}
	mrepo, mkey := fleetstore.NewRepo(ms, nil), testKey(t)
	m := fleet.NewMember(fleet.MemberOptions{
		Repo: mrepo, Identity: mkey, Tokens: authz.NewTokens(ms, time.Now), Version: "dev",
		API: memberAPI, WithPrincipal: authz.WithPrincipal, Notices: notices, HTTPClient: client, Events: events.Nop{},
		Name:   func(context.Context) string { return "edge" },
		Health: func(context.Context) fleet.Health { return fleet.Health{NginxRunning: true, DataFreeBytes: 5 << 30} },
	})
	sock := fleet.NewSocket(fleet.SocketOptions{
		Repo: mrepo, Identity: mkey, Limiter: auth.NewLoginLimiter(time.Now), Pair: m.Pair, Member: m,
	})
	srv := httptest.NewTLSServer(sock.Handler())
	mctx, mstop := context.WithCancel(ctx)
	mran := make(chan struct{})
	go func() { m.Run(mctx); close(mran) }()
	var once sync.Once
	stopMember := func() { once.Do(func() { mstop(); <-mran; srv.Close() }) }
	t.Cleanup(stopMember)

	// The controller "home" with the list cache. TouchEvery is long, so only the connect, AfterWrite and changed
	// notices refresh the lists in this test (not the 60 s full refresh).
	cs := open(t)
	if err := fleetstore.Migrate(ctx, cs.DB, cs.Dialect); err != nil {
		t.Fatal(err)
	}
	crepo, ckey := fleetstore.NewRepo(cs, nil), testKey(t)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	var ctrl *fleet.Controller
	cache := fleet.NewCache(fleet.CacheOptions{Repo: crepo, Do: func(ctx context.Context, id string, req *http.Request) (*http.Response, error) {
		return ctrl.Do(ctx, id, req)
	}})
	ctrl = fleet.NewController(fleet.ControllerOptions{
		Repo: crepo, Identity: ckey, Version: "dev", HTTPClient: client, Events: events.Nop{}, Cache: cache,
		Name:       func(context.Context) string { return "home" },
		BackoffMin: 50 * time.Millisecond, BackoffMax: 200 * time.Millisecond, TouchEvery: time.Hour,
	})
	cctx, cstop := context.WithCancel(ctx)
	cran := make(chan struct{})
	go func() { ctrl.Run(cctx); close(cran) }()
	t.Cleanup(func() { cstop(); <-cran })
	svc := fleet.NewService(fleet.ServiceOptions{Repo: crepo, Identity: ckey, Controller: ctrl})

	secret, _, err := fleet.NewPairing(ctx, mrepo, time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	text := fleet.ConnText{URL: srv.URL + "/api/fleet/connect", HostKeyFP: fleet.Fingerprint(mkey.PublicKey()), Secret: secret}.Encode()
	inst, err := ctrl.Add(ctx, authz.Principal{Kind: authz.PrincipalSession, UserID: "u", Label: "admin"}, text, "")
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, "instance online", func() bool {
		for _, st := range ctrl.Status() {
			if st.ID == inst.ID && st.State == fleet.StateOnline {
				return true
			}
		}
		return false
	})

	// 1. The connect fetches every list: list-hosts has the body.
	start := time.Now()
	waitFor(t, ctx, "list-hosts cached after the connect", func() bool {
		_, names := cachedHosts(t, svc, inst.ID)
		return slices.Equal(names, []string{"a.example.com"})
	})
	// Target: within 2 s. 10 s leaves room for a slow runner under -race.
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("list-hosts cached %v after the instance came online", took)
	} else {
		t.Logf("list-hosts cached %v after the instance came online", took.Round(time.Millisecond))
	}
	if e, _ := cachedHosts(t, svc, inst.ID); e.State != fleet.ListOnline || e.Error != "" || e.Name != "edge" {
		t.Fatalf("entry after the connect %+v", e)
	}

	// 2. A proxied write + AfterWrite: the cache shows the new host as soon as AfterWrite returns.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://fleet/api/v1/hosts", strings.NewReader(`{"name":"b.example.com"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := svc.Forward(ctx, inst.ID, fleet.Caller{Actor: "alice", Scopes: []authz.Scope{authz.ScopeHostsRead, authz.ScopeHostsWrite}}, req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("forwarded POST: %d", resp.StatusCode)
	}
	svc.AfterWrite(ctx, inst.ID, "/api/v1/hosts")
	if _, names := cachedHosts(t, svc, inst.ID); !slices.Equal(names, []string{"a.example.com", "b.example.com"}) {
		t.Fatalf("cache right after AfterWrite: %v", names)
	}

	// 3. A write on the instance itself (not through the controller): its changed notice refreshes the cache.
	rec := httptest.NewRecorder()
	memberAPI.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/hosts", strings.NewReader(`{"name":"c.example.com"}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("local write on the instance: %d", rec.Code)
	}
	start = time.Now()
	waitFor(t, ctx, "local write in the controller cache", func() bool {
		_, names := cachedHosts(t, svc, inst.ID)
		return slices.Contains(names, "c.example.com")
	})
	// Target: within 3 s (debounce 1 s + one fetch). 10 s leaves room for a slow runner under -race.
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("local write reached the controller cache after %v", took)
	} else {
		t.Logf("local write reached the controller cache after %v", took.Round(time.Millisecond))
	}

	// 4. The instance stops: the entry turns offline and keeps its last body.
	stopMember()
	waitFor(t, ctx, "instance offline", func() bool {
		e, _ := cachedHosts(t, svc, inst.ID)
		return e.State == fleet.ListOffline
	})
	e, names := cachedHosts(t, svc, inst.ID)
	if !slices.Equal(names, []string{"a.example.com", "b.example.com", "c.example.com"}) || e.FetchedAt.IsZero() {
		t.Fatalf("offline entry %+v names %v", e, names)
	}
}

// TestFleetSharedCertEndToEnd runs a controller and one managed instance in process over a real fleet connection,
// both with real certs and proxy services. The controller shares an uploaded certificate with the instance; the copy
// arrives, follows a new PEM on the controller in place, cannot be unshared (or deleted) while a host on the
// instance uses it, and is deleted on the instance once the host is gone and the share is set to none.
func TestFleetSharedCertEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// the managed instance "edge"
	inst := newSide(t)
	host := testKey(t)
	m := fleet.NewMember(fleet.MemberOptions{
		Repo: inst.repo, Identity: host, Tokens: authz.NewTokens(inst.store, time.Now), Version: "dev",
		Shares: inst.applier, Log: quiet(), Events: events.Nop{},
		Health: func(context.Context) fleet.Health { return fleet.Health{NginxRunning: true, DataFreeBytes: 5 << 30} },
	})
	sock := fleet.NewSocket(fleet.SocketOptions{Repo: inst.repo, Identity: host, Limiter: auth.NewLoginLimiter(time.Now), Pair: m.Pair, Member: m})
	srv := httptest.NewTLSServer(sock.Handler())
	defer srv.Close()
	mctx, mstop := context.WithCancel(ctx)
	mran := make(chan struct{})
	go func() { m.Run(mctx); close(mran) }()
	defer func() { mstop(); <-mran }()

	// the controller "home", wired like the server: share source, change hooks and delete guard
	home := newSide(t)
	if err := home.repo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	ctrlKey := testKey(t)
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: home.repo, Identity: ctrlKey, Version: "dev", HTTPClient: srv.Client(), Events: events.Nop{}, Log: quiet(),
		Name:       func(context.Context) string { return "home" },
		BackoffMin: 50 * time.Millisecond, BackoffMax: 200 * time.Millisecond,
		Shares: fleet.NewShareSource(fleet.ShareSourceOptions{Notify: home.notify, Certs: home.certs, Proxy: home.proxy, Repo: home.repo,
			HostKeys: fleet.HostKeysFunc(home.proxy), Identity: ctrlKey, Log: quiet()}),
	})
	svc := fleet.NewService(fleet.ServiceOptions{Repo: home.repo, Identity: ctrlKey, Controller: ctrl})
	home.certs.SetOnShareChange(svc.SharesChanged)
	home.proxy.SetOnShareChange(svc.SharesChanged)
	home.certs.SetDeleteGuard(svc.ShareDeleteGuard)
	home.proxy.SetDeleteGuard(svc.ShareDeleteGuard)
	cctx, cstop := context.WithCancel(ctx)
	cran := make(chan struct{})
	go func() { ctrl.Run(cctx); close(cran) }()
	defer func() { cstop(); <-cran }()

	cp, kp := certPair(t, "shop.example.com")
	cert, err := home.certs.CreateCertificate(ctx, userActor, certs.Certificate{Name: "shop", Source: certs.SourceCustom, CertPEM: cp, KeyPEM: kp}, false)
	if err != nil {
		t.Fatal(err)
	}

	secret, _, err := fleet.NewPairing(ctx, inst.repo, time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	in, err := ctrl.Add(ctx, userActor.Principal, fleet.ConnText{URL: srv.URL + "/api/fleet/connect",
		HostKeyFP: fleet.Fingerprint(host.PublicKey()), Secret: secret}.Encode(), "edge")
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	waitFor(t, ctx, "instance online", func() bool {
		st, compatible, connected, ok := ctrl.Lookup(in.ID)
		return ok && connected && compatible && st.State == fleet.StateOnline
	})
	// not shared by default: the after-connect reconcile sends nothing
	waitFor(t, ctx, "first reconcile", func() bool { _, ok := ctrl.CopyStates(in.ID); return ok })
	if l, _ := inst.certs.ListCertificates(ctx); len(l) != 0 {
		t.Fatalf("certificates on the instance before the share: %+v", l)
	}

	// timed waits: target within 5 s (debounce 1 s + one reconcile); fail only above 20 s, for a slow runner under -race
	timed := func(what string, cond func() bool) {
		t.Helper()
		start := time.Now()
		waitFor(t, ctx, what, cond)
		took := time.Since(start)
		if took > 20*time.Second {
			t.Fatalf("%s after %v", what, took)
		}
		t.Logf("%s after %v", what, took.Round(time.Millisecond))
	}
	copyOf := func() (certs.Certificate, bool) {
		l, _ := inst.certs.ListCertificates(ctx)
		if len(l) != 1 {
			return certs.Certificate{}, false
		}
		return l[0], true
	}
	obj := fleet.ShareObject{Kind: fleet.KindCertificate, ID: cert.ID, Name: "shop", Shareable: true}
	admin := userActor.Principal

	// 1. share with every instance: the copy arrives as an uploaded certificate with the same PEM and key
	if _, err := svc.UpdateShare(ctx, admin, obj, fleet.ShareAll, nil, false); err != nil {
		t.Fatal(err)
	}
	timed("certificate copy on the instance", func() bool {
		c, ok := copyOf()
		return ok && c.CertPEM == cp
	})
	cpy, _ := copyOf()
	if cpy.Name != "shop" || cpy.Source != certs.SourceCustom || !inst.certs.FleetManaged(ctx, fleet.KindCertificate, cpy.ID) {
		t.Fatalf("copy %+v", cpy)
	}
	if key, err := inst.certs.CertificateKeyPEM(ctx, cpy.ID); err != nil || key != kp {
		t.Fatalf("copied key: %v", err)
	}

	// 2. a new PEM on the controller (like a renewal): the copy follows in place
	cp2, kp2 := certPair(t, "shop.example.com")
	if _, err := home.certs.UpdateCertificate(ctx, userActor, cert.ID, certs.Certificate{Name: "shop", Source: certs.SourceCustom, CertPEM: cp2, KeyPEM: kp2}, false); err != nil {
		t.Fatal(err)
	}
	timed("new PEM on the instance", func() bool {
		c, ok := copyOf()
		return ok && c.CertPEM == cp2
	})
	if c, _ := copyOf(); c.ID != cpy.ID {
		t.Fatalf("copy replaced (%s → %s), want an update in place", cpy.ID, c.ID)
	}
	if key, _ := inst.certs.CertificateKeyPEM(ctx, cpy.ID); key != kp2 {
		t.Fatal("copy keeps the old key")
	}

	// 3. a host on the instance uses the copy: narrowing to none and deleting on the controller are 409 in_use
	h := hosts.Host{Name: "shop", Kind: hosts.KindProxy, Enabled: true, Domains: []string{"shop.example.com"},
		Proxy: &hosts.ProxyConfig{Scheme: "http", Host: "app", Port: 8080}, Network: hosts.NetworkPolicy{Mode: "everyone"},
		CertificateID: cpy.ID}
	created, err := inst.proxy.CreateHost(ctx, userActor, h, false)
	if err != nil {
		t.Fatal(err)
	}
	const inUse = `Used by host "shop.example.com" on instance "edge".`
	var iu *fleet.ShareInUseError
	if _, err := svc.UpdateShare(ctx, admin, obj, fleet.ShareNone, nil, false); !errors.As(err, &iu) || err.Error() != inUse {
		t.Fatalf("narrowing while in use: %v", err)
	}
	if _, err := home.certs.DeleteCertificate(ctx, userActor, cert.ID, true); !errors.As(err, &iu) || err.Error() != inUse {
		t.Fatalf("delete while in use: %v", err)
	}
	if row, _, _ := home.repo.GetShare(ctx, fleet.KindCertificate, cert.ID); row.Mode != fleet.ShareAll {
		t.Fatalf("share changed by a refused narrowing: %+v", row)
	}
	if c, ok := copyOf(); !ok || c.ID != cpy.ID {
		t.Fatal("copy gone after a refused narrowing")
	}

	// 4. the host is removed: unsharing works and the copy is deleted on the instance
	if _, err := inst.proxy.DeleteHost(ctx, userActor, created.Item.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateShare(ctx, admin, obj, fleet.ShareNone, nil, false); err != nil {
		t.Fatalf("unshare: %v", err)
	}
	timed("copy deleted on the instance", func() bool {
		l, _ := inst.certs.ListCertificates(ctx)
		return len(l) == 0
	})
	if rows, _ := inst.repo.ListCopies(ctx, fleet.KindCertificate); len(rows) != 0 {
		t.Fatalf("copy rows left: %+v", rows)
	}
}
