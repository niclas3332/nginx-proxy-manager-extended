package fleet_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uablock"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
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

// e2eTimed waits for cond and fails when it took more than 20 s (target within 5 s; the margin is for a slow runner
// under -race).
func e2eTimed(t *testing.T, ctx context.Context, what string, cond func() bool) {
	t.Helper()
	start := time.Now()
	waitFor(t, ctx, what, cond)
	took := time.Since(start)
	if took > 20*time.Second {
		t.Fatalf("%s after %v", what, took)
	}
	t.Logf("%s after %v", what, took.Round(time.Millisecond))
}

// e2eInstance is a managed instance of the F5 end-to-end tests with its fleet socket.
type e2eInstance struct {
	store *store.Store
	repo  *fleetstore.Repo
	key   ssh.Signer
	m     *fleet.Member
	srv   *httptest.Server
	stop  func() // stops the member and the services started with it, then closes the socket
}

// startInstance builds a managed instance from o (Repo, Identity, Tokens and Health are filled in) and runs the
// member plus run (may be nil) until stop.
func startInstance(t *testing.T, ctx context.Context, s *store.Store, repo *fleetstore.Repo, o fleet.MemberOptions,
	run func(ctx context.Context)) *e2eInstance {
	t.Helper()
	in := &e2eInstance{store: s, repo: repo, key: testKey(t)}
	o.Repo, o.Identity, o.Tokens, o.Version = repo, in.key, authz.NewTokens(s, time.Now), "dev"
	o.Health = func(context.Context) fleet.Health { return fleet.Health{NginxRunning: true, DataFreeBytes: 5 << 30} }
	if o.Log == nil {
		o.Log = quiet()
	}
	if o.Events == nil {
		o.Events = events.Nop{}
	}
	in.m = fleet.NewMember(o)
	sock := fleet.NewSocket(fleet.SocketOptions{Repo: repo, Identity: in.key, Limiter: auth.NewLoginLimiter(time.Now),
		Pair: in.m.Pair, Member: in.m})
	in.srv = httptest.NewTLSServer(sock.Handler())
	mctx, mstop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { in.m.Run(mctx) })
	if run != nil {
		wg.Go(func() { run(mctx) })
	}
	var once sync.Once
	in.stop = func() { once.Do(func() { mstop(); wg.Wait(); in.srv.Close() }) }
	t.Cleanup(in.stop)
	return in
}

// pair adds the instance to ctrl under name and waits until it is online.
func (in *e2eInstance) pair(t *testing.T, ctx context.Context, ctrl *fleet.Controller, name string) fleetstore.Instance {
	t.Helper()
	secret, _, err := fleet.NewPairing(ctx, in.repo, time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := ctrl.Add(ctx, userActor.Principal, fleet.ConnText{URL: in.srv.URL + "/api/fleet/connect",
		HostKeyFP: fleet.Fingerprint(in.key.PublicKey()), Secret: secret}.Encode(), name)
	if err != nil {
		t.Fatalf("add %s: %v", name, err)
	}
	waitFor(t, ctx, name+" online", func() bool {
		st, compatible, connected, ok := ctrl.Lookup(inst.ID)
		return ok && connected && compatible && st.State == fleet.StateOnline
	})
	return inst
}

// runController runs ctrl until the test ends.
func runController(t *testing.T, ctx context.Context, ctrl *fleet.Controller) {
	t.Helper()
	cctx, cstop := context.WithCancel(ctx)
	ran := make(chan struct{})
	go func() { ctrl.Run(cctx); close(ran) }()
	t.Cleanup(func() { cstop(); <-ran })
}

// runUptime runs the uptime service until the test ends.
func runUptime(t *testing.T, ctx context.Context, up *uptime.Service) {
	t.Helper()
	uctx, ustop := context.WithCancel(ctx)
	ran := make(chan struct{})
	go func() { up.Run(uctx); close(ran) }()
	t.Cleanup(func() { ustop(); <-ran })
}

// wireLocations connects the controller's uptime service to the fleet like the server does (wireUptimeLocations).
func wireLocations(up *uptime.Service, ctrl *fleet.Controller, svc *fleet.Service) {
	up.SetOnProbesChanged(svc.SharesChanged)
	up.SetOnCheckNow(func(id string) { ctrl.ProbeNow(id, up.ProbeInstances(id)) })
	up.SetLocations(func() []uptime.LocationInstance {
		out := []uptime.LocationInstance{{ID: uptime.LocalLocation, Name: "home"}}
		for _, st := range ctrl.Status() {
			out = append(out, uptime.LocationInstance{ID: st.ID, Name: st.Name, Ready: st.State == fleet.StateOnline, Skipped: st.ProbeSkips})
		}
		return out
	})
}

// TestFleetMultiLocationEndToEnd runs an HTTP monitor that checks from every instance (rule all) on a controller with
// one managed instance, both with real uptime services, over a real fleet connection: the instance's result arrives on
// the controller; the instance stops, its location turns unknown at once and the monitor stays up on the controller's
// own result; the target fails, the monitor goes down with exactly one uptime.monitor_down.
func TestFleetMultiLocationEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var failing atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if failing.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}

	// the managed instance "edge": its uptime service runs the remote runner
	is := open(t)
	in, _, irepo := notifyOn(t, is, nil)
	iup := uptime.New(uptime.Options{Store: is, Box: box, Log: quiet()})
	applier := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: irepo, Notify: in, Probes: iup.RemoteRunner(), Log: quiet()})
	edge := startInstance(t, ctx, is, irepo, fleet.MemberOptions{Shares: applier, Probes: iup.RemoteRunner()}, iup.Run)

	// the controller "home", wired like the server
	cs := open(t)
	cn, _, crepo := notifyOn(t, cs, nil)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	cup := uptime.New(uptime.Options{Store: cs, Box: box, Events: rec, Log: quiet()})
	ckey := testKey(t)
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: crepo, Identity: ckey, Version: "dev", HTTPClient: edge.srv.Client(), Events: events.Nop{}, Log: quiet(), Probes: cup,
		Name:       func(context.Context) string { return "home" },
		BackoffMin: 50 * time.Millisecond, BackoffMax: 200 * time.Millisecond,
		Shares: fleet.NewShareSource(fleet.ShareSourceOptions{Notify: cn, Uptime: cup, Repo: crepo,
			HostKeys: fleet.HostKeysFunc(hostList(nil)), Identity: ckey, Log: quiet()}),
	})
	svc := fleet.NewService(fleet.ServiceOptions{Repo: crepo, Identity: ckey, Controller: ctrl, Log: quiet()})
	wireLocations(cup, ctrl, svc)
	runController(t, ctx, ctrl)
	runUptime(t, ctx, cup)
	inst := edge.pair(t, ctx, ctrl, "edge")

	mon := uptime.DefaultMonitor(uptime.TypeHTTP)
	mon.Name, mon.HTTP.URL, mon.FailureThreshold = "Shop", target.URL+"/health", 1
	mon.CheckFrom, mon.DownRule = uptime.CheckFrom{Mode: uptime.CheckAll}, uptime.DownAll
	created := time.Now()
	view, err := cup.CreateMonitor(ctx, userActor, mon, false)
	if err != nil {
		t.Fatal(err)
	}
	location := func(id string) uptime.LocationView {
		v, err := cup.GetMonitor(ctx, view.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range v.Locations {
			if l.ID == id {
				return l
			}
		}
		return uptime.LocationView{}
	}
	state := func() uptime.State {
		v, err := cup.GetMonitor(ctx, view.ID)
		if err != nil {
			t.Fatal(err)
		}
		return v.State
	}

	// 1. the instance's result arrives. The first scheduled check of a new definition is random in [0, interval), so
	// the test asks for a manual check (every location probes at once) as soon as the definition is on the instance.
	waitFor(t, ctx, "the probe on the instance", func() bool {
		copies, _, err := applier.State(ctx)
		return err == nil && slices.ContainsFunc(copies, func(c fleet.CopyState) bool { return c.Kind == fleet.KindProbe })
	})
	waitFor(t, ctx, "the instance as a location", func() bool { return slices.Contains(cup.ProbeInstances(view.ID), inst.ID) })
	for i := 0; location(inst.ID).State != uptime.StateUp; i++ {
		if i == 4 {
			t.Fatalf("no result of the instance after 4 manual checks: %+v", location(inst.ID))
		}
		if _, err := cup.CheckNow(ctx, userActor, view.ID, false); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(4 * time.Second)
		for location(inst.ID).State != uptime.StateUp && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
	}
	took := time.Since(created)
	if took > 20*time.Second {
		t.Fatalf("the instance's result arrived %v after the monitor was created", took)
	}
	t.Logf("the instance's result arrived %v after the monitor was created", took.Round(time.Millisecond))
	if l := location(inst.ID); l.Name != "edge" || l.StatusCode != http.StatusNoContent {
		t.Fatalf("location of the instance %+v", l)
	}
	if l := location(uptime.LocalLocation); l.State != uptime.StateUp {
		t.Fatalf("location of the controller %+v", l)
	}
	if s := state(); s != uptime.StateUp {
		t.Fatalf("monitor %s with both locations up", s)
	}

	// 2. the instance stops: its location is unknown at once, the monitor stays up on the controller's own result
	edge.stop()
	e2eTimed(t, ctx, "the instance's location unknown", func() bool { return location(inst.ID).State == uptime.StateUnknown })
	if s := state(); s != uptime.StateUp {
		t.Fatalf("monitor %s after the instance stopped", s)
	}

	// 3. the target fails: the controller's check is the only known location, rule all → down with one event
	failing.Store(true)
	res, err := cup.CheckNow(ctx, userActor, view.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.State != uptime.StateDown {
		t.Fatalf("manual check %+v", res)
	}
	e2eTimed(t, ctx, "uptime.monitor_down", func() bool { return rec.count(events.MonitorDown) > 0 })
	time.Sleep(500 * time.Millisecond)
	if n := rec.count(events.MonitorDown); n != 1 {
		t.Fatalf("%d down events, want 1", n)
	}
	if s := state(); s != uptime.StateDown {
		t.Fatalf("monitor %s after the failed check", s)
	}
	if l := location(inst.ID); l.State != uptime.StateUnknown {
		t.Fatalf("location of the stopped instance %+v", l)
	}
	rec.mu.Lock()
	for _, e := range rec.published {
		if e.Type == events.MonitorDown && !strings.Contains(e.Fields["locations"], "home") {
			t.Errorf("down event without the locations: %+v", e.Fields)
		}
	}
	rec.mu.Unlock()
}

// TestFleetSharedAllowEndToEnd adds an entry to the fleet allow list on the controller; the copy reaches the managed
// instance, and a block of that address sent through the controller to the instance's real REST API is refused with
// 422 ip_not_blockable (the same block was accepted before the entry).
func TestFleetSharedAllowEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const addr = "198.51.100.7"

	is := open(t)
	in, _, irepo := notifyOn(t, is, nil)
	isc := scannerOn(t, is)
	applier := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: irepo, Notify: in, Allow: func(c, _, _ []string) { isc.SetSharedAllow(c) }, Log: quiet()})
	apiHandler, _ := api.New(api.Deps{Store: is, Tokens: authz.NewTokens(is, time.Now), Scanner: isc, Log: quiet()})
	edge := startInstance(t, ctx, is, irepo, fleet.MemberOptions{Shares: applier, API: apiHandler,
		WithPrincipal: api.WithInProcessPrincipal,
		MergeAllow: func(ctx context.Context, c []string) ([]string, error) {
			return isc.MergeAllow(ctx, authz.Principal{Kind: authz.PrincipalSystem, Label: "fleet"}, "fleet", c)
		}}, nil)

	cs := open(t)
	cn, _, crepo := notifyOn(t, cs, nil)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	ckey := testKey(t)
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: crepo, Identity: ckey, Version: "dev", HTTPClient: edge.srv.Client(), Events: events.Nop{}, Log: quiet(),
		Name:       func(context.Context) string { return "home" },
		BackoffMin: 50 * time.Millisecond, BackoffMax: 200 * time.Millisecond,
		Shares: fleet.NewShareSource(fleet.ShareSourceOptions{Notify: cn, Repo: crepo, HostKeys: fleet.HostKeysFunc(hostList(nil)),
			Identity: ckey, Log: quiet()}),
	})
	svc := fleet.NewService(fleet.ServiceOptions{Repo: crepo, Identity: ckey, Controller: ctrl, Log: quiet()})
	runController(t, ctx, ctrl)
	inst := edge.pair(t, ctx, ctrl, "edge")

	block := func(dry bool) (int, string) {
		t.Helper()
		path := "http://fleet/api/v1/scanner/blocks"
		if dry {
			path += "?dry_run=true"
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, path, strings.NewReader(`{"ip":"`+addr+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := svc.Forward(ctx, inst.ID, fleet.Caller{Actor: "alice", Scopes: []authz.Scope{authz.ScopeScannerWrite}}, req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var p struct {
			Code string `json:"code"`
		}
		b, _ := io.ReadAll(resp.Body)
		_ = json.Unmarshal(b, &p)
		return resp.StatusCode, p.Code
	}
	if code, _ := block(true); code != http.StatusCreated {
		t.Fatalf("dry-run block before the allow entry: %d", code)
	}

	if _, added, err := svc.AddFleetAllow(ctx, userActor.Principal, addr, false, nil); err != nil || !added {
		t.Fatalf("add: %v %v", added, err)
	}
	e2eTimed(t, ctx, "the allow entry on the instance", func() bool { return slices.Contains(isc.SharedAllow(), addr+"/32") })
	if blockable(isc, addr) {
		t.Fatal("the shared entry does not protect its address on the instance")
	}
	if code, problem := block(false); code != http.StatusUnprocessableEntity || problem != "ip_not_blockable" {
		t.Fatalf("block of a shared allow entry: %d %q", code, problem)
	}
	if l, err := isc.ListBlocks(ctx, scanner.BlockFilter{}); err == nil && len(l) != 0 {
		t.Fatalf("blocks stored: %+v", l)
	}
}

// TestFleetStatusFeedEndToEnd lists a monitor of the controller on a status page of a managed instance: the instance's
// public status.json shows it with the controller's state, also after that state changes.
func TestFleetStatusFeedEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var failing atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if failing.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	// the managed instance "edge" serves the status page on its status host
	statusHost := hosts.Host{ID: "st1", Name: "Status", Kind: hosts.KindStatus, Enabled: true, Domains: []string{"status.example.test"}}
	is := open(t)
	if err := fleetstore.Migrate(ctx, is.DB, is.Dialect); err != nil {
		t.Fatal(err)
	}
	irepo := fleetstore.NewRepo(is, nil)
	iup := uptime.New(uptime.Options{Store: is, Log: quiet(),
		Hosts: func(context.Context) (hosts.State, error) { return hosts.State{Hosts: []hosts.Host{statusHost}}, nil }})
	ientries := fleet.NewStatusEntries(irepo, nil)
	iup.SetPageExtras(ientries)
	edge := startInstance(t, ctx, is, irepo, fleet.MemberOptions{StatusEntries: ientries, StatusUptime: iup}, nil)

	// the controller "home" with its own monitor
	cs := open(t)
	if err := fleetstore.Migrate(ctx, cs.DB, cs.Dialect); err != nil {
		t.Fatal(err)
	}
	crepo := fleetstore.NewRepo(cs, nil)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	cup := uptime.New(uptime.Options{Store: cs, Log: quiet()})
	centries := fleet.NewStatusEntries(crepo, nil)
	cup.SetPageExtras(centries)
	var ctrl *fleet.Controller
	cache := fleet.NewCache(fleet.CacheOptions{Repo: crepo, Log: quiet(),
		Do: func(ctx context.Context, id string, req *http.Request) (*http.Response, error) {
			return ctrl.Do(ctx, id, req)
		}})
	ctrl = fleet.NewController(fleet.ControllerOptions{
		Repo: crepo, Identity: testKey(t), Version: "dev", HTTPClient: edge.srv.Client(), Events: events.Nop{}, Log: quiet(),
		Cache: cache, StatusEntries: centries, StatusUptime: cup,
		Name:       func(context.Context) string { return "home" },
		BackoffMin: 50 * time.Millisecond, BackoffMax: 200 * time.Millisecond,
	})
	cup.SetOnChange(ctrl.StatusChanged) // like the server's fleetChangeHooks
	runController(t, ctx, ctrl)
	runUptime(t, ctx, cup)
	edge.pair(t, ctx, ctrl, "edge")

	mon := uptime.DefaultMonitor(uptime.TypeHTTP)
	mon.Name, mon.HTTP.URL, mon.FailureThreshold = "Shop", target.URL+"/", 1
	view, err := cup.CreateMonitor(ctx, userActor, mon, false)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := cup.CheckNow(ctx, userActor, view.ID, false); err != nil || res.State != uptime.StateUp {
		t.Fatalf("check on the controller: %+v %v", res, err)
	}
	if _, err := iup.CreateStatusPage(ctx, userActor, uptime.StatusPage{Name: "public", HostID: statusHost.ID, Title: "Status",
		HistoryDays: 30, Monitors: []uptime.StatusPageMonitor{{InstanceName: "home", MonitorName: "Shop", Label: "Web shop"}}}, false); err != nil {
		t.Fatal(err)
	}
	ctrl.StatusChanged() // the server's REST write path does this (StatusWrites / changed notice)

	// a fresh handler per read: the handler caches a page for 60 s
	public := func() (int, uptime.PublicPage) {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/status.json", nil)
		req.Header.Set(uptime.StatusHostHeader, statusHost.ID)
		rec := httptest.NewRecorder()
		iup.StatusHandler().ServeHTTP(rec, req)
		var p uptime.PublicPage
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
				t.Fatalf("status.json %s: %v", rec.Body, err)
			}
		}
		return rec.Code, p
	}
	shows := func(state string) func() bool {
		return func() bool {
			code, p := public()
			return code == http.StatusOK && len(p.Monitors) == 1 && p.Monitors[0].Label == "Web shop" && p.Monitors[0].State == state
		}
	}
	e2eTimed(t, ctx, "the controller's monitor up on the instance's status.json", shows("up"))
	if _, p := public(); p.Overall != "operational" || len(p.Monitors[0].Days) != 30 || p.Monitors[0].DataFrom != nil {
		t.Fatalf("public page %+v", p)
	}

	// the controller's monitor goes down: the instance's page follows (2 s debounce after the change)
	failing.Store(true)
	if res, err := cup.CheckNow(ctx, userActor, view.ID, false); err != nil || res.State != uptime.StateDown {
		t.Fatalf("failed check on the controller: %+v %v", res, err)
	}
	e2eTimed(t, ctx, "the controller's monitor down on the instance's status.json", shows("down"))
	if _, p := public(); p.Overall != "down" || len(p.Incidents) != 1 {
		t.Fatalf("public page after the outage %+v", p)
	}
}

// rulesE2E is the controller and the managed instance of the F6 end-to-end tests: both run their scanner like the
// server wires it (rules share, fleet blocks, union host sweep, automatic fleet addresses).
type rulesE2E struct {
	csc, msc *scanner.Service
	svc      *fleet.Service
	m        *fleet.Member
	ctrlAddr string // the controller's address as the instance sees it (X-Real-IP of every fleet request)
}

// startRulesE2E starts a controller and one paired managed instance "edge". The instance's fleet socket sees the
// controller as ctrlAddr (a documentation address, so it is not loopback). member gets the instance's scanner before
// it runs (nil = nothing).
func startRulesE2E(t *testing.T, ctx context.Context, ctrlSet scanner.Settings, member func(*scanner.Service)) *rulesE2E {
	t.Helper()
	e := &rulesE2E{ctrlAddr: "198.51.100.30"}

	// managed instance
	ms := open(t)
	mn, _, mrepo := notifyOn(t, ms, nil)
	e.msc = scannerOn(t, ms)
	if member != nil {
		member(e.msc)
	}
	auto := fleet.NewAutoSet(mrepo, e.msc.SetFleetAuto)
	auto.Init(ctx)
	applier := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: mrepo, Notify: mn, Log: quiet(),
		Allow: func(cidrs, names, addrs []string) {
			e.msc.SetSharedAllow(cidrs)
			e.msc.SetSharedHosts(names)
			auto.SetShared(addrs)
		},
		Rules: e.msc.SetFleetRulesFrom, CheckRules: e.msc.CheckFleetRules, ClearRuleOverrides: e.msc.ClearRuleOverrides,
		Blocks: e.msc})
	mkey := testKey(t)
	e.m = fleet.NewMember(fleet.MemberOptions{
		Repo: mrepo, Identity: mkey, Tokens: authz.NewTokens(ms, time.Now), Version: "dev", Shares: applier, Log: quiet(),
		Name:   func(context.Context) string { return "edge" },
		Health: func(context.Context) fleet.Health { return fleet.Health{NginxRunning: true, DataFreeBytes: 5 << 30} },
		Sweep:  e.msc, SweepEvery: 100 * time.Millisecond,
	})
	e.msc.SetOnAutoBlock(e.m.ReportBlock)
	e.msc.SetFleetManaged(e.m.Managed)
	sock := fleet.NewSocket(fleet.SocketOptions{Repo: mrepo, Identity: mkey, Limiter: auth.NewLoginLimiter(time.Now),
		Pair: e.m.Pair, Member: e.m, OnControllerAddr: func(string) { auto.Refresh() }}).Handler()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Real-IP", e.ctrlAddr) // like nginx in front of the fleet socket
		sock.ServeHTTP(w, r)
	}))
	mctx, mstop := context.WithCancel(ctx)
	var mwg sync.WaitGroup
	mwg.Go(func() { e.m.Run(mctx) })
	mwg.Go(func() { e.msc.Run(mctx) })
	t.Cleanup(func() { mstop(); mwg.Wait(); srv.Close() })

	// controller
	cs := open(t)
	if err := scanner.SaveSettings(ctx, cs, ctrlSet); err != nil {
		t.Fatal(err)
	}
	cn, _, crepo := notifyOn(t, cs, nil)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	e.csc = scannerOn(t, cs)
	ckey := testKey(t)
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: crepo, Identity: ckey, Version: "dev", HTTPClient: srv.Client(), Log: quiet(),
		Name:       func(context.Context) string { return "home" },
		BackoffMin: 100 * time.Millisecond, BackoffMax: 300 * time.Millisecond,
		Shares: fleet.NewShareSource(fleet.ShareSourceOptions{Notify: cn, Repo: crepo, HostKeys: fleet.HostKeysFunc(hostList(nil)),
			Identity: ckey, Log: quiet(), Rules: func() scanner.Rules { s, _ := e.csc.Settings(); return s.Rules() }}),
		Sweep: e.csc, SweepSelf: e.csc, SweepEvery: 100 * time.Millisecond,
	})
	e.svc = fleet.NewService(fleet.ServiceOptions{Repo: crepo, Identity: ckey, Controller: ctrl, Scanner: e.csc,
		BlockExpiryEvery: 100 * time.Millisecond, Log: quiet()})
	e.csc.SetOnAutoBlock(e.svc.ReportBlock)
	e.csc.SetFleetBlocker(e.svc.SweepBlocker())
	e.csc.SetOnRecheck(e.svc.RecheckFleetBlocks)
	e.csc.AddOnSettingsSaved(e.svc.SharesChanged)
	cctx, cstop := context.WithCancel(ctx)
	var cwg sync.WaitGroup
	cwg.Go(func() { e.svc.Run(cctx) })
	cwg.Go(func() { e.csc.Run(cctx) })
	t.Cleanup(func() { cstop(); cwg.Wait() })

	secret, _, err := fleet.NewPairing(ctx, mrepo, time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := ctrl.Add(ctx, userActor.Principal, fleet.ConnText{URL: srv.URL + "/api/fleet/connect",
		HostKeyFP: fleet.Fingerprint(mkey.PublicKey()), Secret: secret}.Encode(), "edge")
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	waitFor(t, ctx, "edge online", func() bool { _, _, connected, ok := ctrl.Lookup(inst.ID); return ok && connected })
	return e
}

// fleetBlockOf waits for the fleet block of target on the controller.
func (e *rulesE2E) fleetBlockOf(t *testing.T, ctx context.Context, target string) fleetstore.FleetBlock {
	t.Helper()
	var fb fleetstore.FleetBlock
	e2eTimed(t, ctx, "the fleet block of "+target, func() bool {
		list, _ := e.svc.FleetBlocks(ctx)
		for _, x := range list {
			if x.Target == target {
				fb = x
				return true
			}
		}
		return false
	})
	return fb
}

// bothHold reports whether the controller and the instance hold the fleet block id.
func (e *rulesE2E) bothHold(id string) bool {
	_, c := e.csc.FleetCopies()[id]
	_, m := e.msc.FleetCopies()[id]
	return c && m
}

// TestFleetRulesEndToEnd runs the F6 blocking rules on a controller and one managed instance over a real fleet
// connection: the controller's rules reach the instance; an override keeps one rule off on the instance only; 8
// domains split over both make one host_sweep fleet block both hold; ending it on the controller releases it on both;
// the controller's address (as the instance sees it) is never blocked on the instance; a request to a honeypot host
// on the instance makes a fleet block on the controller and the instance.
func TestFleetRulesEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ctrlSet := scanner.DefaultSettings()
	ctrlSet.Threshold = 9
	e := startRulesE2E(t, ctx, ctrlSet, nil)

	// the controller's rules on the instance; the instance's own settings stay
	e2eTimed(t, ctx, "the controller's rules on the instance", func() bool { return e.msc.EffectiveSettings().Threshold == 9 })
	if v, err := e.msc.Rules(ctx); err != nil || v.Source != "fleet" || v.Controller != "home" {
		t.Fatalf("rules view on the instance %+v %v", v, err)
	}
	if own, _ := e.msc.Settings(); own.Threshold != scanner.DefaultSettings().Threshold {
		t.Fatalf("the copy changed the instance's own settings: threshold %d", own.Threshold)
	}

	// a change on the controller arrives too
	ctrlSet.Threshold = 11
	if _, err := e.csc.UpdateSettings(ctx, userActor.Principal, "192.0.2.1", ctrlSet, false); err != nil {
		t.Fatal(err)
	}
	e2eTimed(t, ctx, "threshold 11 on the instance", func() bool { return e.msc.EffectiveSettings().Threshold == 11 })

	// override: default_server off on the instance only; its default-server requests score nothing there
	if err := e.msc.SetRuleOverrides(ctx, userActor.Principal, "192.0.2.1", []string{scanner.RuleDefaultServer}, false); err != nil {
		t.Fatal(err)
	}
	if e.msc.EffectiveSettings().DefaultServer.Enabled || !e.csc.EffectiveSettings().DefaultServer.Enabled {
		t.Fatal("the override does not keep default_server off on the instance only")
	}
	quietAddr := netip.MustParseAddr("203.0.113.81")
	for range 15 {
		e.msc.Observe(&analytics.Request{TS: time.Now().UnixMilli(), Path: "/", Status: 200, UA: "x", IP: quietAddr})
	}

	// host sweep: 4 domains on the controller, 4 other domains on the instance → one fleet block on both
	sweeper := netip.MustParseAddr("203.0.113.80")
	visit(e.csc, sweeper, names("c", 1, 4)...)
	visit(e.msc, sweeper, names("m", 1, 4)...)
	fb := e.fleetBlockOf(t, ctx, sweeper.String())
	if fb.Rule != scanner.RuleHostSweep {
		t.Fatalf("fleet block %+v", fb)
	}
	e2eTimed(t, ctx, "the sweep block on both", func() bool { return e.bothHold(fb.ID) })
	if rows, err := e.msc.ListBlocks(ctx, scanner.BlockFilter{State: "active", IP: sweeper.String()}); err != nil ||
		len(rows) != 1 || rows[0].Reason != "fleet:host_sweep" {
		t.Fatalf("the instance's blocks of the sweeper: %+v %v", rows, err)
	}
	// the overridden rule made no block (its requests were queued before the sweeper's)
	if rows, err := e.msc.ListBlocks(ctx, scanner.BlockFilter{State: "active", IP: quietAddr.String()}); err != nil || len(rows) != 0 {
		t.Fatalf("default_server blocked on the instance although it is off there: %+v %v", rows, err)
	}

	// ending it on the controller releases it on both
	if _, err := e.svc.EndFleetBlock(ctx, userActor.Principal, fb.ID, nil); err != nil {
		t.Fatal(err)
	}
	e2eTimed(t, ctx, "the sweep block released on both", func() bool {
		_, c := e.csc.FleetCopies()[fb.ID]
		_, m := e.msc.FleetCopies()[fb.ID]
		return !c && !m
	})
	if rows, err := e.msc.ListBlocks(ctx, scanner.BlockFilter{State: "active", IP: sweeper.String()}); err != nil || len(rows) != 0 {
		t.Fatalf("the instance still blocks the sweeper: %+v %v", rows, err)
	}

	// the controller's address is an automatic fleet address on the instance: never blocked there
	ctrlAddr := netip.MustParseAddr(e.ctrlAddr)
	e2eTimed(t, ctx, "the controller address on the instance", func() bool {
		return slices.Contains(e.msc.FleetAuto(), e.ctrlAddr) && !e.msc.Blockable(ctrlAddr)
	})
	visit(e.msc, ctrlAddr, names("k", 1, 12)...)
	for range 20 {
		e.msc.Observe(&analytics.Request{TS: time.Now().UnixMilli(), HostID: "h-k1.example.com", Domain: "k1.example.com",
			Path: "/.env", Status: 404, UA: "x", IP: ctrlAddr})
	}

	// a request to a honeypot host on the instance → a fleet block the controller and the instance hold
	e.msc.SetHosts(hosts.State{Hosts: []hosts.Host{{ID: "pot", Name: "trap", Kind: hosts.KindHoneypot, Enabled: true,
		Domains: []string{"trap.example.com"}, Network: hosts.NetworkPolicy{Mode: "everyone"},
		Honeypot: &hosts.HoneypotConfig{Response: hosts.HoneypotClose, Ban: hosts.HoneypotBanRule}}}})
	visitor := netip.MustParseAddr("203.0.113.82")
	e.msc.Observe(&analytics.Request{TS: time.Now().UnixMilli(), HostID: "pot", Domain: "trap.example.com", Path: "/", Status: 444,
		UA: "x", IP: visitor})
	pot := e.fleetBlockOf(t, ctx, visitor.String())
	if pot.Rule != "honeypot:trap.example.com" || pot.Source != "edge" || pot.ExpiresAt <= time.Now().UnixMilli() {
		t.Fatalf("honeypot fleet block %+v", pot)
	}
	e2eTimed(t, ctx, "the honeypot block on both", func() bool { return e.bothHold(pot.ID) })
	if rows, err := e.csc.ListBlocks(ctx, scanner.BlockFilter{State: "active", IP: visitor.String()}); err != nil ||
		len(rows) != 1 || rows[0].Reason != "fleet:honeypot:trap.example.com" {
		t.Fatalf("the controller's blocks of the honeypot visitor: %+v %v", rows, err)
	}

	// the controller's address made no block anywhere (its requests were queued before the honeypot visit)
	if l, never, err := e.msc.Covering(ctx, ctrlAddr); err != nil || len(l) != 0 || !never {
		t.Fatalf("the controller address on the instance: blocks %+v never %v err %v", l, never, err)
	}
	if list, _ := e.svc.FleetBlocks(ctx); slices.ContainsFunc(list, func(x fleetstore.FleetBlock) bool { return x.Target == e.ctrlAddr }) {
		t.Fatalf("fleet block of the controller address: %+v", list)
	}
}

// TestFleetUABlockEndToEnd: a blocked user agent with "ban at once" saved on the controller reaches the instance's
// nginx file; a real nginx with that file closes the connection of a request with the user agent and serves others;
// the instance's ban of the address becomes a fleet block that the controller and the instance hold. Runs only where
// nginx exists (NPME_TEST_NGINX=1 requires it).
func TestFleetUABlockEndToEnd(t *testing.T) {
	bin, err := exec.LookPath("nginx")
	if err != nil {
		if os.Getenv("NPME_TEST_NGINX") == "1" {
			t.Fatalf("NPME_TEST_NGINX=1 but nginx is not on PATH: %v", err)
		}
		t.Skip("nginx is not on PATH (set NPME_TEST_NGINX=1 to require it)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("", "npmeua") // short: nginx temp paths
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	uaPath := filepath.Join(dir, "blocks-ua.conf")
	uaFile := uablock.New(uaPath, nil, quiet())
	ctrlSet := scanner.DefaultSettings()
	ctrlSet.UserAgents.Custom = []scanner.UAEntry{{Pattern: "evilbot", Ban: true}}
	e := startRulesE2E(t, ctx, ctrlSet, func(sc *scanner.Service) {
		sc.SetOnUserAgents(uaFile.Set) // like the server
		if err := uaFile.Load(); err != nil {
			t.Fatal(err)
		}
	})

	e2eTimed(t, ctx, "the controller's user agent in the instance's nginx file", func() bool {
		if err := uaFile.Flush(); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(uaPath)
		return err == nil && strings.Contains(string(b), `"~*evilbot" "evilbot";`)
	})

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	conf := fmt.Sprintf(`worker_processes 1;
pid %[1]s/nginx.pid;
error_log %[1]s/error.log;
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path %[1]s/cb;
    proxy_temp_path %[1]s/px;
    fastcgi_temp_path %[1]s/fc;
    uwsgi_temp_path %[1]s/uw;
    scgi_temp_path %[1]s/sc;
    include %[2]s;
    server {
        listen 127.0.0.1:%[3]d;
        if ($npme_ua_match) { return 444; }
        location / { return 200 "ok"; }
    }
}
`, dir, uaPath, port)
	confPath := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-c", confPath, "-g", "daemon off;")
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	get := func(ua string) (int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", port), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("User-Agent", ua)
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		_ = resp.Body.Close()
		return resp.StatusCode, nil
	}
	waitFor(t, ctx, "nginx up", func() bool { code, err := get("Mozilla/5.0"); return err == nil && code == http.StatusOK })
	if code, err := get("Mozilla/5.0 (compatible; EvilBot/2.1)"); err == nil {
		t.Fatalf("request with the blocked user agent: status %d, want a closed connection", code)
	}
	if code, err := get("Mozilla/5.0 l9scan"); err == nil { // a built-in entry of the same list
		t.Fatalf("request with a built-in blocked user agent: status %d, want a closed connection", code)
	}

	// the access log line of that request on the instance: banned at once, a fleet block on both
	ip := netip.MustParseAddr("203.0.113.90")
	e.msc.Observe(&analytics.Request{TS: time.Now().UnixMilli(), HostID: "h1", Domain: "shop.example.com", Path: "/", Status: 444,
		UA: "Mozilla/5.0 (compatible; EvilBot/2.1)", Blocked: "ua", UAHit: "evilbot", IP: ip})
	fb := e.fleetBlockOf(t, ctx, ip.String())
	if fb.Rule != scanner.RuleUserAgents || fb.Source != "edge" {
		t.Fatalf("fleet block %+v", fb)
	}
	e2eTimed(t, ctx, "the user-agent block on both", func() bool { return e.bothHold(fb.ID) })
}
