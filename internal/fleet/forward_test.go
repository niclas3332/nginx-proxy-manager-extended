package fleet_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
)

// stubAPI is the REST API of the managed instance in the forward tests: it records the last request (headers and
// principal) and answers POST /api/v1/hosts with 403 missing_scope unless the principal may write hosts.
type stubAPI struct {
	mu     sync.Mutex
	header http.Header
	query  string
	p      authz.Principal
	hasP   bool
}

func (s *stubAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, ok := authz.FromContext(r.Context())
	s.mu.Lock()
	s.header, s.query, s.p, s.hasP = r.Header.Clone(), r.URL.RawQuery, p, ok
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodPost && r.URL.Path == "/api/v1/hosts" && !p.CanAny(authz.ScopeHostsWrite) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"status":403,"code":"missing_scope"}`)
		return
	}
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (s *stubAPI) lastQuery() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.query
}

func (s *stubAPI) last() (http.Header, authz.Principal, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.header, s.p, s.hasP
}

type forwardHarness struct {
	svc        *fleet.Service
	ctrl       *fleet.Controller
	id         string
	stopMember func()
	member     *fleet.Member
}

// newForwardHarness runs a controller (role controller, display name "home") and one managed instance "edge" with
// a full-admin fleet token over a TLS fleet socket, pairs them and waits until the instance is connected.
func newForwardHarness(t *testing.T, ctx context.Context, ctrlVersion, memberVersion string, api http.Handler) *forwardHarness {
	t.Helper()
	tmp := httptest.NewTLSServer(http.NotFoundHandler())
	client := tmp.Client()
	tmp.Close()

	ms := open(t)
	if err := fleetstore.Migrate(ctx, ms.DB, ms.Dialect); err != nil {
		t.Fatal(err)
	}
	mrepo, mkey := fleetstore.NewRepo(ms, nil), testKey(t)
	m := fleet.NewMember(fleet.MemberOptions{
		Repo: mrepo, Identity: mkey, Tokens: authz.NewTokens(ms, time.Now), Version: memberVersion,
		API: api, WithPrincipal: authz.WithPrincipal, HTTPClient: client, Events: events.Nop{},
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

	cs := open(t)
	if err := fleetstore.Migrate(ctx, cs.DB, cs.Dialect); err != nil {
		t.Fatal(err)
	}
	crepo, ckey := fleetstore.NewRepo(cs, nil), testKey(t)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: crepo, Identity: ckey, Version: ctrlVersion, HTTPClient: client, Events: events.Nop{},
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
	waitFor(t, ctx, "instance connected", func() bool {
		_, _, connected, _ := ctrl.Lookup(inst.ID)
		return connected
	})
	return &forwardHarness{svc: svc, ctrl: ctrl, id: inst.ID, stopMember: stopMember, member: m}
}

func (h *forwardHarness) forward(ctx context.Context, t *testing.T, method, path string, c fleet.Caller, hdr http.Header) (*http.Response, error) {
	t.Helper()
	var body io.Reader
	if method != http.MethodGet && method != http.MethodHead {
		body = strings.NewReader(`{}`)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://fleet"+path, body)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	return h.svc.Forward(ctx, h.id, c, req)
}

func TestForwardStripsAndSetsHeaders(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	stub := &stubAPI{}
	h := newForwardHarness(t, ctx, "dev", "dev", stub)

	hdr := http.Header{}
	hdr.Set("Cookie", "__Host-npme_session=browser")
	hdr.Set("Authorization", "Bearer npme_x_y")
	hdr.Set("X-NPME-Fleet-Scopes", "settings:write")
	hdr.Set("X-NPME-Fleet-Actor", "mallory")
	hdr.Set("X-NPME-Fleet-Cache", "1")
	hdr.Set("X-NPME-Request", "1")
	hdr.Set("X-Forwarded-For", "203.0.113.9")
	hdr.Set("X-Real-Ip", "203.0.113.9")
	hdr.Set("Connection", "X-Hop")
	hdr.Set("X-Hop", "1")
	hdr.Set("X-Keep", "1")
	resp, err := h.forward(ctx, t, http.MethodGet, "/api/v1/hosts?x=1", fleet.Caller{Actor: "alice", Scopes: []authz.Scope{authz.ScopeHostsRead}}, hdr)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(b) != `{"ok":true}` || resp.Header.Get("ETag") != "" {
		t.Fatalf("answer %d %q etag %q", resp.StatusCode, b, resp.Header.Get("ETag"))
	}
	seen, p, ok := stub.last()
	if !ok || p.Kind != authz.PrincipalFleet || p.Label != "home (alice)" {
		t.Fatalf("principal %+v %v", p, ok)
	}
	if len(p.Grants) == 0 {
		t.Fatal("no grants")
	}
	for _, g := range p.Grants {
		if g.Scope != authz.ScopeHostsRead {
			t.Fatalf("grant %+v beyond the caller's scopes", g)
		}
	}
	for _, k := range []string{"Cookie", "Authorization", "X-Npme-Fleet-Scopes", "X-Npme-Fleet-Actor", "X-Npme-Fleet-Cache",
		"X-Npme-Request", "X-Forwarded-For", "X-Real-Ip", "X-Hop"} {
		if v := seen.Values(k); len(v) > 0 {
			t.Errorf("instance saw %s: %v", k, v)
		}
	}
	if seen.Get("X-Keep") != "1" {
		t.Error("an ordinary header was dropped")
	}
}

// A session caller reaches the instance as ControllerSession; a forged session header of the browser never does.
func TestForwardSessionFlag(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	stub := &stubAPI{}
	h := newForwardHarness(t, ctx, "dev", "dev", stub)
	forged := http.Header{}
	forged.Set("X-NPME-Fleet-Session", "1")
	for _, c := range []struct {
		name   string
		caller fleet.Caller
		hdr    http.Header
		want   bool
	}{
		{"token caller with a forged header", fleet.Caller{Actor: "bot", Scopes: []authz.Scope{authz.ScopeHostsRead}}, forged, false},
		{"session caller", fleet.Caller{Actor: "alice", Scopes: []authz.Scope{authz.ScopeHostsRead}, Session: true}, nil, true},
	} {
		resp, err := h.forward(ctx, t, http.MethodGet, "/api/v1/hosts", c.caller, c.hdr)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		seen, p, ok := stub.last()
		if !ok || p.ControllerSession != c.want {
			t.Fatalf("%s: ControllerSession %v, want %v", c.name, p.ControllerSession, c.want)
		}
		if v := seen.Values("X-Npme-Fleet-Session"); len(v) > 0 {
			t.Fatalf("%s: the API handler saw the session header %v", c.name, v)
		}
	}
}

func TestForwardSendsCallerScopes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	h := newForwardHarness(t, ctx, "dev", "dev", &stubAPI{})
	resp, err := h.forward(ctx, t, http.MethodPost, "/api/v1/hosts", fleet.Caller{Actor: "alice", Scopes: []authz.Scope{authz.ScopeHostsRead}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "missing_scope") {
		t.Fatalf("answer %d %s", resp.StatusCode, b)
	}
	// the same request with the write scope passes: the fleet token itself is full-admin
	resp, err = h.forward(ctx, t, http.MethodPost, "/api/v1/hosts", fleet.Caller{Actor: "alice", Scopes: []authz.Scope{authz.ScopeHostsWrite}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("with hosts:write: %d", resp.StatusCode)
	}
}

func TestForwardVersionMismatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	h := newForwardHarness(t, ctx, "1.3.0", "1.2.4", &stubAPI{})
	c := fleet.Caller{Actor: "alice", Scopes: []authz.Scope{authz.ScopeHostsRead, authz.ScopeHostsWrite}}
	resp, err := h.forward(ctx, t, http.MethodGet, "/api/v1/hosts", c, nil)
	if err != nil {
		t.Fatalf("read on a mismatched instance: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("read: %d", resp.StatusCode)
	}
	_, err = h.forward(ctx, t, http.MethodPost, "/api/v1/hosts", c, nil)
	var vm *fleet.VersionMismatchError
	if !errors.Is(err, fleet.ErrVersionMismatch) || !errors.As(err, &vm) {
		t.Fatalf("write: %v", err)
	}
	if vm.Hint() != "Update edge to 1.3.0." || vm.InstanceVersion != "1.2.4" || vm.ControllerVersion != "1.3.0" {
		t.Fatalf("mismatch %+v hint %q", vm, vm.Hint())
	}
	newer := &fleet.VersionMismatchError{Instance: "edge", InstanceVersion: "1.10.0", ControllerVersion: "1.9.2"}
	if newer.Hint() != "Update this controller to 1.10.0." {
		t.Fatalf("newer instance hint %q", newer.Hint())
	}
}

func TestForwardOffline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	h := newForwardHarness(t, ctx, "dev", "dev", &stubAPI{})
	h.stopMember()
	waitFor(t, ctx, "instance disconnected", func() bool {
		_, _, connected, _ := h.ctrl.Lookup(h.id)
		return !connected
	})
	_, err := h.forward(ctx, t, http.MethodGet, "/api/v1/hosts", fleet.Caller{Actor: "alice", Scopes: []authz.Scope{authz.ScopeHostsRead}}, nil)
	if !errors.Is(err, fleet.ErrInstanceOffline) {
		t.Fatalf("offline: %v", err)
	}
	if _, err := h.svc.Forward(ctx, "no-such-id", fleet.Caller{}, httptest.NewRequest("GET", "http://fleet/api/v1/hosts", nil)); !errors.Is(err, fleet.ErrNotFound) {
		t.Fatalf("unknown instance: %v", err)
	}
}
