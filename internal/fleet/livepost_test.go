package fleet_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
)

// bodyAPI records the requests of a managed instance and answers with its name.
type bodyAPI struct {
	name string
	mu   sync.Mutex
	reqs []string // method path content-type body
}

func (b *bodyAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	b.mu.Lock()
	b.reqs = append(b.reqs, r.Method+" "+r.URL.Path+" "+r.Header.Get("Content-Type")+" "+string(body))
	b.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"from":"`+b.name+`"}`)
}

func (b *bodyAPI) requests() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.reqs...)
}

// addMember pairs one more managed instance (version, api) with the controller of h and waits until it is connected.
func addMember(t *testing.T, ctx context.Context, h *forwardHarness, version string, api http.Handler) string {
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
		Repo: mrepo, Identity: mkey, Tokens: authz.NewTokens(ms, time.Now), Version: version,
		API: api, WithPrincipal: authz.WithPrincipal, HTTPClient: client, Events: events.Nop{},
		Name:   func(context.Context) string { return "second" },
		Health: func(context.Context) fleet.Health { return fleet.Health{NginxRunning: true, DataFreeBytes: 5 << 30} },
	})
	sock := fleet.NewSocket(fleet.SocketOptions{
		Repo: mrepo, Identity: mkey, Limiter: auth.NewLoginLimiter(time.Now), Pair: m.Pair, Member: m,
	})
	srv := httptest.NewTLSServer(sock.Handler())
	mctx, mstop := context.WithCancel(ctx)
	mran := make(chan struct{})
	go func() { m.Run(mctx); close(mran) }()
	t.Cleanup(func() { mstop(); <-mran; srv.Close() })
	secret, _, err := fleet.NewPairing(ctx, mrepo, time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	text := fleet.ConnText{URL: srv.URL + "/api/fleet/connect", HostKeyFP: fleet.Fingerprint(mkey.PublicKey()), Secret: secret}.Encode()
	inst, err := h.ctrl.Add(ctx, authz.Principal{Kind: authz.PrincipalSession, UserID: "u", Label: "admin"}, text, "")
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, "second instance connected", func() bool {
		_, _, connected, _ := h.ctrl.Lookup(inst.ID)
		return connected
	})
	return inst.ID
}

// TestLivePostFansOutBody: post-fleet-live sends the JSON body as a POST to every selected instance of the same
// version; an instance of another version gets no request (instance_outdated).
func TestLivePostFansOutBody(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	op, ok := fleet.LivePostOpByID("check-ip-blocks")
	if !ok || op.Method != http.MethodPost {
		t.Fatalf("op %+v", op)
	}
	if _, ok := fleet.LiveOpByID("check-ip-blocks"); ok {
		t.Fatal("a POST operation is a GET live operation")
	}
	first, second := &bodyAPI{name: "edge"}, &bodyAPI{name: "second"}
	h := newForwardHarness(t, ctx, "1.2.0", "1.2.3", first)
	id2 := addMember(t, ctx, h, "1.2.1", second)
	caller := fleet.Caller{Actor: "alice", Scopes: []authz.Scope{authz.ScopeLogsRead}}
	body := []byte(`{"ips":["203.0.113.9"]}`)
	got := h.svc.LivePost(ctx, op, "all", op.Path, body, caller)
	if len(got) != 2 {
		t.Fatalf("entries %+v", got)
	}
	for _, e := range got {
		want := map[string]string{h.id: `{"from":"edge"}`, id2: `{"from":"second"}`}[e.ID]
		if e.State != fleet.ListOnline || e.Error != "" || string(e.Body) != want {
			t.Fatalf("entry %+v", e)
		}
	}
	for _, api := range []*bodyAPI{first, second} {
		if r := api.requests(); len(r) != 1 || r[0] != `POST /api/v1/scanner/check application/json {"ips":["203.0.113.9"]}` {
			t.Fatalf("%s got %q", api.name, r)
		}
	}

	old := &bodyAPI{name: "old"}
	h2 := newForwardHarness(t, ctx, "1.3.0", "1.2.4", old)
	got = h2.svc.LivePost(ctx, op, "all", op.Path, body, caller)
	if len(got) != 1 || got[0].Error != "instance_outdated" || got[0].State != fleet.ListVersionMismatch || len(old.requests()) != 0 {
		t.Fatalf("outdated %+v %q", got, old.requests())
	}
}
