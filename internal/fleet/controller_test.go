package fleet_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/transport"
)

// ctrlMember is a managed instance stub: it accepts the controller key, sends one health line on its notice
// channel and records the peers the controller pushes.
type ctrlMember struct {
	ctrlKey ssh.PublicKey
	peers   chan []fleet.Peer
}

func (m *ctrlMember) AuthKey(k ssh.PublicKey) (string, bool) {
	if string(k.Marshal()) == string(m.ctrlKey.Marshal()) {
		return "controller", true
	}
	return "", false
}

func (m *ctrlMember) ServePeer(*transport.Conn) {}

func (m *ctrlMember) ServeController(conn *transport.Conn) {
	l := transport.NewChannelListener()
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /fleet/peers", func(w http.ResponseWriter, r *http.Request) {
		var p []fleet.Peer
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		m.peers <- p
		w.WriteHeader(http.StatusNoContent)
	})
	hs := &http.Server{Handler: mux}
	served := make(chan struct{})
	go func() { _ = hs.Serve(l); close(served) }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if n, err := conn.Open(ctx, transport.ChanNotice); err == nil {
		b, _ := json.Marshal(fleet.Notice{Type: fleet.NoticeHealth, Health: &fleet.Health{Version: "dev", NginxRunning: true, DataFreeBytes: 5 << 30}})
		_, _ = n.Write(append(b, '\n'))
		defer n.Close()
	}
	cancel()
	for nc := range conn.Channels() {
		if nc.ChannelType() != transport.ChanHTTP {
			_ = nc.Reject(ssh.Prohibited, "no")
			continue
		}
		ch, reqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(reqs)
		if !l.Push(transport.ChannelConn(ch)) {
			_ = ch.Close()
		}
	}
	_ = hs.Close()
	<-served
}

func TestControllerAddPairs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	host, ctrlKey := testKey(t), testKey(t)
	hostFP := fleet.Fingerprint(host.PublicKey())
	member := &ctrlMember{ctrlKey: ctrlKey.PublicKey(), peers: make(chan []fleet.Peer, 8)}
	sawKey := make(chan string, 1)
	var pairRepo atomic.Pointer[fleetstore.Repo] // set before the first request
	instRepo, srv := newSocket(t, host, member, func(ctx context.Context, req fleet.PairRequest) (fleet.PairResponse, error) {
		sawKey <- req.ControllerKey
		if err := pairRepo.Load().SetRole(ctx, "managed"); err != nil {
			return fleet.PairResponse{}, err
		}
		return fleet.PairResponse{InstanceName: "edge", Version: "dev", HostKeyFP: hostFP}, nil
	})
	pairRepo.Store(instRepo)

	s := open(t)
	if err := fleetstore.Migrate(ctx, s.DB, s.Dialect); err != nil {
		t.Fatal(err)
	}
	repo := fleetstore.NewRepo(s, nil)
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: repo, Identity: ctrlKey, Events: events.Nop{}, Audit: audit.NewLogger(s, time.Now),
		Version: "dev", Name: func(context.Context) string { return "home" }, HTTPClient: srv.Client(),
	})
	runCtx, stop := context.WithCancel(ctx)
	ran := make(chan struct{})
	go func() { ctrl.Run(runCtx); close(ran) }()
	defer func() { stop(); <-ran }()

	secret, _, err := fleet.NewPairing(ctx, instRepo, time.Now(), "full-admin")
	if err != nil {
		t.Fatal(err)
	}
	text := fleet.ConnText{URL: srv.URL + "/api/fleet/connect", HostKeyFP: hostFP, Secret: secret}.Encode()
	admin := authz.Principal{Kind: authz.PrincipalSession, UserID: "u", Label: "admin"}
	inst, err := ctrl.Add(ctx, admin, text, "")
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if inst.Name != "edge" || inst.HostKey != hostFP || inst.Priority != 1 || inst.Version != "dev" {
		t.Fatalf("instance %+v", inst)
	}
	if list, err := repo.ListInstances(ctx); err != nil || len(list) != 1 || list[0].ID != inst.ID {
		t.Fatalf("stored %+v %v", list, err)
	}
	want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ctrlKey.PublicKey())))
	if got := <-sawKey; got != want {
		t.Fatalf("controller key %q, want %q", got, want)
	}
	if _, err := ctrl.Add(ctx, admin, text, "other"); !errors.Is(err, fleet.ErrAlreadyManaged) {
		t.Fatalf("second add: %v", err)
	}

	// The loop connects, receives the health report and pushes the peer list.
	select {
	case p := <-member.peers:
		if len(p) != 1 || p[0].ID != inst.ID || p[0].HostKey != hostFP || p[0].URL != inst.URL {
			t.Fatalf("peers %+v", p)
		}
	case <-ctx.Done():
		t.Fatal("no peers push")
	}
	for {
		st := ctrl.Status()
		if len(st) == 1 && st[0].State == "online" && st[0].Health != nil && st[0].Health.Version == "dev" {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("not online: %+v", st)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// dropMember accepts the controller and drops every connection at once.
type dropMember struct {
	ctrlKey  ssh.PublicKey
	connects atomic.Int32
}

func (m *dropMember) AuthKey(k ssh.PublicKey) (string, bool) {
	return "controller", string(k.Marshal()) == string(m.ctrlKey.Marshal())
}
func (m *dropMember) ServeController(*transport.Conn) { m.connects.Add(1) }
func (m *dropMember) ServePeer(*transport.Conn)       {}

func TestControllerBackoffAfterShortConnection(t *testing.T) {
	ctx := context.Background()
	host, ctrlKey := testKey(t), testKey(t)
	member := &dropMember{ctrlKey: ctrlKey.PublicKey()}
	instRepo, srv := newSocket(t, host, member, nil)
	if err := instRepo.SetRole(ctx, "managed"); err != nil {
		t.Fatal(err)
	}
	s := open(t)
	if err := fleetstore.Migrate(ctx, s.DB, s.Dialect); err != nil {
		t.Fatal(err)
	}
	repo := fleetstore.NewRepo(s, nil)
	if err := repo.CreateInstance(ctx, &fleetstore.Instance{ID: "i1", Name: "edge", URL: srv.URL + "/api/fleet/connect",
		HostKey: fleet.Fingerprint(host.PublicKey()), Priority: 1}); err != nil {
		t.Fatal(err)
	}
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: repo, Identity: ctrlKey, Version: "dev", HTTPClient: srv.Client(),
		BackoffMin: 50 * time.Millisecond, BackoffMax: 200 * time.Millisecond, StableAfter: 10 * time.Second,
	})
	runCtx, stop := context.WithCancel(ctx)
	ran := make(chan struct{})
	go func() { ctrl.Run(runCtx); close(ran) }()
	time.Sleep(1500 * time.Millisecond)
	stop()
	<-ran
	// Backoff 50, 100, 200, 200 … ms gives about 8 connects in 1.5 s; without backoff it would be hundreds.
	if n := member.connects.Load(); n < 2 || n > 15 {
		t.Fatalf("connects in 1.5 s: %d", n)
	}
}
