package fleet_test

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/transport"
)

// failFirstMember refuses the first peers push (HTTP 500) and accepts the later ones.
type failFirstMember struct {
	ctrlMember
	pushes atomic.Int32
}

func (m *failFirstMember) ServeController(conn *transport.Conn) {
	l := transport.NewChannelListener()
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /fleet/peers", func(w http.ResponseWriter, r *http.Request) {
		if m.pushes.Add(1) == 1 {
			http.Error(w, "busy", http.StatusInternalServerError)
			return
		}
		var p []fleet.Peer
		_ = json.NewDecoder(r.Body).Decode(&p)
		m.peers <- p
		w.WriteHeader(http.StatusNoContent)
	})
	hs := &http.Server{Handler: mux}
	go func() { _ = hs.Serve(l) }()
	defer hs.Close()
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
}

// A refused peers push is retried while the connection stays up.
func TestControllerRetriesPeersPush(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	host, ctrlKey := testKey(t), testKey(t)
	member := &failFirstMember{ctrlMember: ctrlMember{ctrlKey: ctrlKey.PublicKey(), peers: make(chan []fleet.Peer, 8)}}
	instRepo, srv := newSocket(t, host, member, nil)
	if err := instRepo.SetRole(ctx, "managed"); err != nil {
		t.Fatal(err)
	}
	s := open(t)
	repo := fleetstore.NewRepo(s, nil)
	if err := repo.EnsureTables(ctx); err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateInstance(ctx, &fleetstore.Instance{ID: "i1", Name: "edge", URL: srv.URL + "/api/fleet/connect",
		HostKey: fleet.Fingerprint(host.PublicKey()), Priority: 1}); err != nil {
		t.Fatal(err)
	}
	ctrl := fleet.NewController(fleet.ControllerOptions{Repo: repo, Identity: ctrlKey, Version: "dev", HTTPClient: srv.Client()})
	runCtx, stop := context.WithCancel(ctx)
	ran := make(chan struct{})
	go func() { ctrl.Run(runCtx); close(ran) }()
	defer func() { stop(); <-ran }()
	select {
	case p := <-member.peers:
		if len(p) != 1 || p[0].ID != "i1" {
			t.Fatalf("peers %+v", p)
		}
	case <-ctx.Done():
		t.Fatalf("no successful peers push after %d attempts", member.pushes.Load())
	}
	if n := member.pushes.Load(); n != 2 {
		t.Fatalf("pushes %d, want 2", n)
	}
}

// A connected instance gets the peers push (and reconcile) again every ResyncEvery, on the same connection.
func TestControllerResyncsPeriodically(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	host, ctrlKey := testKey(t), testKey(t)
	member := &ctrlMember{ctrlKey: ctrlKey.PublicKey(), peers: make(chan []fleet.Peer, 64)}
	instRepo, srv := newSocket(t, host, member, nil)
	if err := instRepo.SetRole(ctx, "managed"); err != nil {
		t.Fatal(err)
	}
	repo := fleetstore.NewRepo(open(t), nil)
	if err := repo.EnsureTables(ctx); err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateInstance(ctx, &fleetstore.Instance{ID: "i1", Name: "edge", URL: srv.URL + "/api/fleet/connect",
		HostKey: fleet.Fingerprint(host.PublicKey()), Priority: 1}); err != nil {
		t.Fatal(err)
	}
	ctrl := fleet.NewController(fleet.ControllerOptions{Repo: repo, Identity: ctrlKey, Version: "dev", HTTPClient: srv.Client(),
		TouchEvery: 20 * time.Millisecond, ResyncEvery: 60 * time.Millisecond})
	runCtx, stop := context.WithCancel(ctx)
	ran := make(chan struct{})
	go func() { ctrl.Run(runCtx); close(ran) }()
	defer func() { stop(); <-ran }()
	for i := 0; i < 3; i++ {
		select {
		case <-member.peers:
		case <-ctx.Done():
			t.Fatalf("only %d peers pushes", i)
		}
	}
}
