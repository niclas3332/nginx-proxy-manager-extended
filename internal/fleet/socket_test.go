package fleet_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/transport"
)

func testKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type stubMember struct {
	peerKey ssh.PublicKey
	handled chan struct{}
	refuse  atomic.Bool // refuses peerKey while set
}

func (m *stubMember) AuthKey(k ssh.PublicKey) (string, bool) {
	if !m.refuse.Load() && string(k.Marshal()) == string(m.peerKey.Marshal()) {
		return "peer", true
	}
	return "", false
}
func (m *stubMember) ServeController(*transport.Conn) {}
func (m *stubMember) ServePeer(c *transport.Conn) {
	fleet.ServePeerChannels(c, func(n net.Conn) { _ = n.Close(); close(m.handled) })
}

func newSocket(t *testing.T, host ssh.Signer, m fleet.MemberHooks, pair func(context.Context, fleet.PairRequest) (fleet.PairResponse, error)) (*fleetstore.Repo, *httptest.Server) {
	t.Helper()
	repo := fleetstore.NewRepo(open(t), nil)
	s := fleet.NewSocket(fleet.SocketOptions{
		Repo: repo, Identity: host, Limiter: auth.NewLoginLimiter(time.Now), Pair: pair, Member: m,
	})
	srv := httptest.NewTLSServer(s.Handler())
	t.Cleanup(srv.Close)
	return repo, srv
}

func postPair(t *testing.T, srv *httptest.Server, secret string) (int, string) {
	t.Helper()
	body := `{"secret":"` + secret + `","controller_name":"c","controller_key":"k"}`
	res, err := srv.Client().Post(srv.URL+"/api/fleet/pair", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	var p struct{ Code string }
	_ = json.Unmarshal(b, &p)
	return res.StatusCode, p.Code
}

func TestSocketPairOnce(t *testing.T) {
	calls := 0
	repo, srv := newSocket(t, testKey(t), nil, func(_ context.Context, req fleet.PairRequest) (fleet.PairResponse, error) {
		calls++
		return fleet.PairResponse{InstanceName: "i", Version: "v", HostKeyFP: "fp"}, nil
	})
	secret, _, err := fleet.NewPairing(context.Background(), repo, time.Now(), "default")
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := postPair(t, srv, secret); st != 200 || calls != 1 {
		t.Fatalf("first: status %d calls %d", st, calls)
	}
	// the pairing is consumed: the socket is closed again
	if st, code := postPair(t, srv, secret); st != 404 || code != "fleet_not_open" {
		t.Fatalf("second: %d %s", st, code)
	}
	// another pairing open, wrong secret
	if _, _, err := fleet.NewPairing(context.Background(), repo, time.Now(), "default"); err != nil {
		t.Fatal(err)
	}
	if st, code := postPair(t, srv, secret); st != 401 || code != "fleet_pairing_invalid" {
		t.Fatalf("wrong secret: %d %s", st, code)
	}
}

func TestSocketNotOpen(t *testing.T) {
	_, srv := newSocket(t, testKey(t), &stubMember{}, nil)
	res, err := srv.Client().Get(srv.URL + "/api/fleet/connect")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestSocketPeerChannelOnly(t *testing.T) {
	peer := testKey(t)
	m := &stubMember{peerKey: peer.PublicKey(), handled: make(chan struct{})}
	host := testKey(t)
	repo, srv2 := newSocket(t, host, m, nil)
	if err := repo.SetRole(context.Background(), "managed"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := transport.Dial(ctx, "wss"+strings.TrimPrefix(srv2.URL, "https")+"/api/fleet/connect", peer, ssh.FingerprintSHA256(host.PublicKey()), srv2.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if c, err := conn.Open(ctx, transport.ChanHTTP); err == nil {
		_ = c.Close()
		t.Fatal("ChanHTTP must be rejected")
	}
	c, err := conn.Open(ctx, transport.ChanPeer)
	if err != nil {
		t.Fatalf("ChanPeer: %v", err)
	}
	_ = c.Close()
	select {
	case <-m.handled:
	case <-ctx.Done():
		t.Fatal("peer channel not handled")
	}
}

// A successful pairing clears the failure bucket of the controller key, so the controller connects at once even after
// its key was refused (not yet paired) up to the limit.
func TestPairClearsKeyBucket(t *testing.T) {
	ctrl, host := testKey(t), testKey(t)
	m := &stubMember{peerKey: ctrl.PublicKey(), handled: make(chan struct{})}
	m.refuse.Store(true)
	var repo *fleetstore.Repo
	repo, srv := newSocket(t, host, m, func(ctx context.Context, req fleet.PairRequest) (fleet.PairResponse, error) {
		m.refuse.Store(false)
		return fleet.PairResponse{InstanceName: "i", Version: "v", HostKeyFP: "fp"}, repo.SetRole(ctx, "managed")
	})
	secret, _, err := fleet.NewPairing(context.Background(), repo, time.Now(), "default")
	if err != nil {
		t.Fatal(err)
	}
	url := "wss" + strings.TrimPrefix(srv.URL, "https") + "/api/fleet/connect"
	fp := ssh.FingerprintSHA256(host.PublicKey())
	dial := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := transport.Dial(ctx, url, ctrl, fp, srv.Client())
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	for i := 0; i < 11; i++ {
		_ = dial()
	}
	if err := dial(); !errors.Is(err, transport.ErrRefused) {
		t.Fatalf("key not limited before pairing: %v", err)
	}
	ck := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ctrl.PublicKey())))
	body, _ := json.Marshal(map[string]string{"secret": secret, "controller_name": "c", "controller_key": ck})
	res, err := srv.Client().Post(srv.URL+"/api/fleet/pair", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("pair status %d", res.StatusCode)
	}
	if err := dial(); err != nil {
		t.Fatalf("connect after pairing: %v", err)
	}
}
