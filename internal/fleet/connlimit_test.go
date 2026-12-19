package fleet_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/transport"
)

// A stale member whose key is refused again and again from one address must not lock out the real key from the same
// address (NAT): connect failures count per address + key, and the address limit is loose.
func TestSocketConnectLimitPerKey(t *testing.T) {
	good, stale := testKey(t), testKey(t)
	m := &stubMember{peerKey: good.PublicKey(), handled: make(chan struct{})}
	host := testKey(t)
	repo, srv := newSocket(t, host, m, nil)
	if err := repo.SetRole(context.Background(), "managed"); err != nil {
		t.Fatal(err)
	}
	url := "wss" + strings.TrimPrefix(srv.URL, "https") + "/api/fleet/connect"
	fp := ssh.FingerprintSHA256(host.PublicKey())
	dial := func(key ssh.Signer) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := transport.Dial(ctx, url, key, fp, srv.Client())
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	for i := 0; i < 15; i++ {
		err := dial(stale)
		if err == nil {
			t.Fatal("stale key accepted")
		}
		if i >= 10 && !errors.Is(err, transport.ErrRefused) {
			t.Fatalf("attempt %d: %v, want a refusal", i, err)
		}
	}
	if err := dial(good); err != nil {
		t.Fatalf("the real key from the same address was locked out: %v", err)
	}
}
