package fleet_test

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

func open(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(context.Background(), config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestConnTextRoundTrip(t *testing.T) {
	c := fleet.ConnText{URL: "https://a.example", HostKeyFP: "SHA256:abc", Secret: "s3cret"}
	got, err := fleet.ParseConnText("  " + c.Encode() + "\n")
	if err != nil || got != c {
		t.Fatalf("got %+v err %v", got, err)
	}
}

func TestParseConnTextRejects(t *testing.T) {
	ok := fleet.ConnText{URL: "https://a.example", HostKeyFP: "fp", Secret: "s"}
	cases := map[string]string{
		"prefix":   "npme-fleet:v2:" + ok.Encode()[len("npme-fleet:v1:"):],
		"http":     fleet.ConnText{URL: "http://a.example", HostKeyFP: "fp", Secret: "s"}.Encode(),
		"nosecret": fleet.ConnText{URL: "https://a.example", HostKeyFP: "fp"}.Encode(),
		"base64":   "npme-fleet:v1:!!!not base64",
		"json":     "npme-fleet:v1:bm90LWpzb24",
	}
	for n, in := range cases {
		if _, err := fleet.ParseConnText(in); !errors.Is(err, fleet.ErrConnTextInvalid) {
			t.Errorf("%s: err = %v", n, err)
		}
	}
}

func TestPairingSingleUse(t *testing.T) {
	ctx := context.Background()
	repo := fleetstore.NewRepo(open(t), nil)
	now := time.Now()
	secret, _, err := fleet.NewPairing(ctx, repo, now, "default")
	if err != nil {
		t.Fatal(err)
	}
	p, err := fleet.ConsumePairing(ctx, repo, now, secret)
	if err != nil || p.Preset != "default" {
		t.Fatalf("consume: %+v %v", p, err)
	}
	if _, err := fleet.ConsumePairing(ctx, repo, now, secret); !errors.Is(err, fleet.ErrPairingInvalid) {
		t.Fatalf("second: %v", err)
	}
}

func TestPairingReplacedAndWrong(t *testing.T) {
	ctx := context.Background()
	repo := fleetstore.NewRepo(open(t), nil)
	now := time.Now()
	old, _, _ := fleet.NewPairing(ctx, repo, now, "")
	cur, _, _ := fleet.NewPairing(ctx, repo, now, "")
	if _, err := fleet.ConsumePairing(ctx, repo, now, old); !errors.Is(err, fleet.ErrPairingInvalid) {
		t.Fatalf("old: %v", err)
	}
	if _, err := fleet.ConsumePairing(ctx, repo, now, cur); err != nil {
		t.Fatalf("current kept? %v", err)
	}
}

func TestPairingExpired(t *testing.T) {
	ctx := context.Background()
	repo := fleetstore.NewRepo(open(t), nil)
	now := time.Now()
	secret, _, _ := fleet.NewPairing(ctx, repo, now, "")
	if _, err := fleet.ConsumePairing(ctx, repo, now.Add(61*time.Minute), secret); !errors.Is(err, fleet.ErrPairingInvalid) {
		t.Fatalf("err = %v", err)
	}
}

func TestIdentityStable(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	key, _ := secretbox.KeyFromSecret("0123456789abcdef0123456789abcdef")
	box, err := secretbox.New(key)
	if err != nil {
		t.Fatal(err)
	}
	a, err := fleet.LoadIdentity(ctx, s, box)
	if err != nil {
		t.Fatal(err)
	}
	b, err := fleet.LoadIdentity(ctx, s, box)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.PublicKey().Marshal(), b.PublicKey().Marshal()) {
		t.Fatal("identity changed")
	}
	if fleet.Fingerprint(a.PublicKey()) == "" {
		t.Fatal("empty fingerprint")
	}
}
