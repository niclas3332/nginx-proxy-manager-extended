package fleet

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
)

const (
	connTextPrefix = "npme-fleet:v1:"
	pairingKey     = "fleet.pairing"
	pairingTTL     = time.Hour
)

var pairingMu sync.Mutex // makes consume single use within the process

var (
	ErrConnTextInvalid = errors.New("invalid fleet connection text")
	ErrPairingInvalid  = errors.New("pairing secret invalid or expired")
)

// ConnText is what an admin copies from the managed instance to the controller.
type ConnText struct {
	URL       string
	HostKeyFP string
	Secret    string
}

type connWire struct {
	URL       string `json:"url"`
	HostKeyFP string `json:"host_key_fp"`
	Secret    string `json:"secret"`
}

// Encode returns the text form.
func (c ConnText) Encode() string {
	b, _ := json.Marshal(connWire{c.URL, c.HostKeyFP, c.Secret})
	return connTextPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// ParseConnText parses the text form.
func ParseConnText(s string) (ConnText, error) {
	s = strings.TrimSpace(s)
	rest, ok := strings.CutPrefix(s, connTextPrefix)
	if !ok {
		return ConnText{}, ErrConnTextInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return ConnText{}, ErrConnTextInvalid
	}
	var w connWire
	if err := json.Unmarshal(raw, &w); err != nil {
		return ConnText{}, ErrConnTextInvalid
	}
	if !strings.HasPrefix(w.URL, "https://") || len(w.URL) == len("https://") || w.HostKeyFP == "" || w.Secret == "" {
		return ConnText{}, ErrConnTextInvalid
	}
	return ConnText{URL: w.URL, HostKeyFP: w.HostKeyFP, Secret: w.Secret}, nil
}

// Pairing is the one open pairing secret (stored as SHA-256 hex).
type Pairing struct {
	SecretHash string    `json:"secret_hash"`
	ExpiresAt  time.Time `json:"expires_at"`
	Preset     string    `json:"preset"`
}

func hashSecret(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

// NewPairing creates a pairing secret valid for one hour and replaces an open one.
func NewPairing(ctx context.Context, repo *fleetstore.Repo, now time.Time, preset string) (string, Pairing, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", Pairing{}, err
	}
	secret := base64.RawURLEncoding.EncodeToString(b)
	p := Pairing{SecretHash: hashSecret(secret), ExpiresAt: now.Add(pairingTTL).UTC(), Preset: preset}
	if err := repo.PutJSON(ctx, pairingKey, p); err != nil {
		return "", Pairing{}, err
	}
	return secret, p, nil
}

// ConsumePairing checks secret against the open pairing and deletes it on success.
func ConsumePairing(ctx context.Context, repo *fleetstore.Repo, now time.Time, secret string) (Pairing, error) {
	pairingMu.Lock()
	defer pairingMu.Unlock()
	var p Pairing
	ok, err := repo.GetJSON(ctx, pairingKey, &p)
	if err != nil || !ok {
		return Pairing{}, ErrPairingInvalid
	}
	if subtle.ConstantTimeCompare([]byte(hashSecret(secret)), []byte(p.SecretHash)) != 1 || !now.Before(p.ExpiresAt) {
		return Pairing{}, ErrPairingInvalid
	}
	if err := repo.DeleteKey(ctx, pairingKey); err != nil {
		return Pairing{}, err
	}
	return p, nil
}

type pairingCtxKey struct{}

func withPairing(ctx context.Context, p Pairing) context.Context {
	return context.WithValue(ctx, pairingCtxKey{}, p)
}

// PairingFrom returns the pairing the fleet socket consumed before it called SocketOptions.Pair.
func PairingFrom(ctx context.Context) (Pairing, bool) {
	p, ok := ctx.Value(pairingCtxKey{}).(Pairing)
	return p, ok
}

// PairingContext consumes the pairing secret and returns a context carrying it, as the socket does before
// it calls Pair. For tests of code that needs a paired instance.
func PairingContext(ctx context.Context, repo *fleetstore.Repo, now time.Time, secret string) (context.Context, error) {
	p, err := ConsumePairing(ctx, repo, now, secret)
	if err != nil {
		return ctx, err
	}
	return withPairing(ctx, p), nil
}
