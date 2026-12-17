package sites

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

const (
	// UploadURLTTL is how long a one-time upload URL stays valid (Ruling 14).
	UploadURLTTL = 15 * time.Minute
	// maxUploadURLs is the number of upload URLs that may be outstanding at the same time.
	maxUploadURLs = 100
	// uploadSecretLen is the length of a secret: 32 random bytes in base64url without padding.
	uploadSecretLen = 43
)

// UploadGrant is what a one-time upload URL allows: one upload into SiteID or AppID (exactly one is set) as Principal.
type UploadGrant struct {
	SiteID    string
	AppID     string
	Principal authz.Principal
	Activate  bool
	Label     string
	ExpiresAt time.Time
}

// UploadURLs holds the outstanding one-time upload URLs in memory (lost on restart). Only the SHA-256 of a secret
// is kept, so the lookup by hash reveals nothing about the secret through timing. Secrets are never logged.
type UploadURLs struct {
	mu     sync.Mutex
	grants map[[sha256.Size]byte]UploadGrant
	now    func() time.Time
}

func NewUploadURLs(now func() time.Time) *UploadURLs {
	if now == nil {
		now = time.Now
	}
	return &UploadURLs{grants: map[[sha256.Size]byte]UploadGrant{}, now: now}
}

// Create stores g and returns its secret. ExpiresAt is set to now + UploadURLTTL when it is zero or later.
// Beyond maxUploadURLs outstanding URLs it gives ErrRateLimited.
func (u *UploadURLs) Create(g UploadGrant) (string, error) {
	if (g.SiteID == "") == (g.AppID == "") {
		return "", errors.New("sites: an upload grant needs exactly one of SiteID and AppID")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(raw)
	u.mu.Lock()
	defer u.mu.Unlock()
	now := u.now()
	if limit := now.Add(UploadURLTTL); g.ExpiresAt.IsZero() || g.ExpiresAt.After(limit) {
		g.ExpiresAt = limit
	}
	if len(u.grants) >= maxUploadURLs {
		u.sweep(now)
		if len(u.grants) >= maxUploadURLs {
			return "", ErrRateLimited
		}
	}
	u.grants[sha256.Sum256([]byte(secret))] = g
	return secret, nil
}

// Peek returns the grant of secret without using it up (dry runs). ErrUploadURLInvalid when it is unknown, used or
// expired.
func (u *UploadURLs) Peek(secret string) (UploadGrant, error) {
	return u.lookup(secret, false)
}

// Take returns the grant of secret and removes it (single use). ErrUploadURLInvalid when it is unknown, used or
// expired.
func (u *UploadURLs) Take(secret string) (UploadGrant, error) {
	return u.lookup(secret, true)
}

func (u *UploadURLs) lookup(secret string, take bool) (UploadGrant, error) {
	if len(secret) != uploadSecretLen {
		return UploadGrant{}, ErrUploadURLInvalid
	}
	key := sha256.Sum256([]byte(secret))
	u.mu.Lock()
	defer u.mu.Unlock()
	g, ok := u.grants[key]
	if !ok {
		return UploadGrant{}, ErrUploadURLInvalid
	}
	if !u.now().Before(g.ExpiresAt) {
		delete(u.grants, key)
		return UploadGrant{}, ErrUploadURLInvalid
	}
	if take {
		delete(u.grants, key)
	}
	return g, nil
}

// Sweep drops expired URLs. Service.Run calls it every minute.
func (u *UploadURLs) Sweep() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.sweep(u.now())
}

func (u *UploadURLs) sweep(now time.Time) {
	for k, g := range u.grants {
		if !now.Before(g.ExpiresAt) {
			delete(u.grants, k)
		}
	}
}

// Uploads returns the one-time upload URLs of the service.
func (s *Service) Uploads() *UploadURLs { return s.uploads }
