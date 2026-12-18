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
	// maxUploadURLsPerPrincipal is the number of outstanding upload URLs one token or user may have.
	maxUploadURLsPerPrincipal = 20
	// uploadSecretLen is the length of a secret: 32 random bytes in base64url without padding.
	uploadSecretLen = 43
)

// UploadGrant is what a one-time upload URL allows: one upload into SiteID or AppID (exactly one is set) as Principal.
type UploadGrant struct {
	SiteID    string
	AppID     string
	Principal authz.Principal
	// SessionID is the session that created the URL (session principals); the URL dies with it.
	SessionID string
	// OAuth: created through an OAuth grant (MCP); the URL dies when OAuth is turned off.
	OAuth     bool
	Activate  bool
	Label     string
	ExpiresAt time.Time
}

func principalKey(p authz.Principal) string {
	return string(p.Kind) + "\x00" + p.UserID + "\x00" + p.TokenID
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
// Beyond maxUploadURLs outstanding URLs it gives ErrRateLimited, beyond maxUploadURLsPerPrincipal of the same
// principal ErrTooManyUploadURLs.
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
	u.sweep(now)
	if len(u.grants) >= maxUploadURLs {
		return "", ErrRateLimited
	}
	own, key := 0, principalKey(g.Principal)
	for _, x := range u.grants {
		if principalKey(x.Principal) == key {
			own++
		}
	}
	if own >= maxUploadURLsPerPrincipal {
		return "", ErrTooManyUploadURLs
	}
	u.grants[sha256.Sum256([]byte(secret))] = g
	return secret, nil
}

// Peek returns the grant of secret without using it up (dry runs). ErrUploadURLInvalid when it is unknown, used or
// expired.
func (u *UploadURLs) Peek(secret string) (UploadGrant, error) {
	return u.lookup(secret, false)
}

// Take returns the grant of secret and removes it (single use). ErrUploadURLInvalid when it is unknown, used,
// expired, or alive (nil = always) reports that its creator can no longer use it (session ended, token revoked,
// OAuth off); such a URL stays in place until it expires, it can never be used again.
func (u *UploadURLs) Take(secret string, alive func(UploadGrant) bool) (UploadGrant, error) {
	g, err := u.lookup(secret, false)
	if err != nil {
		return UploadGrant{}, err
	}
	if alive != nil && !alive(g) { // outside the lock: alive reads the database
		return UploadGrant{}, ErrUploadURLInvalid
	}
	return u.lookup(secret, true) // a concurrent Take may have used it meanwhile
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
