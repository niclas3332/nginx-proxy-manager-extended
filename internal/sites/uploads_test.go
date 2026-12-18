package sites

import (
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

func TestUploadURLs(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	u := NewUploadURLs(func() time.Time { return now })
	g := UploadGrant{SiteID: "site-a", Principal: authz.Principal{Kind: authz.PrincipalToken, TokenID: "t1"}, Activate: true, Label: "abc"}

	if _, err := u.Create(UploadGrant{SiteID: "s", AppID: "a"}); err == nil {
		t.Fatal("grant with both IDs accepted")
	}
	if _, err := u.Create(UploadGrant{}); err == nil {
		t.Fatal("grant without an ID accepted")
	}
	secret, err := u.Create(g)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := base64.RawURLEncoding.DecodeString(secret); len(secret) != 43 || err != nil || len(raw) != 32 {
		t.Fatalf("secret %q (%d characters): %v", secret, len(secret), err)
	}
	for range 2 {
		got, err := u.Peek(secret)
		if err != nil || got.SiteID != "site-a" || got.Label != "abc" || !got.ExpiresAt.Equal(now.Add(UploadURLTTL)) {
			t.Fatalf("peek: %+v %v", got, err)
		}
	}
	if _, err := u.Take(secret, nil); err != nil {
		t.Fatalf("take: %v", err)
	}
	if _, err := u.Take(secret, nil); !errors.Is(err, ErrUploadURLInvalid) {
		t.Fatalf("second take: %v", err)
	}
	if _, err := u.Peek("not-a-secret"); !errors.Is(err, ErrUploadURLInvalid) {
		t.Fatalf("unknown: %v", err)
	}

	old, err := u.Create(g)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(16 * time.Minute)
	if _, err := u.Peek(old); !errors.Is(err, ErrUploadURLInvalid) {
		t.Fatalf("expired peek: %v", err)
	}
	if _, err := u.Take(old, nil); !errors.Is(err, ErrUploadURLInvalid) {
		t.Fatalf("expired take: %v", err)
	}

	for i := range maxUploadURLsPerPrincipal {
		if _, err := u.Create(g); err != nil {
			t.Fatalf("create %d: %v", i+1, err)
		}
	}
	if _, err := u.Create(g); !errors.Is(err, ErrTooManyUploadURLs) {
		t.Fatalf("create %d of one principal: %v", maxUploadURLsPerPrincipal+1, err)
	}
	for i := maxUploadURLsPerPrincipal; i < maxUploadURLs; i++ {
		other := g
		other.Principal.TokenID = fmt.Sprintf("t%d", i)
		if _, err := u.Create(other); err != nil {
			t.Fatalf("create %d: %v", i+1, err)
		}
	}
	other := g
	other.Principal.TokenID = "t-last"
	if _, err := u.Create(other); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("create %d: %v", maxUploadURLs+1, err)
	}
	now = now.Add(16 * time.Minute)
	u.Sweep()
	if n := len(u.grants); n != 0 {
		t.Fatalf("after sweep: %d outstanding", n)
	}
	if _, err := u.Create(g); err != nil {
		t.Fatalf("create after sweep: %v", err)
	}
}
