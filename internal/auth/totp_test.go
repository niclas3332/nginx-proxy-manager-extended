package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func newTOTPFixture(t *testing.T, s *store.Store) (*TOTP, *fakeClock, string) {
	t.Helper()
	user, err := NewUsers(s).Create(context.Background(), "admin", testPassword)
	if err != nil {
		t.Fatal(err)
	}
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	clock := newClock()
	return NewTOTP(s, box, clock.Now), clock, user.ID
}

func TestTOTPEnrollAndVerify(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		tp, clock, uid := newTOTPFixture(t, s)
		secret, url, err := tp.BeginEnroll(ctx, uid, "admin")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(url, "otpauth://totp/npme:") {
			t.Fatalf("url = %q", url)
		}
		code, err := totp.GenerateCode(secret, clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := tp.ConfirmEnroll(ctx, uid, code); err != nil {
			t.Fatalf("ConfirmEnroll: %v", err)
		}
		next, err := totp.GenerateCode(secret, clock.Now().Add(30*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if err := tp.Verify(ctx, uid, next); err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if err := tp.Verify(ctx, uid, "000000"); !errors.Is(err, ErrTOTPInvalid) {
			t.Fatalf("err = %v, want ErrTOTPInvalid", err)
		}
	})
}

func TestTOTPReplayRejected(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		tp, clock, uid := newTOTPFixture(t, s)
		secret, _, err := tp.BeginEnroll(ctx, uid, "admin")
		if err != nil {
			t.Fatal(err)
		}
		code, _ := totp.GenerateCode(secret, clock.Now())
		if err := tp.ConfirmEnroll(ctx, uid, code); err != nil {
			t.Fatal(err)
		}
		clock.Add(60 * time.Second)
		code, _ = totp.GenerateCode(secret, clock.Now())
		if err := tp.Verify(ctx, uid, code); err != nil {
			t.Fatalf("first Verify: %v", err)
		}
		if err := tp.Verify(ctx, uid, code); !errors.Is(err, ErrTOTPReplay) {
			t.Fatalf("second Verify err = %v, want ErrTOTPReplay", err)
		}
	})
}

func TestTOTPSecretEncrypted(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		tp, _, uid := newTOTPFixture(t, s)
		secret, _, err := tp.BeginEnroll(ctx, uid, "admin")
		if err != nil {
			t.Fatal(err)
		}
		var enc string
		var enabled int
		if err := s.DB.QueryRowContext(ctx, s.Rebind("SELECT totp_secret_enc, totp_enabled FROM users WHERE id = ?"), uid).Scan(&enc, &enabled); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(enc, "v1.") || strings.Contains(enc, secret) {
			t.Fatalf("totp_secret_enc not encrypted: %q", enc)
		}
		if enabled != 0 {
			t.Fatal("totp_enabled must stay 0 until ConfirmEnroll")
		}
	})
}

func TestTOTPBeginEnrollWhenEnabledFails(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		tp, clock, uid := newTOTPFixture(t, s)
		secret, _, err := tp.BeginEnroll(ctx, uid, "admin")
		if err != nil {
			t.Fatal(err)
		}
		code, _ := totp.GenerateCode(secret, clock.Now())
		if err := tp.ConfirmEnroll(ctx, uid, code); err != nil {
			t.Fatal(err)
		}
		if _, _, err := tp.BeginEnroll(ctx, uid, "admin"); !errors.Is(err, ErrTOTPAlreadyEnabled) {
			t.Fatalf("err = %v, want ErrTOTPAlreadyEnabled", err)
		}
		clock.Add(60 * time.Second)
		code, _ = totp.GenerateCode(secret, clock.Now())
		if err := tp.Verify(ctx, uid, code); err != nil {
			t.Fatalf("Verify with original secret: %v", err)
		}
	})
}
