package secretbox_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

const keyA = "0123456789abcdef0123456789abcdef"
const keyB = "fedcba9876543210fedcba9876543210"

func newBox(t *testing.T, secret string) *secretbox.Box {
	t.Helper()
	key, err := secretbox.LoadMasterKey(config.Config{MasterKey: secret})
	if err != nil {
		t.Fatal(err)
	}
	b, err := secretbox.New(key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealOpenRoundtrip(t *testing.T) {
	b := newBox(t, keyA)
	sealed, err := b.Seal([]byte("hello"), "users.totp_secret:1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sealed, "v1.") {
		t.Fatalf("missing v1 prefix: %q", sealed)
	}
	got, err := b.Open(sealed, "users.totp_secret:1")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" {
		t.Fatalf("got %q", got)
	}
}

func TestOpenTamperedFails(t *testing.T) {
	b := newBox(t, keyA)
	sealed, err := b.Seal([]byte("hello"), "aad")
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(sealed)
	i := len(raw) - 2
	if raw[i] == 'A' {
		raw[i] = 'B'
	} else {
		raw[i] = 'A'
	}
	if _, err := b.Open(string(raw), "aad"); err == nil {
		t.Fatal("expected error for tampered input")
	}
}

func TestOpenWrongAADFails(t *testing.T) {
	b := newBox(t, keyA)
	sealed, err := b.Seal([]byte("hello"), "users.totp_secret:1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(sealed, "users.totp_secret:2"); err == nil {
		t.Fatal("expected error for wrong aad")
	}
}

func TestLoadMasterKey(t *testing.T) {
	_, err := secretbox.LoadMasterKey(config.Config{})
	if !errors.Is(err, secretbox.ErrMasterKeyMissing) {
		t.Fatalf("got %v", err)
	}
	want := `NPME_MASTER_KEY is not set. Use any random text of at least 32 characters (for example from a password generator, or run "npme genkey"). Keep it safe: without it, stored passwords and API keys cannot be decrypted.`
	if secretbox.ErrMasterKeyMissing.Error() != want {
		t.Fatalf("message: %q", secretbox.ErrMasterKeyMissing.Error())
	}

	_, err = secretbox.LoadMasterKey(config.Config{MasterKey: keyA[:31]})
	if !errors.Is(err, secretbox.ErrMasterKeyInvalid) || !strings.Contains(err.Error(), "at least 32 characters") || !strings.Contains(err.Error(), "npme genkey") {
		t.Fatalf("got %v", err)
	}

	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(keyA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fromFile, err := secretbox.LoadMasterKey(config.Config{MasterKeyFile: path})
	if err != nil {
		t.Fatal(err)
	}
	fromEnv, err := secretbox.LoadMasterKey(config.Config{MasterKey: keyA})
	if err != nil {
		t.Fatal(err)
	}
	if len(fromEnv) != 32 || string(fromFile) != string(fromEnv) {
		t.Fatal("derived keys differ or wrong length")
	}
}

func TestVerifyOrInitDetectsWrongKey(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		a, b := newBox(t, keyA), newBox(t, keyB)
		if err := secretbox.VerifyOrInit(ctx, s, a); err != nil {
			t.Fatal(err)
		}
		if err := secretbox.VerifyOrInit(ctx, s, a); err != nil {
			t.Fatal(err)
		}
		err := secretbox.VerifyOrInit(ctx, s, b)
		if !errors.Is(err, secretbox.ErrMasterKeyMismatch) {
			t.Fatalf("got %v", err)
		}
		if secretbox.ErrMasterKeyMismatch.Error() != "master key does not match this database" {
			t.Fatalf("message: %q", secretbox.ErrMasterKeyMismatch.Error())
		}
	})
}
