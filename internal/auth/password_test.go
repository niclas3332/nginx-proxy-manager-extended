package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestHashVerify(t *testing.T) {
	ctx := context.Background()
	hash, err := HashPassword(ctx, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected hash format: %s", hash)
	}
	ok, err := VerifyPassword(ctx, "correct horse battery", hash)
	if err != nil || !ok {
		t.Fatalf("correct password: ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword(ctx, "wrong horse battery", hash)
	if err != nil || ok {
		t.Fatalf("wrong password: ok=%v err=%v", ok, err)
	}
}

func TestHashPasswordHonoursContext(t *testing.T) {
	ctx := context.Background()
	for range maxArgonRuns {
		if err := acquireArgon(ctx); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		for range maxArgonRuns {
			releaseArgon()
		}
	}()

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	start := time.Now()
	_, err := HashPassword(cancelled, "correct horse battery")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("HashPassword waited %v after the context ended", elapsed)
	}
}
