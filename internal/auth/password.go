// Package auth implements passwords, users, sessions and TOTP.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemory  = 65536
	argonTime    = 3
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16

	minPasswordLen = 12

	// maxArgonRuns bounds parallel argon2 runs; each needs 64 MiB of memory.
	maxArgonRuns = 4
)

// ErrPasswordTooShort is returned for passwords with fewer than 12 characters.
var ErrPasswordTooShort = errors.New("password must be at least 12 characters")

var argonSlots = make(chan struct{}, maxArgonRuns)

// acquireArgon takes one argon2 slot. It waits while maxArgonRuns runs are active
// and returns ctx.Err() if the context ends first.
func acquireArgon(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case argonSlots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// releaseArgon gives back a slot taken by acquireArgon.
func releaseArgon() { <-argonSlots }

// argonKey runs argon2id in one slot. It returns ctx.Err() if no slot frees up before ctx ends.
func argonKey(ctx context.Context, pw, salt []byte, t, m uint32, p uint8, keyLen uint32) ([]byte, error) {
	if err := acquireArgon(ctx); err != nil {
		return nil, err
	}
	defer releaseArgon()
	return argon2.IDKey(pw, salt, t, m, p, keyLen), nil
}

func checkPassword(pw string) error {
	if utf8.RuneCountInString(pw) < minPasswordLen {
		return ErrPasswordTooShort
	}
	return nil
}

// HashPassword returns an argon2id hash in PHC string format.
// It returns ctx.Err() if the context ends while waiting for an argon2 slot.
func HashPassword(ctx context.Context, pw string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := argonKey(ctx, []byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version,
		argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword checks pw against an encoded hash in constant time.
// It returns ctx.Err() if the context ends while waiting for an argon2 slot.
func VerifyPassword(ctx context.Context, pw, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("invalid password hash format")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, errors.New("unsupported argon2 version")
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, errors.New("invalid argon2 parameters")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, errors.New("invalid argon2 salt")
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false, errors.New("invalid argon2 hash")
	}
	got, err := argonKey(ctx, []byte(pw), salt, t, m, p, uint32(len(want)))
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
