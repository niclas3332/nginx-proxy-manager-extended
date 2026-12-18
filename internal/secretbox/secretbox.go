// Package secretbox encrypts stored secrets with a key derived from the master key.
package secretbox

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	minMasterKeyLen = 32
	hkdfInfo        = "npme master key v1"
	sealedPrefix    = "v1."
	checkPlaintext  = "npme-key-check"

	// CheckKey is the kv key of the master key check value that VerifyOrInit stores at the first start.
	CheckKey = "secretbox.check"
)

var (
	ErrMasterKeyMissing  = errors.New(`NPME_MASTER_KEY is not set. Use any random text of at least 32 characters (for example from a password generator, or run "npme genkey"). Keep it safe: without it, stored passwords and API keys cannot be decrypted.`)
	ErrMasterKeyInvalid  = errors.New(`master key is too short: it must have at least 32 characters (use any random text, or run "npme genkey")`)
	ErrMasterKeyMismatch = errors.New("master key does not match this database")
)

// LoadMasterSecret returns the configured master key text (trimmed).
// MasterKey wins over MasterKeyFile.
func LoadMasterSecret(cfg config.Config) (string, error) {
	secret := strings.TrimSpace(cfg.MasterKey)
	if secret == "" && cfg.MasterKeyFile != "" {
		data, err := os.ReadFile(cfg.MasterKeyFile)
		if err != nil {
			return "", fmt.Errorf("read master key file: %w", err)
		}
		secret = strings.TrimSpace(string(data))
	}
	if secret == "" {
		return "", ErrMasterKeyMissing
	}
	if len(secret) < minMasterKeyLen {
		return "", ErrMasterKeyInvalid
	}
	return secret, nil
}

// KeyFromSecret derives the 32-byte AES key from the master key text.
func KeyFromSecret(secret string) ([]byte, error) {
	return hkdf.Key(sha256.New, []byte(secret), nil, hkdfInfo, 32)
}

// LoadMasterKey returns the 32-byte AES key derived from the configured master key.
func LoadMasterKey(cfg config.Config) ([]byte, error) {
	secret, err := LoadMasterSecret(cfg)
	if err != nil {
		return nil, err
	}
	return KeyFromSecret(secret)
}

// Box encrypts and decrypts secrets with AES-256-GCM.
type Box struct {
	aead cipher.AEAD
}

// New creates a Box from a 32-byte key.
func New(key []byte) (*Box, error) {
	if len(key) != 32 {
		return nil, errors.New("secretbox: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// Seal returns v1.<base64url(nonce|ciphertext)>. aad binds the secret to its location.
func (b *Box) Seal(plaintext []byte, aad string) (string, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := b.aead.Seal(nonce, nonce, plaintext, []byte(aad))
	return sealedPrefix + base64.RawURLEncoding.EncodeToString(out), nil
}

// Open decrypts a value produced by Seal with the same aad.
func (b *Box) Open(sealed string, aad string) ([]byte, error) {
	enc, ok := strings.CutPrefix(sealed, sealedPrefix)
	if !ok {
		return nil, errors.New("secretbox: unknown format")
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return nil, fmt.Errorf("secretbox: decode: %w", err)
	}
	ns := b.aead.NonceSize()
	if len(raw) < ns {
		return nil, errors.New("secretbox: value too short")
	}
	plain, err := b.aead.Open(nil, raw[:ns], raw[ns:], []byte(aad))
	if err != nil {
		return nil, errors.New("secretbox: decryption failed")
	}
	return plain, nil
}

// VerifyOrInit stores a check value on first use and verifies it afterwards.
func VerifyOrInit(ctx context.Context, s *store.Store, b *Box) error {
	val, found, err := s.KVGet(ctx, CheckKey)
	if err != nil {
		return err
	}
	if !found {
		sealed, err := b.Seal([]byte(checkPlaintext), CheckKey)
		if err != nil {
			return err
		}
		return s.KVSet(ctx, CheckKey, sealed)
	}
	if _, err := b.Open(val, CheckKey); err != nil {
		return ErrMasterKeyMismatch
	}
	return nil
}
