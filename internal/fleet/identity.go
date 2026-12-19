// Package fleet lets npme instances manage each other.
package fleet

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	identityKey = "fleet.identity"
	identityAAD = "fleet_identity"
)

// LoadIdentity returns the instance's Ed25519 SSH identity. It is created once and
// stored sealed (PKCS#8) in kv fleet.identity.
func LoadIdentity(ctx context.Context, s *store.Store, box *secretbox.Box) (ssh.Signer, error) {
	sealed, ok, err := s.KVGet(ctx, identityKey)
	if err != nil {
		return nil, err
	}
	var priv ed25519.PrivateKey
	if ok {
		der, err := box.Open(sealed, identityAAD)
		if err != nil {
			return nil, fmt.Errorf("open fleet identity: %w", err)
		}
		k, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, fmt.Errorf("parse fleet identity: %w", err)
		}
		var isEd bool
		if priv, isEd = k.(ed25519.PrivateKey); !isEd {
			return nil, fmt.Errorf("fleet identity is not an ed25519 key")
		}
	} else {
		_, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, err
		}
		sealed, err := box.Seal(der, identityAAD)
		if err != nil {
			return nil, err
		}
		if err := s.KVSet(ctx, identityKey, sealed); err != nil {
			return nil, err
		}
	}
	return ssh.NewSignerFromKey(priv)
}

// Fingerprint is the SHA256 fingerprint of an SSH public key.
func Fingerprint(pk ssh.PublicKey) string { return ssh.FingerprintSHA256(pk) }
