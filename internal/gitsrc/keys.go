package gitsrc

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Key is a generated ed25519 deploy key. Seed is the 32-byte private seed (sealed by the caller);
// Public is the authorized_keys line "ssh-ed25519 AAAA… <comment>".
type Key struct {
	Seed   []byte
	Public string
}

// GenerateKey creates a new ed25519 deploy key with the given comment (e.g. "npme-<target name>").
func GenerateKey(comment string) (Key, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Key{}, err
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return Key{}, err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))
	if comment = strings.TrimSpace(comment); comment != "" {
		line += " " + comment
	}
	return Key{Seed: priv.Seed(), Public: line}, nil
}

// Signer returns the SSH signer for a 32-byte ed25519 seed.
func Signer(seed []byte) (ssh.Signer, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("deploy key seed has the wrong length")
	}
	return ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
}

// KeyFingerprint returns the "SHA256:…" fingerprint of a public key line. It accepts the
// authorized_keys form ("ssh-ed25519 AAAA… comment") and the known_hosts form ("host ssh-ed25519 AAAA…").
func KeyFingerprint(public string) (string, error) {
	k, err := parseKeyLine(public)
	if err != nil {
		return "", err
	}
	return ssh.FingerprintSHA256(k), nil
}

// parseKeyLine finds the first "<key type> <base64>" pair in a line and parses it.
func parseKeyLine(line string) (ssh.PublicKey, error) {
	f := strings.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		raw, err := base64.StdEncoding.DecodeString(f[i+1])
		if err != nil {
			continue
		}
		k, err := ssh.ParsePublicKey(raw)
		if err != nil || k.Type() != f[i] {
			continue
		}
		return k, nil
	}
	return nil, errors.New("not a valid SSH public key line")
}
