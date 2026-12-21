package threats

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// Keyed address hashes (owner UX round 2026-12-21, items 27 and 29): a fleet view sends one random salt to every
// instance; each answers its addresses as HMAC-SHA256 under that salt, so the view counts an address seen on several
// instances once, and nobody without the salt can reverse a hash (an unsalted hash of an IPv4 address can be
// brute-forced). Used by the honeypot statistics and the Threats numbers.

// MinSalt and MaxSalt bound the salt of the address hashes (bytes).
const (
	MinSalt = 16
	MaxSalt = 64
)

// MaxHashes bounds the address hashes of one answer.
const MaxHashes = 10000

// addrHash is the hash of a stored address text: HMAC-SHA256 with salt, first 8 bytes, hex.
func addrHash(salt []byte, value string) string {
	m := hmac.New(sha256.New, salt)
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil)[:8])
}

// checkSalt accepts nil (no hashes) or a salt of MinSalt to MaxSalt bytes.
func checkSalt(salt []byte) error {
	if salt != nil && (len(salt) < MinSalt || len(salt) > MaxSalt) {
		return &hosts.ValidationError{Field: "salt", Reason: fmt.Sprintf("must be %d to %d bytes", MinSalt, MaxSalt)}
	}
	return nil
}
