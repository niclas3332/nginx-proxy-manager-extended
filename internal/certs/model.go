// Package certs holds certificates, DNS credentials and ACME accounts: model, validation, storage and files.
package certs

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const (
	SourceACME   = "acme"
	SourceCustom = "custom"

	ChallengeHTTP = "http"
	ChallengeDNS  = "dns"

	StatusPending = "pending"
	StatusValid   = "valid"
	StatusFailed  = "failed"
)

// KeyTypes lists the accepted key types. The default is ec256.
var KeyTypes = []string{"ec256", "ec384", "rsa2048", "rsa4096"}

// ErrInUse says a certificate or DNS credential is still referenced. It also matches hosts.ErrConflict.
var ErrInUse = fmt.Errorf("in use: %w", hosts.ErrConflict)

var errNoCertificate = errors.New("no certificate found")

// Certificate is an ACME or custom certificate. KeyPEM lives in memory only; the database holds it sealed.
type Certificate struct {
	ID, Name, Source                  string
	Domains                           []string
	Challenge, DNSCredentialID, Email string
	Staging                           bool
	KeyType                           string
	Status                            string
	CertPEM, KeyPEM                   string
	NotBefore, NotAfter               time.Time
	LastError                         string
	Failures                          int
	NextAttemptAt                     time.Time
	CreatedAt, UpdatedAt              time.Time
}

// Ready reports whether the certificate has a PEM chain that nginx can serve.
func (c Certificate) Ready() bool { return c.CertPEM != "" }

// Due reports whether an ACME certificate needs issuing or renewal now: it has no PEM, an order was
// requested (status pending, e.g. changed domains or a manual renew), the last attempt failed, or the
// renewal window is reached. The window starts when a third of the lifetime is left.
func (c Certificate) Due(now time.Time) bool {
	if c.Source != SourceACME || now.Before(c.NextAttemptAt) {
		return false
	}
	if c.CertPEM == "" || c.Status != StatusValid {
		return true
	}
	return !now.Before(c.NotAfter.Add(-c.NotAfter.Sub(c.NotBefore) / 3))
}

// DNSCredential holds the environment values of one lego DNS provider. Values is sealed in the database.
type DNSCredential struct {
	ID, Name, Provider   string
	Values               map[string]string
	Check                CredentialCheck // result of the last test; the repo writes it only through SetCredentialCheck
	CreatedAt, UpdatedAt time.Time
}

// Check states of a DNS credential.
const (
	CheckOK       = "ok"
	CheckInvalid  = "invalid"
	CheckUntested = "untested"
)

// CredentialCheck is the result of the last real test of a DNS credential: a TXT record created and removed with the
// provider (manual test, background test, or an order of a certificate that uses it). Error is scrubbed of the values.
type CredentialCheck struct {
	State     string // ok, invalid or untested
	CheckedAt time.Time
	Error     string
	Domain    string
}

// Account is an ACME account at one CA. KeyPEM is sealed in the database.
type Account struct {
	ID, CAURL, Email string
	KeyPEM           string
	Registration     json.RawMessage
}
