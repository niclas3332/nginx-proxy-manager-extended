package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/mail"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs/dnscatalog"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const (
	maxDomains     = 100
	maxDomainLen   = 253
	maxNameRunes   = 100
	maxEmailLen    = 254
	maxValueLen    = 16 << 10
	maxCustomBytes = 64 << 10
)

// Same allow-list as hosts: applied after IDNA conversion to lowercase ASCII.
var domainRe = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$`)

func invalid(field, reason string) error { return &hosts.ValidationError{Field: field, Reason: reason} }

func validName(name string) error {
	n := utf8.RuneCountInString(name)
	if strings.TrimSpace(name) == "" || n < 1 || n > maxNameRunes || !utf8.ValidString(name) {
		return invalid("name", "must be 1 to 100 characters")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return invalid("name", "must not contain control characters")
		}
	}
	return nil
}

// Validate trims and normalizes the certificate (domains to lowercase punycode, sorted, deduplicated) and checks it.
func (c *Certificate) Validate() error {
	c.Name = strings.TrimSpace(c.Name)
	if err := validName(c.Name); err != nil {
		return err
	}
	if len(c.Domains) < 1 || len(c.Domains) > maxDomains {
		return invalid("domains", "must contain 1 to 100 domains")
	}
	out := make([]string, 0, len(c.Domains))
	wildcard := false
	for i, d := range c.Domains {
		field := "domains[" + strconv.Itoa(i) + "]"
		n, err := hosts.NormalizeDomain(field, d)
		if err != nil {
			return err
		}
		if len(n) > maxDomainLen || !domainRe.MatchString(n) {
			return invalid(field, "not a valid domain name")
		}
		wildcard = wildcard || strings.HasPrefix(n, "*.")
		out = append(out, n)
	}
	slices.Sort(out)
	c.Domains = slices.Compact(out)

	if !slices.Contains(KeyTypes, c.KeyType) {
		return invalid("key_type", "must be ec256, ec384, rsa2048 or rsa4096")
	}
	switch c.Source {
	case SourceCustom:
		return nil
	case SourceACME:
	default:
		return invalid("source", "must be acme or custom")
	}
	switch c.Challenge {
	case ChallengeHTTP:
		if wildcard {
			return invalid("challenge", "wildcard domains need the dns challenge")
		}
	case ChallengeDNS:
		if c.DNSCredentialID == "" {
			return invalid("dns_credential_id", "required for the dns challenge")
		}
	default:
		return invalid("challenge", "must be http or dns")
	}
	if c.Email != "" {
		a, err := mail.ParseAddress(c.Email)
		if err != nil || a.Address != c.Email || len(c.Email) > maxEmailLen {
			return invalid("email", "not a valid email address")
		}
	}
	return nil
}

// Validate checks the credential: known provider, known fields, at least one credential key, sane values.
func (d *DNSCredential) Validate() error {
	d.Name = strings.TrimSpace(d.Name)
	if err := validName(d.Name); err != nil {
		return err
	}
	p, ok := dnscatalog.Get(d.Provider)
	if !ok {
		return invalid("provider", "unknown DNS provider")
	}
	hasCred := false
	for k, v := range d.Values {
		field := "values." + k
		if !p.HasField(k) {
			return invalid(field, "not a field of this provider")
		}
		if len(v) > maxValueLen {
			return invalid(field, "must be at most 16 KiB")
		}
		if strings.ContainsRune(v, 0) {
			return invalid(field, "must not contain NUL bytes")
		}
		if slices.ContainsFunc(p.Credentials, func(f dnscatalog.Field) bool { return f.Name == k }) {
			hasCred = true
		}
	}
	if !hasCred {
		return invalid("values", "at least one credential value is required")
	}
	return nil
}

// ParseCustom reads an uploaded certificate chain and private key. It returns a custom, valid certificate
// with domains taken from the leaf SANs and the PEM re-encoded (certificates plus a PKCS8 key).
// The caller sets Name and runs Validate.
func ParseCustom(certPEM, keyPEM string) (Certificate, error) {
	if len(certPEM) > maxCustomBytes || len(keyPEM) > maxCustomBytes {
		return Certificate{}, invalid("certificate", "must be at most 64 KiB")
	}
	var (
		chain []byte
		leaf  *x509.Certificate
	)
	for rest := []byte(certPEM); ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		crt, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return Certificate{}, invalid("certificate", "not a valid certificate")
		}
		if leaf == nil {
			leaf = crt
		}
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.Bytes})...)
	}
	if leaf == nil {
		return Certificate{}, invalid("certificate", errNoCertificate.Error())
	}

	kb, _ := pem.Decode([]byte(keyPEM))
	if kb == nil {
		return Certificate{}, invalid("private_key", "no PEM private key found")
	}
	key, err := parsePrivateKey(kb.Bytes)
	if err != nil {
		return Certificate{}, invalid("private_key", "not a valid private key")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return Certificate{}, invalid("private_key", "not a valid private key")
	}
	keyOut := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if _, err := tls.X509KeyPair(chain, keyOut); err != nil {
		return Certificate{}, invalid("private_key", "does not match the certificate")
	}

	return Certificate{
		Source: SourceCustom, Domains: slices.Clone(leaf.DNSNames), KeyType: keyType(key),
		Status: StatusValid, CertPEM: string(chain), KeyPEM: string(keyOut),
		NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(),
	}, nil
}

func parsePrivateKey(der []byte) (any, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	return x509.ParseECPrivateKey(der)
}

// keyType maps a key to one of KeyTypes; other key types fall back to ec256 (the field is informational for custom certificates).
func keyType(key any) string {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() >= 4096 {
			return "rsa4096"
		}
		return "rsa2048"
	case *ecdsa.PrivateKey:
		if k.Curve == elliptic.P384() {
			return "ec384"
		}
	}
	return "ec256"
}
