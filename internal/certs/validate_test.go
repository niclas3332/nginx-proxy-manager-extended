package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

func selfSigned(t *testing.T, names ...string) (certPEM string, key *ecdsa.PrivateKey, notBefore, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notBefore = time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	notAfter = notBefore.Add(90 * 24 * time.Hour)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]},
		NotBefore: notBefore, NotAfter: notAfter, DNSNames: names}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), key, notBefore, notAfter
}

func TestParseCustom(t *testing.T) {
	certPEM, key, nb, na := selfSigned(t, "a.example.com", "b.example.com")
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	c, err := ParseCustom("# note\n"+certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Domains, []string{"a.example.com", "b.example.com"}) || c.Source != SourceCustom || c.Status != StatusValid {
		t.Fatalf("unexpected: %+v", c)
	}
	if !c.NotBefore.Equal(nb) || !c.NotAfter.Equal(na) {
		t.Fatalf("validity: %v %v", c.NotBefore, c.NotAfter)
	}
	if strings.Contains(c.CertPEM, "note") || !strings.HasPrefix(c.CertPEM, "-----BEGIN CERTIFICATE-----") ||
		!strings.HasPrefix(c.KeyPEM, "-----BEGIN PRIVATE KEY-----") {
		t.Fatalf("pem not re-encoded: %q %q", c.CertPEM, c.KeyPEM)
	}

	_, other, _, _ := selfSigned(t, "x.example.com")
	oder, _ := x509.MarshalPKCS8PrivateKey(other)
	otherPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: oder}))
	if _, err := ParseCustom(certPEM, otherPEM); err == nil {
		t.Error("mismatched key accepted")
	}
	if _, err := ParseCustom(certPEM+strings.Repeat("#", 65<<10), keyPEM); err == nil {
		t.Error("oversized input accepted")
	}
	if _, err := ParseCustom("not a pem", keyPEM); err == nil {
		t.Error("input without certificate accepted")
	}

	// openssl ecparam -genkey writes an EC PARAMETERS block before the key
	ecDER, _ := x509.MarshalECPrivateKey(key)
	ecPEM := "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n" +
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}))
	if _, err := ParseCustom(certPEM, ecPEM); err != nil {
		t.Errorf("EC key after EC PARAMETERS: %v", err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "r.example.com"},
		NotBefore: nb, NotAfter: na, DNSNames: []string{"r.example.com"}}
	rsaCert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCustom(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rsaCert})),
		string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}))); err == nil {
		t.Error("1024-bit RSA key accepted")
	}
}

func TestCertificateValidate(t *testing.T) {
	ok := func() Certificate {
		return Certificate{Name: "n", Source: SourceACME, Domains: []string{"example.com"}, Challenge: ChallengeHTTP, KeyType: "ec256"}
	}
	many := make([]string, 101)
	for i := range many {
		many[i] = "h" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".example.com"
	}
	tests := []struct {
		name    string
		mod     func(c *Certificate)
		wantErr bool
	}{
		{"valid", func(c *Certificate) {}, false},
		{"wildcard with http", func(c *Certificate) { c.Domains = []string{"*.example.com"} }, true},
		{"wildcard with dns", func(c *Certificate) {
			c.Domains, c.Challenge, c.DNSCredentialID = []string{"*.example.com"}, ChallengeDNS, "cred"
		}, false},
		{"dns without credential", func(c *Certificate) { c.Challenge = ChallengeDNS }, true},
		{"bad key type", func(c *Certificate) { c.KeyType = "dsa" }, true},
		{"101 domains", func(c *Certificate) { c.Domains = many }, true},
		{"bad email", func(c *Certificate) { c.Email = "not an email" }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := ok()
			tt.mod(&c)
			if err := c.Validate(); (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestCovers(t *testing.T) {
	cert := []string{"*.example.com", "shop.example.org"}
	for domain, want := range map[string]bool{
		"a.example.com":    true,
		"A.Example.COM":    true,
		"example.com":      false,
		"b.a.example.com":  false,
		"*.example.com":    true,
		"shop.example.org": true,
		"www.example.org":  false,
		"*.example.org":    false,
	} {
		if got := Covers(cert, domain); got != want {
			t.Errorf("Covers(%q) = %v, want %v", domain, got, want)
		}
	}
}
