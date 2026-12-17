package tlsself

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEnsureCertCreatesAndReuses(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	cert, fp1, err := EnsureCert(dir, []string{"npme.example"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"admin.crt", "admin.key"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 600", name, info.Mode().Perm())
		}
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("localhost"); err != nil {
		t.Errorf("missing DNS SAN localhost: %v", err)
	}
	if err := leaf.VerifyHostname("127.0.0.1"); err != nil {
		t.Errorf("missing IP SAN 127.0.0.1: %v", err)
	}
	_, fp2, err := EnsureCert(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if fp1 != fp2 {
		t.Errorf("fingerprint changed: %s != %s", fp1, fp2)
	}
}

func TestEnsureCertRegeneratesExpired(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "old"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(dir, "admin.crt"), crtPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "admin.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	oldFP := Fingerprint(der)
	_, fp, err := EnsureCert(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if fp == oldFP {
		t.Error("expired certificate was reused")
	}
}

func TestEnsureCertRegeneratesOnNewHostname(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	_, fp1, err := EnsureCert(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, fp, err := EnsureCert(dir, nil); err != nil || fp != fp1 {
		t.Fatalf("not reused: %v %s", err, fp)
	}
	cert, fp2, err := EnsureCert(dir, []string{"npme.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if fp2 == fp1 {
		t.Fatal("certificate was not regenerated for a new name")
	}
	if err := cert.Leaf.VerifyHostname("npme.example.test"); err != nil {
		t.Fatalf("name missing: %v", err)
	}
	if _, fp, err := EnsureCert(dir, []string{"npme.example.test"}); err != nil || fp != fp2 {
		t.Fatalf("not reused after regenerate: %v %s", err, fp)
	}
}
