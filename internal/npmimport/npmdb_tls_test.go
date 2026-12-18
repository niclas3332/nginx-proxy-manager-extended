package npmimport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestDatabaseTLSMode(t *testing.T) {
	ctx := context.Background()
	for host, want := range map[string]string{
		"192.168.1.20": TLSOff, "10.0.0.5": TLSOff, "127.0.0.1": TLSOff, "100.64.1.1": TLSOff, "fd00::1": TLSOff,
		"npm-db": TLSOff, "192.0.2.10": TLSVerify, "2001:db8::1": TLSVerify,
	} {
		if got := tlsMode(ctx, DBConn{Host: host}); got != want {
			t.Errorf("tlsMode(%s) = %s, want %s", host, got, want)
		}
	}
	if got := tlsMode(ctx, DBConn{Host: "192.0.2.10", TLS: TLSOff}); got != TLSOff {
		t.Errorf("explicit off: %s", got)
	}

	if tc, err := tlsConfig(TLSOff, DBConn{}); tc != nil || err != nil {
		t.Fatalf("off: %v %v", tc, err)
	}
	if tc, err := tlsConfig(TLSVerify, DBConn{Host: "db.example.com"}); err != nil || tc.InsecureSkipVerify || tc.ServerName != "db.example.com" {
		t.Fatalf("verify: %+v %v", tc, err)
	}
	if tc, err := tlsConfig(TLSSkipVerify, DBConn{}); err != nil || !tc.InsecureSkipVerify {
		t.Fatalf("skip_verify: %+v %v", tc, err)
	}
	if _, err := tlsConfig(TLSCA, DBConn{CAPEM: "not a pem"}); !errors.Is(err, ErrDatabase) {
		t.Fatalf("bad CA: %v", err)
	}
	if tc, err := tlsConfig(TLSCA, DBConn{Host: "db.example.com", CAPEM: testCAPEM(t)}); err != nil || tc.RootCAs == nil || tc.InsecureSkipVerify {
		t.Fatalf("ca: %+v %v", tc, err)
	}
}

func testCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
