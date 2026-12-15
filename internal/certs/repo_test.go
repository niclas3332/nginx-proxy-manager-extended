package certs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func testRepo(t *testing.T, s *store.Store) *Repo {
	t.Helper()
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	return NewRepo(s, box, func() time.Time { return time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC) })
}

func TestRepoSealsSecrets(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, r := context.Background(), testRepo(t, s)
		cred := &DNSCredential{Name: "cf", Provider: "cloudflare", Values: map[string]string{"CF_DNS_API_TOKEN": "super-secret-token"}}
		if err := r.CreateDNSCredential(ctx, s.DB, cred); err != nil {
			t.Fatal(err)
		}
		c := &Certificate{
			Name: "web", Source: SourceACME, Domains: []string{"example.com"}, Challenge: ChallengeDNS, DNSCredentialID: cred.ID,
			KeyType: "ec256", Status: StatusValid, CertPEM: "CERT", KeyPEM: "-----BEGIN PRIVATE KEY-----plain-key",
		}
		if err := r.CreateCertificate(ctx, s.DB, c); err != nil {
			t.Fatal(err)
		}

		var valuesSealed, keySealed string
		if err := s.DB.QueryRowContext(ctx, s.Rebind("SELECT values_sealed FROM dns_credentials WHERE id = ?"), cred.ID).Scan(&valuesSealed); err != nil {
			t.Fatal(err)
		}
		if err := s.DB.QueryRowContext(ctx, s.Rebind("SELECT key_sealed FROM certificates WHERE id = ?"), c.ID).Scan(&keySealed); err != nil {
			t.Fatal(err)
		}
		if valuesSealed == "" || strings.Contains(valuesSealed, "super-secret-token") || keySealed == "" || strings.Contains(keySealed, "plain-key") {
			t.Fatalf("secrets not sealed: %q %q", valuesSealed, keySealed)
		}

		gotCred, err := r.GetDNSCredential(ctx, s.DB, cred.ID)
		if err != nil || gotCred.Values["CF_DNS_API_TOKEN"] != "super-secret-token" {
			t.Fatalf("credential: %+v %v", gotCred, err)
		}
		gotCert, err := r.GetCertificate(ctx, s.DB, c.ID)
		if err != nil || gotCert.KeyPEM != c.KeyPEM || gotCert.Domains[0] != "example.com" {
			t.Fatalf("certificate: %+v %v", gotCert, err)
		}

		err = r.DeleteDNSCredential(ctx, s.DB, cred.ID)
		if !errors.Is(err, ErrInUse) || !errors.Is(err, hosts.ErrConflict) {
			t.Fatalf("delete used credential: %v", err)
		}
	})
}

func TestSync(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "stray"), 0o755); err != nil {
		t.Fatal(err)
	}
	certs := []Certificate{
		{ID: "id-one", CertPEM: "chain1", KeyPEM: "key1"},
		{ID: "id-two", CertPEM: "chain2", KeyPEM: "key2"},
	}
	for range 2 { // the second run changes nothing
		if err := Sync(dir, certs); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "stray")); !os.IsNotExist(err) {
		t.Errorf("stray dir not removed: %v", err)
	}
	for _, c := range certs {
		check := func(path string, mode os.FileMode, content string) {
			fi, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(path)
			if fi.Mode().Perm() != mode || string(b) != content {
				t.Errorf("%s: mode %v content %q", path, fi.Mode().Perm(), b)
			}
		}
		check(filepath.Join(dir, c.ID), 0o700|os.ModeDir.Perm(), "")
		check(filepath.Join(dir, c.ID, "privkey.pem"), 0o600, c.KeyPEM)
		check(filepath.Join(dir, c.ID, "fullchain.pem"), 0o644, c.CertPEM)
	}
}
