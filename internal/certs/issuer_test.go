package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

type memAccounts struct {
	acc   *Account
	saves int
}

func (m *memAccounts) GetAccount(_ context.Context, caURL, email string) (Account, error) {
	if m.acc == nil || m.acc.CAURL != caURL || m.acc.Email != email {
		return Account{}, hosts.ErrNotFound
	}
	return *m.acc, nil
}

func (m *memAccounts) SaveAccount(_ context.Context, a *Account) error {
	c := *a
	m.acc = &c
	m.saves++
	return nil
}

func TestIssueWithPebble(t *testing.T) {
	dir := os.Getenv("NPME_TEST_PEBBLE")
	if dir == "" {
		t.Skip("NPME_TEST_PEBBLE not set")
	}
	ca, err := os.ReadFile("testdata/pebble.minica.pem")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("bad pebble ca")
	}
	accounts := &memAccounts{}
	li := &LegoIssuer{
		Accounts: accounts,
		Webroot:  t.TempDir(),
		CAURL:    dir,
		HTTPClient: &http.Client{Timeout: time.Minute, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
		}},
	}
	req := IssueRequest{Domains: []string{"test.example"}, Email: "admin@test.example", KeyType: "ec256", Challenge: ChallengeHTTP}
	for i := 0; i < 2; i++ {
		got, err := li.Issue(context.Background(), req)
		if err != nil {
			t.Fatalf("issue %d: %v", i, err)
		}
		leaf, err := certcrypto.ParsePEMCertificate([]byte(got.CertPEM))
		if err != nil {
			t.Fatal(err)
		}
		if leaf.DNSNames[0] != "test.example" || !got.NotAfter.After(time.Now()) || got.KeyPEM == "" {
			t.Fatalf("unexpected result: %+v", got)
		}
	}
	if accounts.saves != 1 {
		t.Fatalf("account saved %d times, want 1", accounts.saves)
	}
}

func TestDNSEnvIsCleared(t *testing.T) {
	li := &LegoIssuer{Accounts: &memAccounts{}, CAURL: "https://127.0.0.1:1/dir"}
	req := IssueRequest{
		Domains: []string{"test.example"}, KeyType: "ec256", Challenge: ChallengeDNS,
		Provider: "cloudflare", Values: map[string]string{"CF_DNS_API_TOKEN": "x"},
	}
	if _, err := li.Issue(context.Background(), req); err == nil {
		t.Fatal("expected an error from the unreachable CA")
	}
	if v := os.Getenv("CF_DNS_API_TOKEN"); v != "" {
		t.Fatalf("CF_DNS_API_TOKEN still set: %q", v)
	}

	req.Values = map[string]string{"CF_DNS_API_TOKEN": "x", "NOT_IN_CATALOG": "y"}
	_, err := li.Issue(context.Background(), req)
	if err == nil || !strings.Contains(err.Error(), "NOT_IN_CATALOG") {
		t.Fatalf("expected a catalog error, got %v", err)
	}
	if os.Getenv("CF_DNS_API_TOKEN") != "" || os.Getenv("NOT_IN_CATALOG") != "" {
		t.Fatal("env set although validation failed")
	}
}

func TestCheckDNSProviderWaitIsCancellable(t *testing.T) {
	acmeSem <- struct{}{}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := CheckDNSProvider(ctx, "cloudflare", map[string]string{"CF_DNS_API_TOKEN": "x"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want DeadlineExceeded", err)
	}
}
