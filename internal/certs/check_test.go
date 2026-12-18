package certs

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestDNSCredentialCheck(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, ts := context.Background(), newTestService(t, s)
		rec := &recordingEvents{}
		ts.svc.SetEvents(rec)
		var gotDomain string
		var testErr error
		ts.svc.testDNS = func(_ context.Context, _ time.Duration, _ string, _ map[string]string, domain string) error {
			gotDomain = domain
			return testErr
		}
		cred, err := ts.svc.CreateDNSCredential(ctx, testActor, DNSCredential{
			Name: "cf", Provider: "cloudflare", Values: map[string]string{"CF_DNS_API_TOKEN": "secret-value-123"},
		}, false)
		if err != nil {
			t.Fatal(err)
		}

		// no certificate and no domain: untested with the reason
		c, err := ts.svc.TestDNSCredential(ctx, testActor, cred.ID, "", false)
		if err != nil || c.State != CheckUntested || c.Error != noDomainReason || gotDomain != "" {
			t.Fatalf("no domain: %+v %v (%q)", c, err, gotDomain)
		}

		in := acmeCert("wild", "*.example.com")
		in.Challenge, in.DNSCredentialID = ChallengeDNS, cred.ID
		if _, err := ts.svc.CreateCertificate(ctx, testActor, in, false); err != nil {
			t.Fatal(err)
		}

		// a provider failure: invalid, scrubbed, event names the certificate
		testErr = providerError{errors.New("token secret-value-123 rejected")}
		c, err = ts.svc.TestDNSCredential(ctx, testActor, cred.ID, "", false)
		if err != nil || c.State != CheckInvalid || gotDomain != "example.com" || c.Domain != "example.com" {
			t.Fatalf("invalid: %+v %v (%q)", c, err, gotDomain)
		}
		if strings.Contains(c.Error, "secret-value-123") || !strings.Contains(c.Error, "***") {
			t.Fatalf("error not scrubbed: %q", c.Error)
		}
		if len(rec.published) != 1 || rec.published[0].Type != events.DNSCredentialInvalid || rec.published[0].Key != cred.ID ||
			!strings.Contains(rec.published[0].Message, "wild") || strings.Contains(rec.published[0].Message, "secret-value-123") {
			t.Fatalf("events: %+v", rec.published)
		}
		got, err := ts.svc.GetDNSCredential(ctx, cred.ID)
		if err != nil || got.Check.State != CheckInvalid || got.Check.CheckedAt.IsZero() {
			t.Fatalf("stored: %+v %v", got.Check, err)
		}

		// a given domain wins; ok resolves the event
		testErr = nil
		c, err = ts.svc.TestDNSCredential(ctx, testActor, cred.ID, "*.Other.Example.org", false)
		if err != nil || c.State != CheckOK || gotDomain != "other.example.org" {
			t.Fatalf("ok: %+v %v (%q)", c, err, gotDomain)
		}
		if len(rec.resolved) != 1 || rec.resolved[0] != [2]string{events.DNSCredentialInvalid, cred.ID} {
			t.Fatalf("resolved: %v", rec.resolved)
		}

		// an order failing in the provider marks it invalid; one failing at the CA does not
		ts.iss.err = errors.New("acme: CAA record forbids issuance")
		ts.svc.runOnce(ctx)
		if got, _ := ts.svc.GetDNSCredential(ctx, cred.ID); got.Check.State != CheckOK {
			t.Fatalf("CA failure changed the check: %+v", got.Check)
		}
		ts.iss.err = providerError{errors.New("dns provider: 403")}
		ts.clock = ts.clock.Add(48 * time.Hour)
		ts.svc.runOnce(ctx)
		if got, _ := ts.svc.GetDNSCredential(ctx, cred.ID); got.Check.State != CheckInvalid {
			t.Fatalf("provider failure: %+v", got.Check)
		}

		// new values reset the check to untested
		if _, err := ts.svc.UpdateDNSCredential(ctx, testActor, cred.ID, DNSCredential{
			Name: "cf", Provider: "cloudflare", Values: map[string]string{"CF_DNS_API_TOKEN": "other-value-456"},
		}, false); err != nil {
			t.Fatal(err)
		}
		if got, _ := ts.svc.GetDNSCredential(ctx, cred.ID); got.Check.State != CheckUntested {
			t.Fatalf("after new values: %+v", got.Check)
		}
		// a result for the old values is dropped
		ts.svc.saveCheck(ctx, DNSCredential{ID: cred.ID, Provider: "cloudflare", Values: map[string]string{"CF_DNS_API_TOKEN": "secret-value-123"}},
			CredentialCheck{State: CheckOK, CheckedAt: ts.clock})
		if got, _ := ts.svc.GetDNSCredential(ctx, cred.ID); got.Check.State != CheckUntested {
			t.Fatalf("stale result stored: %+v", got.Check)
		}

		// rate limit: 10 per minute (the tests above are older than a minute by now)
		for range 10 {
			if _, err := ts.svc.TestDNSCredential(ctx, testActor, cred.ID, "example.com", false); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := ts.svc.TestDNSCredential(ctx, testActor, cred.ID, "example.com", false); !errors.Is(err, ErrRateLimited) {
			t.Fatalf("11th test: %v", err)
		}
	})
}

// guardReloader is a Reloader that is also a HostGuard.
type guardReloader struct {
	fakeReloader
	s      *store.Store
	guards int
}

func (g *guardReloader) GuardSites(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx, st hosts.State) error) error {
	g.guards++
	tx, err := g.s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(ctx, tx, hosts.State{}); err != nil {
		return err
	}
	return tx.Commit()
}

func TestDeleteCertificateUnderHostGuard(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, ts := context.Background(), newTestService(t, s)
		g := &guardReloader{s: s}
		ts.svc.rl = g
		c, err := ts.svc.CreateCertificate(ctx, testActor, acmeCert("web", "a.example.com"), false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ts.svc.DeleteCertificate(ctx, testActor, c.ID, true); err != nil || g.guards != 0 {
			t.Fatalf("dry run: %v, guards %d", err, g.guards)
		}
		if _, err := ts.svc.DeleteCertificate(ctx, testActor, c.ID, false); err != nil || g.guards != 1 {
			t.Fatalf("delete: %v, guards %d", err, g.guards)
		}
		if _, err := ts.svc.GetCertificate(ctx, c.ID); !errors.Is(err, hosts.ErrNotFound) {
			t.Fatalf("still there: %v", err)
		}
	})
}

type seqProvider struct{ presentErr error }

func (p seqProvider) Present(string, string, string) error { return p.presentErr }
func (seqProvider) CleanUp(string, string, string) error   { return nil }
func (seqProvider) Sequential() time.Duration              { return time.Minute }

func TestRecorderKeepsProviderBehaviour(t *testing.T) {
	w, rec := record(seqProvider{presentErr: errors.New("403")})
	if sq, ok := w.(interface{ Sequential() time.Duration }); !ok || sq.Sequential() != time.Minute {
		t.Fatal("Sequential lost")
	}
	if _, ok := w.(interface {
		Timeout() (time.Duration, time.Duration)
	}); !ok {
		t.Fatal("no Timeout")
	}
	if rec.failed() {
		t.Fatal("failed before a call")
	}
	_ = w.Present("example.com", "t", "k")
	if !rec.failed() {
		t.Fatal("Present error not recorded")
	}
}
