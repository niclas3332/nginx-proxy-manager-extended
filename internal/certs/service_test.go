package certs

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

type fakeIssuer struct {
	now   func() time.Time
	err   error
	calls int
}

func (f *fakeIssuer) Issue(_ context.Context, _ IssueRequest) (Issued, error) {
	f.calls++
	if f.err != nil {
		return Issued{}, f.err
	}
	return Issued{CertPEM: "CHAIN-" + strconv.Itoa(f.calls), KeyPEM: "KEY-" + strconv.Itoa(f.calls),
		NotBefore: f.now(), NotAfter: f.now().Add(90 * 24 * time.Hour)}, nil
}

type fakeReloader struct {
	applied int
	err     error
}

func (f *fakeReloader) Apply(context.Context) error { f.applied++; return f.err }

type testService struct {
	svc   *Service
	iss   *fakeIssuer
	rl    *fakeReloader
	al    *audit.Logger
	dir   string
	clock time.Time
}

func newTestService(t *testing.T, s *store.Store) *testService {
	t.Helper()
	ts := &testService{clock: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC), dir: t.TempDir(), rl: &fakeReloader{}}
	now := func() time.Time { return ts.clock }
	ts.iss = &fakeIssuer{now: now}
	ts.al = audit.NewLogger(s, now)
	ts.svc = NewService(s, testRepo(t, s), ts.iss, ts.dir, ts.rl, ts.al, now)
	ts.svc.checkDNS = func(context.Context, string, map[string]string) error { return nil }
	return ts
}

var testActor = proxy.Actor{Principal: authz.SessionPrincipal("u1", "admin"), IP: "10.0.0.1"}

func acmeCert(name string, domains ...string) Certificate {
	return Certificate{Name: name, Source: SourceACME, Domains: domains, Challenge: ChallengeHTTP}
}

func TestWorkerIssuesAndReloads(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, ts := context.Background(), newTestService(t, s)
		c, err := ts.svc.CreateCertificate(ctx, testActor, acmeCert("web", "a.example.com"), false)
		if err != nil || c.Status != StatusPending {
			t.Fatalf("create: %+v %v", c, err)
		}

		ts.svc.runOnce(ctx)

		got, err := ts.svc.GetCertificate(ctx, c.ID)
		if err != nil || got.Status != StatusValid || got.CertPEM != "CHAIN-1" || got.KeyPEM != "" {
			t.Fatalf("after pass: %+v %v", got, err)
		}
		for name, want := range map[string]string{"fullchain.pem": "CHAIN-1", "privkey.pem": "KEY-1"} {
			if b, err := os.ReadFile(filepath.Join(ts.dir, c.ID, name)); err != nil || string(b) != want {
				t.Errorf("%s = %q, %v; want %q", name, b, err, want)
			}
		}
		if ts.rl.applied != 1 {
			t.Errorf("Apply called %d times, want 1", ts.rl.applied)
		}
		entries, err := ts.al.List(ctx, 10, nil)
		if err != nil || len(entries) == 0 || entries[0].Action != "certificate.issued" || entries[0].TargetID != c.ID {
			t.Fatalf("audit: %+v %v", entries, err)
		}
	})
}

func TestWorkerFailureBackoffAndScrub(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, ts := context.Background(), newTestService(t, s)
		cred, err := ts.svc.CreateDNSCredential(ctx, testActor, DNSCredential{
			Name: "cf", Provider: "cloudflare", Values: map[string]string{"CF_DNS_API_TOKEN": "secret-value-123"},
		}, false)
		if err != nil {
			t.Fatal(err)
		}
		in := acmeCert("wild", "*.example.com")
		in.Challenge, in.DNSCredentialID = ChallengeDNS, cred.ID
		c, err := ts.svc.CreateCertificate(ctx, testActor, in, false)
		if err != nil {
			t.Fatal(err)
		}
		ts.svc.runOnce(ctx) // first order succeeds: CHAIN-1 is the old PEM below

		ts.iss.err = errors.New("token secret-value-123 rejected")
		if _, err := ts.svc.RenewCertificate(ctx, testActor, c.ID, false); err != nil {
			t.Fatal(err)
		}
		start := ts.clock
		ts.svc.runOnce(ctx)
		got, err := ts.svc.GetCertificate(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(got.LastError, "***") || strings.Contains(got.LastError, "secret-value-123") {
			t.Errorf("last_error not scrubbed: %q", got.LastError)
		}
		if got.Status != StatusFailed || got.Failures != 1 || !got.NextAttemptAt.Equal(start.Add(time.Hour)) || got.CertPEM != "CHAIN-1" {
			t.Fatalf("after first failure: status %s failures %d next %v pem %q", got.Status, got.Failures, got.NextAttemptAt, got.CertPEM)
		}

		ts.clock = start.Add(time.Hour)
		ts.svc.runOnce(ctx)
		got, _ = ts.svc.GetCertificate(ctx, c.ID)
		if got.Failures != 2 || !got.NextAttemptAt.Equal(ts.clock.Add(2*time.Hour)) || got.CertPEM != "CHAIN-1" {
			t.Fatalf("after second failure: failures %d next %v pem %q", got.Failures, got.NextAttemptAt, got.CertPEM)
		}

		got, err = ts.svc.RenewCertificate(ctx, testActor, c.ID, false)
		if err != nil || !got.NextAttemptAt.Equal(ts.clock) || got.Failures != 0 || got.LastError != "" {
			t.Fatalf("renew: next %v failures %d last_error %q %v", got.NextAttemptAt, got.Failures, got.LastError, err)
		}

		entries, err := ts.al.List(ctx, 50, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(entries)
		if strings.Contains(string(raw), "secret-value-123") || !strings.Contains(string(raw), "certificate.failed") {
			t.Errorf("audit leaks the value or misses certificate.failed: %s", raw)
		}
	})
}

type recordingEvents struct {
	published []events.Event
	resolved  [][2]string
}

func (r *recordingEvents) Publish(e events.Event) { r.published = append(r.published, e) }
func (r *recordingEvents) Resolve(typ, key string) {
	r.resolved = append(r.resolved, [2]string{typ, key})
}

func TestOrderEvents(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, ts := context.Background(), newTestService(t, s)
		rec := &recordingEvents{}
		ts.svc.SetEvents(rec)
		cred, err := ts.svc.CreateDNSCredential(ctx, testActor, DNSCredential{
			Name: "cf", Provider: "cloudflare", Values: map[string]string{"CF_DNS_API_TOKEN": "secret-value-123"},
		}, false)
		if err != nil {
			t.Fatal(err)
		}
		in := acmeCert("wild", "*.example.com")
		in.Challenge, in.DNSCredentialID = ChallengeDNS, cred.ID
		c, err := ts.svc.CreateCertificate(ctx, testActor, in, false)
		if err != nil {
			t.Fatal(err)
		}
		h := hosts.Host{
			Name: "web", Kind: hosts.KindProxy, Enabled: true, Domains: []string{"a.example.com"},
			Proxy:         &hosts.ProxyConfig{Scheme: "http", Host: "app", Port: 8080},
			Network:       hosts.NetworkPolicy{Mode: "everyone"},
			CertificateID: c.ID,
		}
		if err := hosts.NewRepo(s, ts.svc.now).CreateHost(ctx, s.DB, &h); err != nil {
			t.Fatal(err)
		}

		ts.iss.err = errors.New("token secret-value-123 rejected")
		ts.svc.runOnce(ctx)
		if len(rec.published) != 1 {
			t.Fatalf("published %d events, want 1", len(rec.published))
		}
		e := rec.published[0]
		if e.Type != events.CertOrderFailed || e.Key != c.ID || len(e.HostIDs) != 1 || e.HostIDs[0] != h.ID {
			t.Fatalf("event = %+v", e)
		}
		if !strings.Contains(e.Fields["error"], "***") || strings.Contains(e.Message+e.Fields["error"], "secret-value-123") {
			t.Fatalf("error not scrubbed: %q / %q", e.Message, e.Fields["error"])
		}
		if len(rec.resolved) != 0 {
			t.Fatalf("resolved after a failure: %v", rec.resolved)
		}

		ts.iss.err = nil
		ts.clock = ts.clock.Add(time.Hour)
		ts.svc.runOnce(ctx)
		if len(rec.resolved) != 1 || rec.resolved[0] != [2]string{events.CertOrderFailed, c.ID} {
			t.Fatalf("resolved = %v", rec.resolved)
		}
	})
}

func TestRenewDryRun(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, ts := context.Background(), newTestService(t, s)
		c, err := ts.svc.CreateCertificate(ctx, testActor, acmeCert("web", "a.example.com"), false)
		if err != nil {
			t.Fatal(err)
		}
		ts.svc.runOnce(ctx)
		ts.iss.err = errors.New("order rejected")
		if _, err := ts.svc.RenewCertificate(ctx, testActor, c.ID, false); err != nil {
			t.Fatal(err)
		}
		ts.svc.runOnce(ctx)
		ts.clock = ts.clock.Add(time.Hour)
		ts.svc.runOnce(ctx)
		before, _ := ts.svc.GetCertificate(ctx, c.ID)
		if before.Status != StatusFailed || before.Failures != 2 || before.LastError == "" {
			t.Fatalf("setup: %s %d %q", before.Status, before.Failures, before.LastError)
		}
		entriesBefore, _ := ts.al.List(ctx, 100, nil)

		got, err := ts.svc.RenewCertificate(ctx, testActor, c.ID, true)
		if err != nil || got.Status != StatusPending || got.Failures != 0 || got.LastError != "" {
			t.Fatalf("dry run: %s %d %q %v", got.Status, got.Failures, got.LastError, err)
		}
		after, _ := ts.svc.GetCertificate(ctx, c.ID)
		if after.Status != StatusFailed || after.Failures != 2 {
			t.Fatalf("dry run changed the row: %s %d", after.Status, after.Failures)
		}
		entriesAfter, _ := ts.al.List(ctx, 100, nil)
		if len(entriesAfter) != len(entriesBefore) {
			t.Fatalf("dry run wrote an audit entry: %d -> %d", len(entriesBefore), len(entriesAfter))
		}

		certPEM, key, _, _ := selfSigned(t, "b.example.com")
		der, _ := x509.MarshalPKCS8PrivateKey(key)
		custom, err := ts.svc.CreateCertificate(ctx, testActor, Certificate{Name: "custom", Source: SourceCustom, CertPEM: certPEM,
			KeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ts.svc.RenewCertificate(ctx, testActor, custom.ID, true); !errors.Is(err, ErrNotRenewable) {
			t.Fatalf("custom dry run: %v, want ErrNotRenewable", err)
		}
	})
}

func TestDeleteReferencedCertificate(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, ts := context.Background(), newTestService(t, s)
		c, err := ts.svc.CreateCertificate(ctx, testActor, acmeCert("web", "a.example.com"), false)
		if err != nil {
			t.Fatal(err)
		}
		h := hosts.Host{
			Name: "web", Kind: hosts.KindProxy, Enabled: true, Domains: []string{"a.example.com"},
			Proxy:         &hosts.ProxyConfig{Scheme: "http", Host: "app", Port: 8080},
			Network:       hosts.NetworkPolicy{Mode: "everyone"},
			CertificateID: c.ID,
		}
		if err := hosts.NewRepo(s, ts.svc.now).CreateHost(ctx, s.DB, &h); err != nil {
			t.Fatal(err)
		}
		if _, err := ts.svc.DeleteCertificate(ctx, testActor, c.ID, false); !errors.Is(err, ErrInUse) {
			t.Fatalf("delete: %v, want ErrInUse", err)
		}
		if _, err := ts.svc.GetCertificate(ctx, c.ID); err != nil {
			t.Fatalf("certificate gone: %v", err)
		}
	})
}

func TestRejectedUploadIsNotSaved(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, ts := context.Background(), newTestService(t, s)
		upload := func(name string) Certificate {
			certPEM, key, _, _ := selfSigned(t, name)
			der, _ := x509.MarshalPKCS8PrivateKey(key)
			return Certificate{Name: "custom", Source: SourceCustom, CertPEM: certPEM,
				KeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}
		}
		c, err := ts.svc.CreateCertificate(ctx, testActor, upload("a.example.com"), false)
		if err != nil {
			t.Fatal(err)
		}
		h := hosts.Host{
			Name: "web", Kind: hosts.KindProxy, Enabled: true, Domains: []string{"a.example.com"},
			Proxy:         &hosts.ProxyConfig{Scheme: "http", Host: "app", Port: 8080},
			Network:       hosts.NetworkPolicy{Mode: "everyone"},
			CertificateID: c.ID,
		}
		if err := hosts.NewRepo(s, ts.svc.now).CreateHost(ctx, s.DB, &h); err != nil {
			t.Fatal(err)
		}

		ts.rl.err = errors.New("nginx -t failed")
		if _, err := ts.svc.UpdateCertificate(ctx, testActor, c.ID, upload("b.example.com"), false); !errors.Is(err, ErrNginxRejected) {
			t.Fatalf("update: %v, want ErrNginxRejected", err)
		}
		got, err := ts.svc.repo.GetCertificate(ctx, s.DB, c.ID)
		if err != nil || got.CertPEM != c.CertPEM {
			t.Fatalf("row changed: %v", err)
		}
		if b, err := os.ReadFile(filepath.Join(ts.dir, c.ID, "fullchain.pem")); err != nil || string(b) != c.CertPEM {
			t.Fatalf("old files not restored: %v", err)
		}
	})
}

func TestImport(t *testing.T) {
	newID := func() string { return uuid.Must(uuid.NewV7()).String() }
	keyPEM := func(t *testing.T, names ...string) (certPEM, key string, notAfter time.Time) {
		certPEM, k, _, na := selfSigned(t, names...)
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		return certPEM, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), na
	}
	set := func(t *testing.T, credName string) (ImportSet, time.Time) {
		cred := DNSCredential{ID: newID(), Name: credName, Provider: "cloudflare", Values: map[string]string{"CF_DNS_API_TOKEN": "tok"}}
		aCert, aKey, aNotAfter := keyPEM(t, "a.example.test")
		bCert, bKey, _ := keyPEM(t, "b.example.test")
		return ImportSet{
			Credentials: []DNSCredential{cred},
			Certificates: []Certificate{
				{ID: newID(), Name: "A", Source: SourceACME, Domains: []string{"a.example.test"}, Challenge: ChallengeDNS,
					DNSCredentialID: cred.ID, CertPEM: aCert, KeyPEM: aKey},
				{ID: newID(), Name: "B", Source: SourceCustom, CertPEM: bCert, KeyPEM: bKey},
				{ID: newID(), Name: "P", Source: SourceACME, Domains: []string{"p.example.test"}, Challenge: ChallengeHTTP},
			},
		}, aNotAfter
	}
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, ts := context.Background(), newTestService(t, s)
		ts.svc.checkDNS = func(_ context.Context, _ string, values map[string]string) error {
			for _, v := range values {
				if v == "bad" {
					return errors.New("rejected")
				}
			}
			return nil
		}
		applied := false
		commit := func(insert func(context.Context, *sql.Tx) error) error {
			applied = true
			tx, err := s.DB.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback() }()
			if err := insert(ctx, tx); err != nil {
				return err
			}
			return tx.Commit()
		}

		in, aNotAfter := set(t, "cf")
		if err := ts.svc.Import(ctx, testActor, in, false, commit); err != nil {
			t.Fatal(err)
		}
		a, err := ts.svc.GetCertificate(ctx, in.Certificates[0].ID)
		if err != nil || a.Status != StatusValid || !a.NotAfter.Equal(aNotAfter) {
			t.Fatalf("A = %+v, err %v", a, err)
		}
		if _, err := os.Stat(filepath.Join(ts.dir, a.ID, "fullchain.pem")); err != nil {
			t.Fatalf("files of A: %v", err)
		}
		if p, err := ts.svc.GetCertificate(ctx, in.Certificates[2].ID); err != nil || p.Status != StatusPending {
			t.Fatalf("P = %+v, err %v", p, err)
		}
		if d, err := ts.svc.repo.GetDNSCredential(ctx, s.DB, in.Credentials[0].ID); err != nil || d.Values["CF_DNS_API_TOKEN"] != "tok" {
			t.Fatalf("credential = %+v, err %v", d, err)
		}
		entries, err := ts.al.List(ctx, 50, nil)
		if err != nil {
			t.Fatal(err)
		}
		count := map[string]int{}
		for _, e := range entries {
			count[e.Action]++
			raw, _ := json.Marshal(e)
			if strings.Contains(string(raw), "tok") || strings.Contains(string(raw), "PRIVATE KEY") {
				t.Fatalf("audit entry leaks a secret: %s", raw)
			}
		}
		if count["dns_credential.created"] != 1 || count["certificate.created"] != 3 {
			t.Fatalf("audit actions = %v", count)
		}

		dry, _ := set(t, "cf dry")
		dryApply := func(insert func(context.Context, *sql.Tx) error) error {
			tx, err := s.DB.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback() }()
			return insert(ctx, tx)
		}
		if err := ts.svc.Import(ctx, testActor, dry, true, dryApply); err != nil {
			t.Fatal(err)
		}
		for _, c := range dry.Certificates {
			if _, err := ts.svc.GetCertificate(ctx, c.ID); !errors.Is(err, hosts.ErrNotFound) {
				t.Fatalf("dry run stored certificate %s: %v", c.Name, err)
			}
			if _, err := os.Stat(filepath.Join(ts.dir, c.ID)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("dry run left files of %s: %v", c.Name, err)
			}
		}
		if _, err := ts.svc.GetDNSCredential(ctx, dry.Credentials[0].ID); !errors.Is(err, hosts.ErrNotFound) {
			t.Fatalf("dry run stored the credential: %v", err)
		}

		applied = false
		bad, _ := set(t, "cf bad")
		bad.Credentials[0].Values = map[string]string{"CF_DNS_API_TOKEN": "bad"}
		var ie *ItemError
		if err := ts.svc.Import(ctx, testActor, bad, false, commit); !errors.As(err, &ie) || ie.Kind != "dns_credential" || ie.Index != 0 || applied {
			t.Fatalf("bad credential: err = %v, applied %v", err, applied)
		}

		mismatch, _ := set(t, "cf mismatch")
		_, otherKey, _ := keyPEM(t, "x.example.test")
		mismatch.Certificates[1].KeyPEM = otherKey
		if err := ts.svc.Import(ctx, testActor, mismatch, false, commit); !errors.As(err, &ie) || ie.Kind != "certificate" {
			t.Fatalf("mismatched key: err = %v", err)
		}
	})
}

// testingReloader is a fakeReloader that also tests certificates (like *proxy.Service): testErr rejects them.
type testingReloader struct {
	fakeReloader
	testErr error
	tested  []string
}

func (f *testingReloader) TestCertificate(_ context.Context, id string) error {
	f.tested = append(f.tested, id)
	return f.testErr
}

// TestRenewTestsWithNginx: a renewed chain and an upload that replaces a pending ACME certificate of a host are
// tested with nginx before they are saved; a rejected one keeps the old files and row.
func TestRenewTestsWithNginx(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx, ts := context.Background(), newTestService(t, s)
		rl := &testingReloader{}
		ts.svc.rl = rl
		rec := &recordingEvents{}
		ts.svc.SetEvents(rec)
		hostFor := func(name, certID string) {
			t.Helper()
			h := hosts.Host{
				Name: name, Kind: hosts.KindProxy, Enabled: true, Domains: []string{name + ".example.com"},
				Proxy:         &hosts.ProxyConfig{Scheme: "http", Host: "app", Port: 8080},
				Network:       hosts.NetworkPolicy{Mode: "everyone"},
				CertificateID: certID,
			}
			if err := hosts.NewRepo(s, ts.svc.now).CreateHost(ctx, s.DB, &h); err != nil {
				t.Fatal(err)
			}
		}

		// renewal
		c, err := ts.svc.CreateCertificate(ctx, testActor, acmeCert("web", "web.example.com"), false)
		if err != nil {
			t.Fatal(err)
		}
		hostFor("web", c.ID)
		ts.svc.runOnce(ctx)
		if got, err := ts.svc.repo.GetCertificate(ctx, s.DB, c.ID); err != nil || got.CertPEM != "CHAIN-1" {
			t.Fatalf("first order: %+v %v", got, err)
		}
		rl.testErr = errors.New("nginx config test failed: SSL_CTX_use_certificate failed")
		if _, err := ts.svc.RenewCertificate(ctx, testActor, c.ID, false); err != nil {
			t.Fatal(err)
		}
		ts.svc.runOnce(ctx)
		got, err := ts.svc.repo.GetCertificate(ctx, s.DB, c.ID)
		if err != nil || got.CertPEM != "CHAIN-1" || got.KeyPEM != "KEY-1" || got.Status != StatusFailed {
			t.Fatalf("after the rejected renewal: %+v %v", got, err)
		}
		for name, want := range map[string]string{"fullchain.pem": "CHAIN-1", "privkey.pem": "KEY-1"} {
			if b, err := os.ReadFile(filepath.Join(ts.dir, c.ID, name)); err != nil || string(b) != want {
				t.Errorf("%s = %q, %v; want %q", name, b, err, want)
			}
		}
		if len(rec.published) != 1 || rec.published[0].Type != events.CertOrderFailed || rec.published[0].Key != c.ID {
			t.Fatalf("events: %+v", rec.published)
		}
		if strings.Contains(rec.published[0].Message, "SSL_CTX") {
			t.Fatalf("nginx output in the event: %q", rec.published[0].Message)
		}

		// a pending ACME certificate of a host replaced by an upload
		p, err := ts.svc.CreateCertificate(ctx, testActor, acmeCert("shop", "shop.example.com"), false)
		if err != nil {
			t.Fatal(err)
		}
		hostFor("shop", p.ID)
		certPEM, key, _, _ := selfSigned(t, "shop.example.com")
		der, _ := x509.MarshalPKCS8PrivateKey(key)
		up := Certificate{Name: "shop", Source: SourceCustom, CertPEM: certPEM,
			KeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}
		if _, err := ts.svc.UpdateCertificate(ctx, testActor, p.ID, up, false); !errors.Is(err, ErrNginxRejected) {
			t.Fatalf("upload: %v, want ErrNginxRejected", err)
		}
		got, err = ts.svc.repo.GetCertificate(ctx, s.DB, p.ID)
		if err != nil || got.Source != SourceACME || got.CertPEM != "" {
			t.Fatalf("row changed: %+v %v", got, err)
		}
		if _, err := os.Stat(filepath.Join(ts.dir, p.ID, "fullchain.pem")); !os.IsNotExist(err) {
			t.Fatalf("files of the rejected upload stay: %v", err)
		}

		// a certificate no host uses is not rendered: it is stored without the nginx test
		u, err := ts.svc.CreateCertificate(ctx, testActor, acmeCert("unused", "unused.example.com"), false)
		if err != nil {
			t.Fatal(err)
		}
		ts.svc.runOnce(ctx)
		if got, err := ts.svc.repo.GetCertificate(ctx, s.DB, u.ID); err != nil || got.Status != StatusValid || got.CertPEM == "" {
			t.Fatalf("unused certificate: %+v %v", got, err)
		}
		for _, id := range rl.tested {
			if id == u.ID {
				t.Fatal("an unused certificate was tested with nginx")
			}
		}
	})
}
