package certs

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

var (
	// ErrNotRenewable is returned when a renewal is requested for a custom certificate.
	ErrNotRenewable = errors.New("only ACME certificates can be renewed")
	// ErrIssuanceBusy is returned when a credential check could not get the ACME lock in time.
	ErrIssuanceBusy = errors.New("a certificate order is running, try again in a minute")
	// ErrCredentialsInvalid is wrapped when lego cannot construct the DNS provider from the values.
	// The message after it is scrubbed of credential values.
	ErrCredentialsInvalid = errors.New("dns credentials invalid")
	// ErrNginxRejected is wrapped when nginx did not load a new upload of a certificate that a host uses.
	// The old files are back and nothing was saved. It wraps the error of the reload (often a *nginx.TestError).
	ErrNginxRejected = errors.New("nginx rejected the new certificate, nothing was saved")
	// ErrReloadFailed is wrapped when a change is saved but reloading nginx failed.
	ErrReloadFailed = errors.New("certificate saved, but reloading nginx failed")
	// ErrRateLimited: more than 10 DNS credential tests in the last minute.
	ErrRateLimited = errors.New("too many DNS credential tests, wait a minute")
)

const (
	workerInterval = time.Hour
	backoffBase    = time.Hour
	backoffMax     = 24 * time.Hour
	minScrubLen    = 4
	maxLastError   = 4 << 10
	// checkDNSTimeout bounds the wait for the ACME lock on a credential save or test (the request ctx has no deadline).
	checkDNSTimeout = 20 * time.Second
	// maxCheckError is the longest stored error of a credential test, in bytes.
	maxCheckError = 300
	// checkEvery is how often a credential that an ACME certificate uses is tested by the worker.
	checkEvery = 24 * time.Hour
	// bgLockWait bounds the wait for the ACME lock of a background test; a running order can take minutes.
	bgLockWait = 10 * time.Minute
	testLimit  = 10
	testWindow = time.Minute
	// noDomainReason is the error of an untested check when no domain is known.
	noDomainReason = "No certificate uses this credential yet; give a domain to test."
)

// systemActor is the actor of background work (issuance and renewal).
var systemActor = proxy.Actor{Principal: authz.Principal{Kind: authz.PrincipalAnonymous, Label: "system"}}

// Reloader re-renders and reloads nginx from the stored state (*proxy.Service).
type Reloader interface {
	Apply(ctx context.Context) error
}

// CertTester tests the stored state with a certificate treated as having a PEM (its new files are written): render
// and nginx -t, nothing is activated (*proxy.Service). A Reloader without it skips the test.
type CertTester interface {
	TestCertificate(ctx context.Context, id string) error
}

// errNginxRejectedOrder is the saved error of an order whose new certificate nginx rejected. It carries no nginx
// output: the text goes into cert.order_failed, and nginx output can quote snippets.
const errNginxRejectedOrder = "nginx rejected the new certificate; the old one stays in use (see the log)"

// Service is the only writer of certificates and DNS credentials. It runs the issuance and renewal worker.
// Returned certificates never contain KeyPEM; returned DNS credentials have their values emptied (field names kept).
type Service struct {
	s     *store.Store
	repo  *Repo
	iss   Issuer
	dir   string
	rl    Reloader
	audit *audit.Logger
	now   func() time.Time
	log   *slog.Logger
	ev    events.Publisher
	// checkDNS constructs the lego DNS provider from values (CheckDNSProvider); tests replace it.
	checkDNS func(ctx context.Context, provider string, values map[string]string) error
	// testDNS creates and removes a TXT record with the values (TestDNSProvider); tests replace it.
	testDNS func(ctx context.Context, lockWait time.Duration, provider string, values map[string]string, domain string) error
	// mu serialises all writes. It is never held during an ACME order or a DNS provider check.
	mu   sync.Mutex
	kick chan struct{}
	// checks queues credential IDs for a background test (after a save with values or an import).
	checks chan string
	testMu sync.Mutex
	tests  []time.Time // manual tests of the last minute
	// onChange is called after an order or renewal ended (SetOnChange)
	onChange atomic.Pointer[func()]
	// onShareChange is called after every committed write and after an order ended (SetOnShareChange)
	onShareChange atomic.Pointer[func()]
	// fleet hooks (fleet.go)
	fleetMu     sync.RWMutex
	managed     func(ctx context.Context, kind, id string) bool
	deleteGuard func(ctx context.Context, kind, id string) error
}

func NewService(s *store.Store, repo *Repo, iss Issuer, certsDir string, rl Reloader, a *audit.Logger, now func() time.Time) *Service {
	return &Service{
		s: s, repo: repo, iss: iss, dir: certsDir, rl: rl, audit: a, now: now,
		log: slog.Default(), ev: events.Nop{}, checkDNS: CheckDNSProvider, testDNS: TestDNSProvider,
		kick: make(chan struct{}, 1), checks: make(chan string, 64),
	}
}

// SetLogger sets the logger (default slog.Default()). Call it before the service is used.
func (s *Service) SetLogger(l *slog.Logger) { s.log = l }

// SetEvents sets the publisher of failed-order events (default events.Nop). Call it before the service is used.
func (s *Service) SetEvents(p events.Publisher) { s.ev = p }

// SetOnChange sets fn, called without a lock of the service after an order or renewal ended (success or failure).
// fn must not block. nil removes it.
func (s *Service) SetOnChange(fn func()) {
	if fn == nil {
		s.onChange.Store(nil)
		return
	}
	s.onChange.Store(&fn)
}

func (s *Service) changed() {
	if fn := s.onChange.Load(); fn != nil {
		(*fn)()
	}
}

func (s *Service) stamp() time.Time { return time.UnixMilli(s.now().UnixMilli()).UTC() }

// write runs fn in a transaction and commits unless dryRun. The caller holds mu. With SQLite (one
// connection) fn must only use tx, never s.s.DB or the audit logger.
func (s *Service) write(ctx context.Context, dryRun bool, fn func(tx *sql.Tx) error) error {
	tx, err := s.s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	if err := fn(tx); err != nil {
		return err
	}
	if dryRun {
		return nil
	}
	return tx.Commit()
}

func (s *Service) locked(fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn()
}

// record writes the audit entry after the commit. A failure is only logged.
func (s *Service) record(ctx context.Context, a proxy.Actor, action, kind, id string, details map[string]any) {
	if err := s.audit.Record(context.WithoutCancel(ctx), a.Principal, a.IP, action, kind, id, details); err != nil {
		s.log.Error("writing audit entry failed", "action", action, "target", id, "error", err)
	}
}

// reload applies the stored state to nginx. The change is already committed, so it must not be cancelled.
func (s *Service) reload(ctx context.Context) error {
	if err := s.rl.Apply(context.WithoutCancel(ctx)); err != nil {
		s.log.Error("reloading nginx after a certificate change failed", "error", err)
		return fmt.Errorf("%w: %w", ErrReloadFailed, err)
	}
	return nil
}

func (s *Service) removeFiles(id string) {
	if !safeIDRe.MatchString(id) {
		return
	}
	if err := os.RemoveAll(filepath.Join(s.dir, id)); err != nil {
		s.log.Warn("removing certificate files failed", "certificate", id, "error", err)
	}
}

// restoreFiles puts the files of old back after a failed save (or removes them if old had no PEM).
func (s *Service) restoreFiles(old Certificate) {
	if !old.Ready() {
		s.removeFiles(old.ID)
		return
	}
	if err := WriteFiles(s.dir, old); err != nil {
		s.log.Warn("restoring certificate files failed", "certificate", old.ID, "error", err)
	}
}

// Scrub replaces every credential value (at least minScrubLen bytes, also URL-escaped) in msg with ***.
func Scrub(msg string, values map[string]string) string {
	var vals []string
	for _, v := range values {
		if len(v) < minScrubLen {
			continue
		}
		vals = append(vals, v)
		if q := url.QueryEscape(v); q != v {
			vals = append(vals, q)
		}
		if p := url.PathEscape(v); p != v {
			vals = append(vals, p)
		}
		// escaped forms inside quoted Go or JSON strings (e.g. JSON service-account values)
		if q := strconv.Quote(v); q[1:len(q)-1] != v {
			vals = append(vals, q[1:len(q)-1])
		}
		if j, err := json.Marshal(v); err == nil && string(j[1:len(j)-1]) != v {
			vals = append(vals, string(j[1:len(j)-1]))
		}
	}
	// longest first, so a value that contains another one is replaced whole
	slices.SortFunc(vals, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	for _, v := range vals {
		msg = strings.ReplaceAll(msg, v, "***")
	}
	return msg
}

// truncate cuts msg to at most maxLastError bytes without splitting a UTF-8 character.
func truncate(msg string) string {
	if len(msg) <= maxLastError {
		return msg
	}
	cut := maxLastError
	for cut > 0 && !utf8.RuneStart(msg[cut]) {
		cut--
	}
	return msg[:cut]
}

// backoff is the wait after the given number of consecutive failures: min(1h * 2^(failures-1), 24h).
func backoff(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	if failures > 6 {
		return backoffMax
	}
	return min(backoffBase<<(failures-1), backoffMax)
}

// ---- certificates ----

func withoutKey(c Certificate) Certificate {
	c.KeyPEM = ""
	return c
}

func certDetails(c Certificate) map[string]any {
	return map[string]any{
		"name": c.Name, "source": c.Source, "domains": c.Domains, "challenge": c.Challenge,
		"dns_credential_id": c.DNSCredentialID, "key_type": c.KeyType, "staging": c.Staging,
	}
}

// sameOrder reports whether a and b would be ordered the same way at the CA.
func sameOrder(a, b Certificate) bool {
	return a.Source == b.Source && slices.Equal(a.Domains, b.Domains) && a.Challenge == b.Challenge &&
		a.DNSCredentialID == b.DNSCredentialID && a.KeyType == b.KeyType && a.Staging == b.Staging
}

// prepare builds the certificate to store from the input and the stored certificate (nil on create).
// reorder: an ACME order is needed. newPEM: an uploaded PEM must be written and nginx reloaded.
func (s *Service) prepare(in Certificate, old *Certificate) (c Certificate, reorder, newPEM bool, err error) {
	if in.Source == SourceCustom {
		if in.CertPEM == "" && in.KeyPEM == "" && old != nil && old.Source == SourceCustom {
			c = *old // rename only, keep the uploaded certificate
			c.Name = in.Name
			return c, false, false, c.Validate()
		}
		if c, err = ParseCustom(in.CertPEM, in.KeyPEM); err != nil {
			return Certificate{}, false, false, err
		}
		c.Name = in.Name
		if old != nil {
			c.ID = old.ID
		}
		return c, false, true, c.Validate()
	}

	if old != nil {
		c = *old // keeps the served PEM and key until a new one arrives
	}
	c.Name, c.Source, c.Domains, c.Challenge = in.Name, in.Source, slices.Clone(in.Domains), in.Challenge
	c.DNSCredentialID, c.Email, c.Staging, c.KeyType = in.DNSCredentialID, in.Email, in.Staging, in.KeyType
	if c.KeyType == "" {
		c.KeyType = "ec256"
	}
	if c.Challenge != ChallengeDNS {
		c.DNSCredentialID = ""
	}
	if err := c.Validate(); err != nil {
		return Certificate{}, false, false, err
	}
	if old == nil || !sameOrder(*old, c) {
		c.Status, c.NextAttemptAt, c.Failures, c.LastError = StatusPending, s.stamp(), 0, ""
		reorder = true
	}
	return c, reorder, false, nil
}

// checkCredential rejects an unknown dns_credential_id. It reads through tx.
func (s *Service) checkCredential(ctx context.Context, tx *sql.Tx, c Certificate) error {
	if c.Source != SourceACME || c.Challenge != ChallengeDNS {
		return nil
	}
	ok, err := s.repo.exists(ctx, tx, "SELECT id FROM dns_credentials WHERE id = ?", c.DNSCredentialID)
	if err != nil {
		return err
	}
	if !ok {
		return invalid("dns_credential_id", "unknown DNS credential")
	}
	return nil
}

// after runs the steps after a committed create or update: wake the worker, reload nginx for a new PEM.
// If the reload fails, the saved certificate is returned together with the error.
func (s *Service) after(ctx context.Context, c Certificate, reorder, newPEM bool) (Certificate, error) {
	if reorder {
		s.Kick()
	}
	var err error
	if newPEM {
		err = s.reload(ctx)
	}
	return withoutKey(c), err
}

// CreateCertificate stores a new certificate. ACME: status pending, the worker orders it. Custom: the
// uploaded PEM is parsed, written to disk and nginx is reloaded. dryRun only validates.
func (s *Service) CreateCertificate(ctx context.Context, a proxy.Actor, in Certificate, dryRun bool) (Certificate, error) {
	in.ID = ""
	c, reorder, newPEM, err := s.prepare(in, nil)
	if err != nil {
		return Certificate{}, err
	}
	if err := newID(&c.ID); err != nil {
		return Certificate{}, err
	}
	err = s.locked(func() error {
		// files before the row: nginx renders TLS for every certificate with a PEM
		if newPEM && !dryRun {
			if err := WriteFiles(s.dir, c); err != nil {
				s.removeFiles(c.ID)
				return err
			}
		}
		err := s.write(ctx, dryRun, func(tx *sql.Tx) error {
			if err := s.checkCredential(ctx, tx, c); err != nil {
				return err
			}
			if err := s.repo.CreateCertificate(ctx, tx, &c); err != nil {
				return err
			}
			return fleetapply.Commit(ctx, tx, c.ID)
		})
		if err != nil && newPEM && !dryRun {
			s.removeFiles(c.ID)
		}
		return err
	})
	if err != nil {
		return Certificate{}, err
	}
	if dryRun {
		return withoutKey(c), nil
	}
	s.record(ctx, a, "certificate.created", "certificate", c.ID, map[string]any{"after": certDetails(c)})
	defer s.shareChanged()
	return s.after(ctx, c, reorder, newPEM)
}

// UpdateCertificate replaces the certificate. ACME: a changed order (domains, challenge, credential, key
// type, staging) sets status pending; the old PEM is served until the new one arrives. Custom: a new upload
// is written and nginx reloaded; without cert_pem and key_pem only the name changes. dryRun only validates.
//
// A new upload for a certificate that a host serves (stored PEM, referenced by a host) is tested before the
// row is saved: files are written, then nginx is reloaded. If that fails, the old files are put back and
// ErrNginxRejected is returned; nothing is saved.
func (s *Service) UpdateCertificate(ctx context.Context, a proxy.Actor, id string, in Certificate, dryRun bool) (Certificate, error) {
	if err := s.guardFleet(ctx, fleetapply.KindCertificate, id); err != nil {
		return Certificate{}, err
	}
	var (
		old, c                  Certificate
		reorder, newPEM, tested bool
	)
	err := s.locked(func() error {
		served, used := false, false
		// read and validate; the tx is rolled back, so it is closed before the reload below (SQLite has one connection)
		err := s.write(ctx, true, func(tx *sql.Tx) error {
			var err error
			if old, err = s.repo.GetCertificate(ctx, tx, id); err != nil {
				return err
			}
			if c, reorder, newPEM, err = s.prepare(in, &old); err != nil {
				return err
			}
			c.ID = id
			if err := s.checkCredential(ctx, tx, c); err != nil {
				return err
			}
			if newPEM {
				used, err = s.repo.exists(ctx, tx, "SELECT id FROM hosts WHERE certificate_id = ?", id)
				// only with a stored PEM does the active nginx config load the files of this certificate
				served = used && old.Ready()
			}
			return err
		})
		if err != nil || dryRun {
			return err
		}
		// files before the row: nginx renders TLS for every certificate with a PEM
		if newPEM {
			if err := WriteFiles(s.dir, c); err != nil {
				s.restoreFiles(old)
				return err
			}
		}
		if served {
			if err := s.rl.Apply(context.WithoutCancel(ctx)); err != nil {
				s.restoreFiles(old)
				s.reapply(ctx)
				return fmt.Errorf("%w: %w", ErrNginxRejected, err)
			}
			tested = true
		} else if used {
			// a host renders TLS with it only after the save (pending ACME certificate): test that config first
			if err := s.testWithNginx(ctx, id); err != nil {
				s.restoreFiles(old)
				return fmt.Errorf("%w: %w", ErrNginxRejected, err)
			}
		}
		err = s.write(ctx, false, func(tx *sql.Tx) error {
			if err := s.repo.UpdateCertificate(ctx, tx, &c); err != nil {
				return err
			}
			return fleetapply.Commit(ctx, tx, id)
		})
		if err != nil && newPEM {
			s.restoreFiles(old)
			if tested {
				s.reapply(ctx)
			}
		}
		return err
	})
	if err != nil {
		return Certificate{}, err
	}
	if dryRun {
		return withoutKey(c), nil
	}
	s.record(ctx, a, "certificate.updated", "certificate", id, map[string]any{"before": certDetails(old), "after": certDetails(c)})
	defer s.shareChanged()
	// a tested upload is already loaded by nginx
	return s.after(ctx, c, reorder, newPEM && !tested)
}

var _ CertTester = (*proxy.Service)(nil)

// testWithNginx tests the written files of certificate id with nginx before its row is saved (see CertTester).
func (s *Service) testWithNginx(ctx context.Context, id string) error {
	t, ok := s.rl.(CertTester)
	if !ok {
		return nil
	}
	return t.TestCertificate(context.WithoutCancel(ctx), id)
}

// reapply reloads nginx after the old certificate files were put back. A failure is only logged.
func (s *Service) reapply(ctx context.Context) {
	if err := s.rl.Apply(context.WithoutCancel(ctx)); err != nil {
		s.log.Error("reloading nginx with the restored certificate files failed", "error", err)
	}
}

// HostGuard runs fn in a transaction under the mutex of the host writes and commits when fn returns nil
// (*proxy.Service.GuardSites). A Reloader that is also a HostGuard makes the in-use check of a certificate delete
// atomic with host saves.
type HostGuard interface {
	GuardSites(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx, st hosts.State) error) error
}

var _ HostGuard = (*proxy.Service)(nil)

// DeleteCertificate deletes the certificate and its files. ErrInUse while a host references it. The delete runs
// under the proxy service mutex (lock order certs.mu → proxy mutex), so no host save can start to reference the
// certificate between the in-use check and the delete.
func (s *Service) DeleteCertificate(ctx context.Context, a proxy.Actor, id string, dryRun bool) (Certificate, error) {
	if err := s.guardDelete(ctx, fleetapply.KindCertificate, id); err != nil {
		return Certificate{}, err
	}
	var old Certificate
	err := s.locked(func() error {
		del := func(tx *sql.Tx) error {
			var err error
			if old, err = s.repo.GetCertificate(ctx, tx, id); err != nil {
				return err
			}
			if err := s.repo.DeleteCertificate(ctx, tx, id); err != nil {
				return err
			}
			return fleetapply.Commit(ctx, tx, id)
		}
		var err error
		if g, ok := s.rl.(HostGuard); ok && !dryRun {
			err = g.GuardSites(ctx, func(_ context.Context, tx *sql.Tx, _ hosts.State) error { return del(tx) })
		} else {
			err = s.write(ctx, dryRun, del)
		}
		if err == nil && !dryRun {
			s.removeFiles(id)
		}
		return err
	})
	if err != nil {
		return Certificate{}, err
	}
	if dryRun {
		return withoutKey(old), nil
	}
	s.record(ctx, a, "certificate.deleted", "certificate", id, map[string]any{"before": certDetails(old)})
	defer s.shareChanged()
	return withoutKey(old), s.reload(ctx)
}

// RenewCertificate asks the worker to order the ACME certificate now and resets the failure backoff and last error.
// ErrNotRenewable for custom certificates. With dryRun it returns the certificate as it would be after the call
// and changes nothing (no write, no audit entry, no worker kick).
func (s *Service) RenewCertificate(ctx context.Context, a proxy.Actor, id string, dryRun bool) (Certificate, error) {
	if err := s.guardFleet(ctx, fleetapply.KindCertificate, id); err != nil {
		return Certificate{}, err
	}
	var c Certificate
	err := s.locked(func() error {
		return s.write(ctx, dryRun, func(tx *sql.Tx) error {
			var err error
			if c, err = s.repo.GetCertificate(ctx, tx, id); err != nil {
				return err
			}
			if c.Source != SourceACME {
				return ErrNotRenewable
			}
			c.Status, c.NextAttemptAt, c.Failures, c.LastError = StatusPending, s.stamp(), 0, ""
			return s.repo.UpdateCertificate(ctx, tx, &c)
		})
	})
	if err != nil {
		return Certificate{}, err
	}
	if dryRun {
		return withoutKey(c), nil
	}
	s.record(ctx, a, "certificate.updated", "certificate", id, map[string]any{"name": c.Name, "renew_requested": true})
	s.shareChanged()
	s.Kick()
	return withoutKey(c), nil
}

// Repo returns the repository of the service, for reads inside a caller's transaction (the config export reads in
// one snapshot). Never write through it: writes go through the service.
func (s *Service) Repo() *Repo { return s.repo }

func (s *Service) ListCertificates(ctx context.Context) ([]Certificate, error) {
	list, err := s.repo.ListCertificates(ctx, s.s.DB)
	for i := range list {
		list[i] = withoutKey(list[i])
	}
	return list, err
}

func (s *Service) GetCertificate(ctx context.Context, id string) (Certificate, error) {
	c, err := s.repo.GetCertificate(ctx, s.s.DB, id)
	return withoutKey(c), err
}

// CertificateKeyPEM returns the unsealed private key of the certificate ("" when it has none). Only for the config
// export with config:export-secrets; never log it or return it anywhere else.
func (s *Service) CertificateKeyPEM(ctx context.Context, id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.repo.GetCertificate(ctx, s.s.DB, id)
	if err != nil {
		return "", err
	}
	return c.KeyPEM, nil
}

// ---- worker ----

// Sync rewrites the certificate files from the database and removes unknown ones. Call it at start, before nginx.
func (s *Service) Sync(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.repo.ListCertificates(ctx, s.s.DB)
	if err != nil {
		return err
	}
	return Sync(s.dir, list)
}

// Kick wakes the worker. It never blocks.
func (s *Service) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// Run is the worker: a pass at start, every hour and after Kick, until ctx ends. After each pass it tests the DNS
// credentials that ACME certificates use and were not tested for a day. Background tests queued by saves and
// imports run in a second goroutine that ends with ctx.
func (s *Service) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { s.checkLoop(ctx) })
	defer wg.Wait()
	t := time.NewTicker(workerInterval)
	defer t.Stop()
	for {
		s.runOnce(ctx)
		s.dailyChecks(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
		}
	}
}

// runOnce orders every due certificate, one at a time.
func (s *Service) runOnce(ctx context.Context) {
	list, err := s.repo.ListCertificates(ctx, s.s.DB)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("listing certificates failed", "error", err)
		}
		return
	}
	for _, listed := range list {
		if ctx.Err() != nil {
			return
		}
		if !listed.Due(s.now()) {
			continue
		}
		// an earlier order of this pass can take minutes: reload, the certificate may be changed or gone
		c, err := s.repo.GetCertificate(ctx, s.s.DB, listed.ID)
		if err != nil {
			if !errors.Is(err, hosts.ErrNotFound) && ctx.Err() == nil {
				s.log.Error("loading certificate failed", "certificate", listed.ID, "error", err)
			}
			continue
		}
		if c.Due(s.now()) {
			s.order(ctx, c)
		}
	}
}

// order runs one ACME order for c and saves the result: on success the new PEM (files first, then the nginx
// test, then the row, then the reload); on failure (also a chain nginx rejects) status failed with the old PEM
// kept, the backoff and a scrubbed error.
func (s *Service) order(ctx context.Context, c Certificate) {
	req := IssueRequest{Domains: c.Domains, Email: c.Email, Staging: c.Staging, KeyType: c.KeyType, Challenge: c.Challenge}
	var err error
	if c.Challenge == ChallengeDNS {
		cred, cerr := s.repo.GetDNSCredential(ctx, s.s.DB, c.DNSCredentialID)
		switch {
		case errors.Is(cerr, hosts.ErrNotFound):
			err = errors.New("dns credential not found")
		case cerr != nil:
			err = fmt.Errorf("load dns credential: %w", cerr)
		default:
			req.Provider, req.Values = cred.Provider, cred.Values
		}
	}
	var res Issued
	if err == nil {
		res, err = s.iss.Issue(ctx, req)
		if c.Challenge == ChallengeDNS {
			s.orderCheck(ctx, c, req, err)
		}
	}
	if err != nil && ctx.Err() != nil {
		return // shutting down: not a failure of the certificate
	}

	// The order is done; keep its result even if ctx ends now.
	ctx = context.WithoutCancel(ctx)
	s.mu.Lock()
	cur, gerr := s.repo.GetCertificate(ctx, s.s.DB, c.ID)
	if gerr != nil || !sameOrder(cur, c) {
		s.mu.Unlock()
		if gerr != nil && !errors.Is(gerr, hosts.ErrNotFound) {
			s.log.Error("loading certificate after the order failed", "certificate", c.ID, "error", gerr)
		}
		return // deleted, or changed meanwhile (then it is pending and gets its own order)
	}

	if err == nil {
		next := cur
		next.CertPEM, next.KeyPEM, next.NotBefore, next.NotAfter = res.CertPEM, res.KeyPEM, res.NotBefore, res.NotAfter
		next.Status, next.Failures, next.LastError, next.NextAttemptAt = StatusValid, 0, "", time.Time{}
		if err = WriteFiles(s.dir, next); err == nil {
			// a chain nginx rejects would block every later config change: test it before the row is saved. Only a
			// certificate a host uses is rendered, so only then does the test say anything about the new chain.
			used, uerr := s.repo.exists(ctx, s.s.DB, "SELECT id FROM hosts WHERE certificate_id = ?", c.ID)
			switch {
			case uerr != nil:
				err = fmt.Errorf("check the hosts of the certificate: %w", uerr)
			case used:
				if terr := s.testWithNginx(ctx, c.ID); terr != nil {
					s.log.Error("nginx rejected the ordered certificate", "certificate", c.ID, "error", terr)
					err = errors.New(errNginxRejectedOrder)
				}
			}
			if err == nil {
				err = s.repo.UpdateCertificate(ctx, s.s.DB, &next)
			}
		}
		if err != nil {
			s.restoreFiles(cur) // WriteFiles may have stopped after the key: put the old pair back
		}
		if err == nil {
			s.mu.Unlock()
			s.changed()
			s.shareChanged()
			action := "certificate.renewed"
			if !cur.Ready() {
				action = "certificate.issued"
			}
			s.ev.Resolve(events.CertOrderFailed, c.ID)
			s.log.Info("certificate ordered", "action", action, "certificate", c.ID, "not_after", next.NotAfter)
			if rerr := s.rl.Apply(ctx); rerr != nil {
				s.log.Error("reloading nginx after issuance failed", "certificate", c.ID, "error", rerr)
			}
			s.record(ctx, systemActor, action, "certificate", c.ID, map[string]any{
				"name": next.Name, "domains": next.Domains, "not_after": next.NotAfter,
			})
			return
		}
	}

	msg := truncate(Scrub(err.Error(), req.Values)) // scrub first: a cut must not leave part of a value
	cur.Status, cur.LastError = StatusFailed, msg
	cur.Failures++
	cur.NextAttemptAt = s.stamp().Add(backoff(cur.Failures))
	uerr := s.repo.UpdateCertificate(ctx, s.s.DB, &cur)
	s.mu.Unlock()
	if uerr != nil {
		s.log.Error("saving the failed order failed", "certificate", c.ID, "error", uerr)
	} else {
		s.changed()
		s.shareChanged()
	}
	s.log.Warn("certificate order failed", "certificate", c.ID, "failures", cur.Failures, "next_attempt_at", cur.NextAttemptAt, "error", msg)
	s.publishOrderFailed(ctx, cur, msg)
	s.record(ctx, systemActor, "certificate.failed", "certificate", c.ID, map[string]any{
		"name": cur.Name, "error": msg, "failures": cur.Failures,
	})
}

// publishOrderFailed raises cert.order_failed for a certificate whose failed order is saved.
func (s *Service) publishOrderFailed(ctx context.Context, c Certificate, msg string) {
	hostIDs, err := s.repo.HostIDsUsing(ctx, s.s.DB, c.ID)
	if err != nil {
		s.log.Error("loading hosts of the certificate failed", "certificate", c.ID, "error", err)
	}
	next := c.NextAttemptAt.UTC().Format(time.RFC3339)
	s.ev.Publish(events.Event{
		Type:    events.CertOrderFailed,
		Key:     c.ID,
		Title:   "Certificate order failed: " + c.Name,
		Message: msg + " Next attempt: " + next,
		HostIDs: hostIDs,
		Fields: map[string]string{
			"certificate_id": c.ID, "certificate_name": c.Name, "domains": strings.Join(c.Domains, ","),
			"error": msg, "failures": strconv.Itoa(c.Failures), "next_attempt_at": next,
		},
		Path: "/certificates/" + c.ID,
	})
}

// ---- DNS credentials ----

// redact returns a copy with the values emptied; the field names stay.
func redact(d DNSCredential) DNSCredential {
	v := make(map[string]string, len(d.Values))
	for k := range d.Values {
		v[k] = ""
	}
	d.Values = v
	return d
}

func credDetails(d DNSCredential) map[string]any {
	return map[string]any{"name": d.Name, "provider": d.Provider, "fields": slices.Sorted(maps.Keys(d.Values))}
}

// verifyCredential constructs the lego provider once from the values.
// It waits at most checkDNSTimeout for the ACME lock; ErrIssuanceBusy when that deadline ends the wait.
func (s *Service) verifyCredential(ctx context.Context, d DNSCredential) error {
	cctx, cancel := context.WithTimeout(ctx, checkDNSTimeout)
	defer cancel()
	err := s.checkDNS(cctx, d.Provider, d.Values)
	if err == nil {
		return nil
	}
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	if cctx.Err() != nil {
		return ErrIssuanceBusy
	}
	return fmt.Errorf("%w: %s", ErrCredentialsInvalid, Scrub(err.Error(), d.Values))
}

// checkNewCredential drops empty values (on a copy of the map), validates d and runs the lego construct check.
func (s *Service) checkNewCredential(ctx context.Context, d *DNSCredential) error {
	d.Values = maps.Clone(d.Values)
	maps.DeleteFunc(d.Values, func(_, v string) bool { return v == "" })
	if err := d.Validate(); err != nil {
		return err
	}
	return s.verifyCredential(ctx, *d)
}

// CheckDNSCredential validates d and runs the lego construct check, as CreateDNSCredential does, without saving.
func (s *Service) CheckDNSCredential(ctx context.Context, d DNSCredential) error {
	return s.checkNewCredential(ctx, &d)
}

// CreateDNSCredential validates the values, checks that lego accepts them and stores them sealed.
// Empty values are ignored. dryRun validates and checks only.
func (s *Service) CreateDNSCredential(ctx context.Context, a proxy.Actor, d DNSCredential, dryRun bool) (DNSCredential, error) {
	d.ID = ""
	if err := s.checkNewCredential(ctx, &d); err != nil {
		return DNSCredential{}, err
	}
	err := s.locked(func() error {
		return s.write(ctx, dryRun, func(tx *sql.Tx) error {
			if err := s.repo.CreateDNSCredential(ctx, tx, &d); err != nil {
				return err
			}
			return fleetapply.Commit(ctx, tx, d.ID)
		})
	})
	if err != nil {
		return DNSCredential{}, err
	}
	if !dryRun {
		s.record(ctx, a, "dns_credential.created", "dns_credential", d.ID, credDetails(d))
		s.QueueCheck(d.ID)
		s.shareChanged()
	}
	return redact(d), nil
}

// UpdateDNSCredential replaces name and provider. Values: a non-empty map replaces all stored values (empty
// values are dropped); without values the stored ones stay (rename only), which needs the same provider.
// A merge is not offered on purpose: it would let a caller point a stored token at another endpoint
// (e.g. CLOUDFLARE_BASE_URL) without knowing the token. dryRun validates and checks only.
func (s *Service) UpdateDNSCredential(ctx context.Context, a proxy.Actor, id string, in DNSCredential, dryRun bool) (DNSCredential, error) {
	if err := s.guardFleet(ctx, fleetapply.KindDNSCredential, id); err != nil {
		return DNSCredential{}, err
	}
	old, err := s.repo.GetDNSCredential(ctx, s.s.DB, id)
	if err != nil {
		return DNSCredential{}, err
	}
	d := DNSCredential{ID: id, Name: in.Name, Provider: in.Provider, Values: maps.Clone(old.Values)}
	if len(in.Values) > 0 {
		d.Values = maps.Clone(in.Values)
		maps.DeleteFunc(d.Values, func(_, v string) bool { return v == "" })
	} else if d.Provider != old.Provider {
		return DNSCredential{}, invalid("values", "required when the provider changes")
	}
	if err := d.Validate(); err != nil {
		return DNSCredential{}, err
	}
	// The check runs without the lock (it can wait for a running ACME order), so the stored
	// credential is compared again before the write.
	if err := s.verifyCredential(ctx, d); err != nil {
		return DNSCredential{}, err
	}
	var cur DNSCredential
	err = s.locked(func() error {
		return s.write(ctx, dryRun, func(tx *sql.Tx) error {
			var err error
			if cur, err = s.repo.GetDNSCredential(ctx, tx, id); err != nil {
				return err
			}
			if cur.Name != old.Name || cur.Provider != old.Provider || !maps.Equal(cur.Values, old.Values) {
				return fmt.Errorf("dns credential was changed meanwhile, try again: %w", hosts.ErrConflict)
			}
			if err := s.repo.UpdateDNSCredential(ctx, tx, &d); err != nil {
				return err
			}
			return fleetapply.Commit(ctx, tx, id)
		})
	})
	if err != nil {
		return DNSCredential{}, err
	}
	if !dryRun {
		s.record(ctx, a, "dns_credential.updated", "dns_credential", id, map[string]any{"before": credDetails(old), "after": credDetails(d)})
		s.valuesChanged(cur, d)
		s.shareChanged()
	}
	return redact(d), nil
}

// valuesChanged runs after a committed save that may have changed the values of a credential: when they changed, an
// open dns_credential.invalid is resolved (it was about the old values) and a background test is queued.
func (s *Service) valuesChanged(before, after DNSCredential) {
	if before.Provider == after.Provider && maps.Equal(before.Values, after.Values) {
		return
	}
	if before.Check.State == CheckInvalid {
		s.ev.Resolve(events.DNSCredentialInvalid, after.ID)
	}
	s.QueueCheck(after.ID)
}

// DeleteDNSCredential deletes the credential. ErrInUse while a certificate references it.
func (s *Service) DeleteDNSCredential(ctx context.Context, a proxy.Actor, id string, dryRun bool) (DNSCredential, error) {
	if err := s.guardDelete(ctx, fleetapply.KindDNSCredential, id); err != nil {
		return DNSCredential{}, err
	}
	var old DNSCredential
	err := s.locked(func() error {
		return s.write(ctx, dryRun, func(tx *sql.Tx) error {
			var err error
			if old, err = s.repo.GetDNSCredential(ctx, tx, id); err != nil {
				return err
			}
			if err := s.repo.DeleteDNSCredential(ctx, tx, id); err != nil {
				return err
			}
			return fleetapply.Commit(ctx, tx, id)
		})
	})
	if err != nil {
		return DNSCredential{}, err
	}
	if !dryRun {
		s.record(ctx, a, "dns_credential.deleted", "dns_credential", id, credDetails(old))
		s.shareChanged()
	}
	return redact(old), nil
}

func (s *Service) ListDNSCredentials(ctx context.Context) ([]DNSCredential, error) {
	list, err := s.repo.ListDNSCredentials(ctx, s.s.DB)
	for i := range list {
		list[i] = redact(list[i])
	}
	return list, err
}

func (s *Service) GetDNSCredential(ctx context.Context, id string) (DNSCredential, error) {
	d, err := s.repo.GetDNSCredential(ctx, s.s.DB, id)
	if err != nil {
		return DNSCredential{}, err
	}
	return redact(d), nil
}

// DNSCredentialValues returns the unsealed values of the credential. Only for the config export with
// config:export-secrets and the host DNS check (a linked Cloudflare credential, used in process); never log them or
// return them anywhere else.
func (s *Service) DNSCredentialValues(ctx context.Context, id string) (map[string]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.repo.GetDNSCredential(ctx, s.s.DB, id)
	if err != nil {
		return nil, err
	}
	return d.Values, nil
}

// ---- import ----

// ImportSet holds the DNS credentials and certificates of an import, with IDs set by the caller.
// Certificates may refer to credentials of the set (DNSCredentialID) or to stored ones. UpdateCredentials are stored
// credentials (by ID) whose name, provider and values the import replaces, like UpdateDNSCredential with values.
type ImportSet struct {
	Credentials       []DNSCredential
	UpdateCredentials []DNSCredential
	Certificates      []Certificate
}

// ItemError names the failing object: Kind "dns_credential" or "certificate", Index its position (in
// UpdateCredentials when Update is set).
type ItemError struct {
	Kind   string
	Index  int
	Update bool
	Err    error
}

func (e *ItemError) Error() string { return fmt.Sprintf("%s %d: %v", e.Kind, e.Index, e.Err) }

func (e *ItemError) Unwrap() error { return e.Err }

// PrepareImportCertificate returns c as Import stores it: custom → ParseCustom(CertPEM, KeyPEM) with Name and ID kept;
// acme with CertPEM+KeyPEM → the parsed chain, key, NotBefore, NotAfter and key type, status valid, no next attempt;
// acme without PEM → key type default ec256, status pending, NextAttemptAt now. Then Validate.
func PrepareImportCertificate(c Certificate, now time.Time) (Certificate, error) {
	switch {
	case c.Source == SourceCustom:
		p, err := ParseCustom(c.CertPEM, c.KeyPEM)
		if err != nil {
			return Certificate{}, err
		}
		p.ID, p.Name = c.ID, c.Name
		c = p
	case c.Source == SourceACME && (c.CertPEM != "" || c.KeyPEM != ""):
		p, err := ParseCustom(c.CertPEM, c.KeyPEM)
		if err != nil {
			return Certificate{}, err
		}
		c.CertPEM, c.KeyPEM, c.NotBefore, c.NotAfter, c.KeyType = p.CertPEM, p.KeyPEM, p.NotBefore, p.NotAfter, p.KeyType
		c.Status, c.NextAttemptAt, c.Failures, c.LastError = StatusValid, time.Time{}, 0, ""
	default:
		if c.KeyType == "" {
			c.KeyType = "ec256"
		}
		c.CertPEM, c.KeyPEM = "", ""
		c.Status, c.NextAttemptAt, c.Failures, c.LastError = StatusPending, now, 0, ""
	}
	if c.Source == SourceACME && c.Challenge != ChallengeDNS {
		c.DNSCredentialID = "" // as on create
	}
	if err := c.Validate(); err != nil {
		return Certificate{}, err
	}
	return c, nil
}

// importID checks an ID set by the importer. Certificate IDs name a directory under the certs dir.
func importID(id string) error {
	if id == "" {
		return invalid("id", "required")
	}
	if !safeIDRe.MatchString(id) {
		return invalid("id", "not a valid id")
	}
	return nil
}

// Import validates the set (credentials with Validate + the lego check, outside the lock), then under s.mu writes the
// PEM files of ready certificates and calls apply with insert. insert writes the credential rows, updates the
// credentials of UpdateCredentials (values sealed like UpdateDNSCredential), then the certificate rows
// (checkCredential first) into the given tx; apply runs the caller's batch (proxy.ImportBatch with Pre = insert) and
// returns its error. dryRun, or an error from apply that does not wrap proxy.ErrActivateFailed: the files are removed
// and nothing is recorded. Otherwise: audit dns_credential.created / dns_credential.updated / certificate.created
// (credDetails / certDetails), Kick when an ACME certificate was imported, and the apply error is returned.
//
// Lock order: apply runs under s.mu and takes the proxy service mutex (as in UpdateCertificate); insert runs inside the
// proxy transaction and never takes s.mu. s.mu is held for all of apply, including ImportBatch's work before its
// transaction (bcrypt in hashUsers, DNS lookups in checkReserved), so certificate writes and the worker wait that long.
// If apply panics, the written files are removed before the panic goes on.
func (s *Service) Import(ctx context.Context, a proxy.Actor, set ImportSet, dryRun bool,
	apply func(insert func(context.Context, *sql.Tx) error) error) error {
	creds := make([]DNSCredential, len(set.Credentials))
	for i, d := range set.Credentials {
		if err := importID(d.ID); err != nil {
			return &ItemError{Kind: "dns_credential", Index: i, Err: err}
		}
		if err := s.checkNewCredential(ctx, &d); err != nil {
			return &ItemError{Kind: "dns_credential", Index: i, Err: err}
		}
		creds[i] = d
	}
	updates := make([]DNSCredential, len(set.UpdateCredentials))
	for i, d := range set.UpdateCredentials {
		if err := importID(d.ID); err != nil {
			return &ItemError{Kind: "dns_credential", Index: i, Update: true, Err: err}
		}
		if err := s.guardFleet(ctx, fleetapply.KindDNSCredential, d.ID); err != nil {
			return &ItemError{Kind: "dns_credential", Index: i, Update: true, Err: err}
		}
		if err := s.checkNewCredential(ctx, &d); err != nil {
			return &ItemError{Kind: "dns_credential", Index: i, Update: true, Err: err}
		}
		updates[i] = d
	}
	before := make([]DNSCredential, len(updates)) // the stored credentials, for the audit
	now := s.stamp()
	list := make([]Certificate, len(set.Certificates))
	anyACME := false
	for i, in := range set.Certificates {
		if err := importID(in.ID); err != nil {
			return &ItemError{Kind: "certificate", Index: i, Err: err}
		}
		c, err := PrepareImportCertificate(in, now)
		if err != nil {
			return &ItemError{Kind: "certificate", Index: i, Err: err}
		}
		list[i] = c
		anyACME = anyACME || c.Source == SourceACME
	}

	inserted := false
	failed := func(err error) bool {
		return dryRun || !inserted || (err != nil && !errors.Is(err, proxy.ErrActivateFailed))
	}
	err := s.locked(func() error {
		var written []string
		keep := false
		// deferred, so the files (private keys included) are also removed when apply panics
		defer func() {
			if !keep {
				for _, id := range written {
					s.removeFiles(id)
				}
			}
		}()
		// files before the rows: nginx renders TLS for every certificate with a PEM (also in the dry run's nginx -t)
		for i, c := range list {
			if !c.Ready() {
				continue
			}
			// the files are removed again on failure: never write into the directory of another certificate
			if _, err := os.Lstat(filepath.Join(s.dir, c.ID)); !errors.Is(err, os.ErrNotExist) {
				if err == nil {
					err = invalid("id", "already in use")
				}
				return &ItemError{Kind: "certificate", Index: i, Err: err}
			}
			written = append(written, c.ID)
			if err := WriteFiles(s.dir, c); err != nil {
				return &ItemError{Kind: "certificate", Index: i, Err: err}
			}
		}
		insert := func(ctx context.Context, tx *sql.Tx) error {
			for i := range creds {
				if err := s.repo.CreateDNSCredential(ctx, tx, &creds[i]); err != nil {
					return &ItemError{Kind: "dns_credential", Index: i, Err: err}
				}
			}
			for i := range updates {
				old, err := s.repo.GetDNSCredential(ctx, tx, updates[i].ID)
				if err == nil {
					err = s.repo.UpdateDNSCredential(ctx, tx, &updates[i])
				}
				if err != nil {
					return &ItemError{Kind: "dns_credential", Index: i, Update: true, Err: err}
				}
				before[i] = old
			}
			for i := range list {
				if err := s.checkCredential(ctx, tx, list[i]); err != nil {
					return &ItemError{Kind: "certificate", Index: i, Err: err}
				}
				if err := s.repo.CreateCertificate(ctx, tx, &list[i]); err != nil {
					return &ItemError{Kind: "certificate", Index: i, Err: err}
				}
			}
			inserted = true
			return nil
		}
		err := apply(insert)
		if err == nil && !inserted {
			err = errors.New("certificate import: apply did not run insert")
		}
		keep = !failed(err)
		return err
	})
	if failed(err) {
		return err
	}
	defer s.shareChanged()
	for _, d := range creds {
		s.record(ctx, a, "dns_credential.created", "dns_credential", d.ID, credDetails(d))
		s.QueueCheck(d.ID)
	}
	for i, d := range updates {
		s.record(ctx, a, "dns_credential.updated", "dns_credential", d.ID, map[string]any{"before": credDetails(before[i]), "after": credDetails(d)})
		s.valuesChanged(before[i], d)
	}
	for _, c := range list {
		s.record(ctx, a, "certificate.created", "certificate", c.ID, map[string]any{"after": certDetails(c)})
	}
	if anyACME {
		s.Kick()
	}
	return err
}
