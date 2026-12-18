package certs

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

// DNS credential tests: a real TXT record is created and removed with the provider (TestDNSProvider). The result is
// stored per credential (CredentialCheck). Sources: a manual test (TestDNSCredential), a background test after a save
// with values or an import (QueueCheck), the daily test of credentials that ACME certificates use (dailyChecks), and
// every DNS order (orderCheck). A result for values that changed meanwhile is dropped.

// QueueCheck queues a background test of the credential. It never blocks; a full queue drops the request (the daily
// test catches up).
func (s *Service) QueueCheck(id string) {
	select {
	case s.checks <- id:
	default:
		s.log.Warn("DNS credential test queue is full, test skipped", "dns_credential", id)
	}
}

// checkLoop runs the queued background tests one at a time until ctx ends.
func (s *Service) checkLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case id := <-s.checks:
			d, err := s.repo.GetDNSCredential(ctx, s.s.DB, id)
			if err != nil {
				if !errors.Is(err, hosts.ErrNotFound) && ctx.Err() == nil {
					s.log.Error("loading DNS credential for its test failed", "dns_credential", id, "error", err)
				}
				continue
			}
			s.backgroundCheck(ctx, d, "")
		}
	}
}

// backgroundCheck tests d and logs a failure to run the test (busy lock, shutdown); the result is stored by runCheck.
func (s *Service) backgroundCheck(ctx context.Context, d DNSCredential, domain string) {
	if _, err := s.runCheck(ctx, d, domain, bgLockWait); err != nil && ctx.Err() == nil {
		s.log.Warn("DNS credential test did not run", "dns_credential", d.ID, "error", err)
	}
}

// dailyChecks tests every credential that an ACME certificate with the dns challenge uses and that was not tested
// (or used by an order) for checkEvery. The domain is the first domain of the first such certificate.
func (s *Service) dailyChecks(ctx context.Context) {
	creds, err := s.repo.ListDNSCredentials(ctx, s.s.DB)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("listing DNS credentials failed", "error", err)
		}
		return
	}
	now := s.now()
	for _, d := range creds {
		if ctx.Err() != nil {
			return
		}
		if !d.Check.CheckedAt.IsZero() && now.Sub(d.Check.CheckedAt) < checkEvery {
			continue
		}
		domain, err := s.credentialDomain(ctx, d.ID)
		if err != nil {
			if ctx.Err() == nil {
				s.log.Error("loading certificates of a DNS credential failed", "dns_credential", d.ID, "error", err)
			}
			continue
		}
		if domain == "" {
			continue // no certificate depends on it
		}
		s.backgroundCheck(ctx, d, domain)
	}
}

// usingCertificates returns the ACME certificates with the dns challenge that use the credential, ordered by name, id.
func (s *Service) usingCertificates(ctx context.Context, id string) ([]Certificate, error) {
	list, err := s.repo.ListCertificates(ctx, s.s.DB)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(list, func(c Certificate) bool {
		return c.Source != SourceACME || c.Challenge != ChallengeDNS || c.DNSCredentialID != id || len(c.Domains) == 0
	}), nil
}

// credentialDomain is the test domain of a credential: the first domain of the first certificate that uses it,
// without "*.". "" when no certificate uses it.
func (s *Service) credentialDomain(ctx context.Context, id string) (string, error) {
	list, err := s.usingCertificates(ctx, id)
	if err != nil || len(list) == 0 {
		return "", err
	}
	return strings.TrimPrefix(list[0].Domains[0], "*."), nil
}

// takeTestSlot reports whether a manual test may run: at most testLimit per testWindow.
func (s *Service) takeTestSlot() bool {
	s.testMu.Lock()
	defer s.testMu.Unlock()
	now := s.now()
	s.tests = slices.DeleteFunc(s.tests, func(t time.Time) bool { return now.Sub(t) >= testWindow })
	if len(s.tests) >= testLimit {
		return false
	}
	s.tests = append(s.tests, now)
	return true
}

// TestDNSCredential tests the stored values now: a TXT record for domain (or, when empty, the first domain of a
// certificate that uses the credential) is created and removed. The result is stored and returned; with no domain
// the state is untested. ErrRateLimited after 10 tests in a minute, ErrIssuanceBusy when the ACME lock stays held for
// checkDNSTimeout. A provider failure is a result with state invalid, not an error. dryRun checks the request and
// returns the stored check.
func (s *Service) TestDNSCredential(ctx context.Context, a proxy.Actor, id, domain string, dryRun bool) (CredentialCheck, error) {
	d, err := s.repo.GetDNSCredential(ctx, s.s.DB, id)
	if err != nil {
		return CredentialCheck{}, err
	}
	if domain = strings.TrimSpace(domain); domain != "" {
		n, err := hosts.NormalizeDomain("domain", domain)
		if err != nil {
			return CredentialCheck{}, err
		}
		n = strings.TrimPrefix(n, "*.")
		if err := hosts.ValidDomain("domain", n); err != nil {
			return CredentialCheck{}, err
		}
		domain = n
	}
	if dryRun {
		return d.Check, nil
	}
	if !s.takeTestSlot() {
		return CredentialCheck{}, ErrRateLimited
	}
	check, err := s.runCheck(ctx, d, domain, checkDNSTimeout)
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return CredentialCheck{}, cerr
		}
		if errors.Is(err, errACMELock) {
			return CredentialCheck{}, ErrIssuanceBusy
		}
		return CredentialCheck{}, err
	}
	s.record(ctx, a, "dns_credential.tested", "dns_credential", id, map[string]any{
		"name": d.Name, "domain": check.Domain, "state": check.State,
	})
	return check, nil
}

// runCheck tests d with domain ("" = the domain of a certificate that uses it) and stores the result. It waits at
// most lockWait for the ACME lock. It returns an error only when no result was reached: the lock wait ended (wraps
// errACMELock) or ctx ended.
func (s *Service) runCheck(ctx context.Context, d DNSCredential, domain string, lockWait time.Duration) (CredentialCheck, error) {
	if domain == "" {
		var err error
		if domain, err = s.credentialDomain(ctx, d.ID); err != nil {
			return CredentialCheck{}, err
		}
	}
	check := CredentialCheck{State: CheckUntested, CheckedAt: s.stamp(), Error: noDomainReason}
	if domain != "" {
		err := s.testDNS(ctx, lockWait, d.Provider, d.Values, domain)
		if err != nil && !errors.Is(err, ErrDNSProvider) &&
			(errors.Is(err, errACMELock) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
			return CredentialCheck{}, err
		}
		check = resultCheck(s.stamp(), domain, d.Values, err)
	}
	s.saveCheck(ctx, d, check)
	return check, nil
}

// resultCheck is the check for the outcome err of a test or an order with values.
func resultCheck(now time.Time, domain string, values map[string]string, err error) CredentialCheck {
	c := CredentialCheck{State: CheckOK, CheckedAt: now, Domain: domain}
	if err != nil {
		c.State, c.Error = CheckInvalid, clipCheck(Scrub(err.Error(), values)) // scrub first: a cut must not leave part of a value
	}
	return c
}

// clipCheck cuts msg to at most maxCheckError bytes without splitting a UTF-8 character.
func clipCheck(msg string) string {
	if len(msg) <= maxCheckError {
		return msg
	}
	cut := maxCheckError
	for cut > 0 && !utf8.RuneStart(msg[cut]) {
		cut--
	}
	return msg[:cut]
}

// orderCheck stores what a DNS order says about its credential: success → ok, a failure of the DNS provider →
// invalid. Other failures (CA, CAA, propagation) say nothing about the values and leave the check as it is.
func (s *Service) orderCheck(ctx context.Context, c Certificate, req IssueRequest, err error) {
	if err != nil && !errors.Is(err, ErrDNSProvider) {
		return
	}
	d := DNSCredential{ID: c.DNSCredentialID, Provider: req.Provider, Values: req.Values}
	domain := ""
	if len(c.Domains) > 0 {
		domain = strings.TrimPrefix(c.Domains[0], "*.")
	}
	s.saveCheck(ctx, d, resultCheck(s.stamp(), domain, req.Values, err))
}

// saveCheck stores check for d when the stored provider and values are still those of d (a result for changed values
// is dropped), then raises dns_credential.invalid for an invalid result, or resolves it when an invalid credential is
// ok again. It takes s.mu; the caller must not hold it.
func (s *Service) saveCheck(ctx context.Context, d DNSCredential, check CredentialCheck) {
	ctx = context.WithoutCancel(ctx)
	s.mu.Lock()
	cur, err := s.repo.GetDNSCredential(ctx, s.s.DB, d.ID)
	if err == nil && (cur.Provider != d.Provider || !maps.Equal(cur.Values, d.Values)) {
		s.mu.Unlock()
		return // changed meanwhile: the result is about the old values
	}
	if err == nil {
		err = s.repo.SetCredentialCheck(ctx, s.s.DB, d.ID, check)
	}
	s.mu.Unlock()
	if err != nil {
		if !errors.Is(err, hosts.ErrNotFound) {
			s.log.Error("saving the DNS credential test failed", "dns_credential", d.ID, "error", err)
		}
		return
	}
	switch {
	case check.State == CheckInvalid:
		s.log.Warn("DNS credential test failed", "dns_credential", d.ID, "domain", check.Domain, "error", check.Error)
		s.publishCredentialInvalid(ctx, cur, check)
	case check.State == CheckOK && cur.Check.State == CheckInvalid:
		s.ev.Resolve(events.DNSCredentialInvalid, d.ID)
	}
}

// publishCredentialInvalid raises dns_credential.invalid for d with the certificates that will fail to renew.
func (s *Service) publishCredentialInvalid(ctx context.Context, d DNSCredential, check CredentialCheck) {
	list, err := s.usingCertificates(ctx, d.ID)
	if err != nil {
		s.log.Error("loading certificates of a DNS credential failed", "dns_credential", d.ID, "error", err)
	}
	var names, hostIDs []string
	for _, c := range list {
		names = append(names, c.Name)
		ids, err := s.repo.HostIDsUsing(ctx, s.s.DB, c.ID)
		if err != nil {
			s.log.Error("loading hosts of the certificate failed", "certificate", c.ID, "error", err)
		}
		hostIDs = append(hostIDs, ids...)
	}
	slices.Sort(hostIDs)
	hostIDs = slices.Compact(hostIDs)
	msg := "Creating a test record failed: " + check.Error
	if len(names) > 0 {
		msg += " These certificates will fail to renew: " + strings.Join(names, ", ") + "."
	} else {
		msg += " No certificate uses it yet."
	}
	s.ev.Publish(events.Event{
		Type:    events.DNSCredentialInvalid,
		Key:     d.ID,
		Title:   "DNS credential invalid: " + d.Name,
		Message: msg,
		HostIDs: hostIDs,
		Fields: map[string]string{
			"credential_id": d.ID, "credential_name": d.Name, "provider": d.Provider, "error": check.Error,
			"domain": check.Domain, "certificates": strings.Join(names, ", "),
		},
		Path: "/dns-credentials",
	})
}
