package certs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// Repo stores certificates, DNS credentials and ACME accounts. Secrets are sealed with secretbox
// (AAD dns_credential:<id>, certificate_key:<id>, acme_account:<id>). It never calls Validate.
// Write methods must run inside a transaction when they are part of a larger change.
type Repo struct {
	s   *store.Store
	box *secretbox.Box
	now func() time.Time
}

func NewRepo(s *store.Store, box *secretbox.Box, now func() time.Time) *Repo {
	return &Repo{s: s, box: box, now: now}
}

func (r *Repo) stamp() time.Time { return time.UnixMilli(r.now().UnixMilli()).UTC() }

func newID(id *string) error {
	if *id != "" {
		return nil
	}
	u, err := uuid.NewV7()
	if err != nil {
		return err
	}
	*id = u.String()
	return nil
}

func toMillis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func fromMillis(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (r *Repo) exec(ctx context.Context, q hosts.DBTX, query string, args ...any) (int64, error) {
	res, err := q.ExecContext(ctx, r.s.Rebind(query), args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

type scanner interface{ Scan(dest ...any) error }

// exists reports whether the query returns at least one row.
func (r *Repo) exists(ctx context.Context, q hosts.DBTX, query string, args ...any) (bool, error) {
	var id string
	err := q.QueryRowContext(ctx, r.s.Rebind(query), args...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// ---- certificates ----

const certCols = "id, name, source, domains_json, challenge, dns_credential_id, email, staging, key_type, status, cert_pem, key_sealed, not_before, not_after, last_error, failures, next_attempt_at, created_at, updated_at"

func (r *Repo) scanCert(sc scanner) (Certificate, error) {
	var (
		c                                         Certificate
		domains, keySealed                        string
		staging                                   int
		notBefore, notAfter, nextAttempt, cr, upd int64
	)
	if err := sc.Scan(&c.ID, &c.Name, &c.Source, &domains, &c.Challenge, &c.DNSCredentialID, &c.Email, &staging, &c.KeyType,
		&c.Status, &c.CertPEM, &keySealed, &notBefore, &notAfter, &c.LastError, &c.Failures, &nextAttempt, &cr, &upd); err != nil {
		return Certificate{}, err
	}
	if err := json.Unmarshal([]byte(domains), &c.Domains); err != nil {
		return Certificate{}, fmt.Errorf("certificate %s: decode domains: %w", c.ID, err)
	}
	if keySealed != "" {
		key, err := r.box.Open(keySealed, "certificate_key:"+c.ID)
		if err != nil {
			return Certificate{}, fmt.Errorf("certificate %s: open key: %w", c.ID, err)
		}
		c.KeyPEM = string(key)
	}
	c.Staging = staging != 0
	c.NotBefore, c.NotAfter, c.NextAttemptAt = fromMillis(notBefore), fromMillis(notAfter), fromMillis(nextAttempt)
	c.CreatedAt, c.UpdatedAt = fromMillis(cr), fromMillis(upd)
	return c, nil
}

func (r *Repo) sealCertKey(c *Certificate) (string, error) {
	if c.KeyPEM == "" {
		return "", nil
	}
	return r.box.Seal([]byte(c.KeyPEM), "certificate_key:"+c.ID)
}

// ListCertificates returns all certificates (with decrypted keys) ordered by name, id.
func (r *Repo) ListCertificates(ctx context.Context, q hosts.DBTX) ([]Certificate, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+certCols+" FROM certificates ORDER BY name, id"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Certificate
	for rows.Next() {
		c, err := r.scanCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// HostIDsUsing returns the IDs of the hosts that use the certificate, ordered by ID.
func (r *Repo) HostIDsUsing(ctx context.Context, q hosts.DBTX, certID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT id FROM hosts WHERE certificate_id = ? ORDER BY id"), certID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (r *Repo) GetCertificate(ctx context.Context, q hosts.DBTX, id string) (Certificate, error) {
	c, err := r.scanCert(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+certCols+" FROM certificates WHERE id = ?"), id))
	if errors.Is(err, sql.ErrNoRows) {
		return Certificate{}, hosts.ErrNotFound
	}
	return c, err
}

// CreateCertificate sets ID (when empty), CreatedAt and UpdatedAt.
func (r *Repo) CreateCertificate(ctx context.Context, q hosts.DBTX, c *Certificate) error {
	if err := newID(&c.ID); err != nil {
		return err
	}
	domains, err := json.Marshal(c.Domains)
	if err != nil {
		return err
	}
	sealed, err := r.sealCertKey(c)
	if err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "INSERT INTO certificates ("+certCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		c.ID, c.Name, c.Source, string(domains), c.Challenge, c.DNSCredentialID, c.Email, boolInt(c.Staging), c.KeyType,
		c.Status, c.CertPEM, sealed, toMillis(c.NotBefore), toMillis(c.NotAfter), c.LastError, c.Failures, toMillis(c.NextAttemptAt),
		now.UnixMilli(), now.UnixMilli()); err != nil {
		return err
	}
	c.CreatedAt, c.UpdatedAt = now, now
	return nil
}

// UpdateCertificate replaces the certificate and keeps CreatedAt. An empty KeyPEM stores no key.
func (r *Repo) UpdateCertificate(ctx context.Context, q hosts.DBTX, c *Certificate) error {
	var created int64
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT created_at FROM certificates WHERE id = ?"), c.ID).Scan(&created)
	if errors.Is(err, sql.ErrNoRows) {
		return hosts.ErrNotFound
	}
	if err != nil {
		return err
	}
	domains, err := json.Marshal(c.Domains)
	if err != nil {
		return err
	}
	sealed, err := r.sealCertKey(c)
	if err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "UPDATE certificates SET name = ?, source = ?, domains_json = ?, challenge = ?, dns_credential_id = ?, email = ?, staging = ?, key_type = ?, status = ?, cert_pem = ?, key_sealed = ?, not_before = ?, not_after = ?, last_error = ?, failures = ?, next_attempt_at = ?, updated_at = ? WHERE id = ?",
		c.Name, c.Source, string(domains), c.Challenge, c.DNSCredentialID, c.Email, boolInt(c.Staging), c.KeyType,
		c.Status, c.CertPEM, sealed, toMillis(c.NotBefore), toMillis(c.NotAfter), c.LastError, c.Failures, toMillis(c.NextAttemptAt),
		now.UnixMilli(), c.ID); err != nil {
		return err
	}
	c.CreatedAt, c.UpdatedAt = fromMillis(created), now
	return nil
}

// DeleteCertificate returns ErrInUse while a host references the certificate.
func (r *Repo) DeleteCertificate(ctx context.Context, q hosts.DBTX, id string) error {
	used, err := r.exists(ctx, q, "SELECT id FROM hosts WHERE certificate_id = ?", id)
	if err != nil {
		return err
	}
	if used {
		return ErrInUse
	}
	n, err := r.exec(ctx, q, "DELETE FROM certificates WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n == 0 {
		return hosts.ErrNotFound
	}
	return nil
}

// ---- DNS credentials ----

const credCols = "id, name, provider, values_sealed, created_at, updated_at"

const credSelect = credCols + ", check_state, checked_at, check_error, check_domain"

func (r *Repo) scanCred(sc scanner) (DNSCredential, error) {
	var (
		d                DNSCredential
		sealed           string
		cr, upd, checked int64
	)
	if err := sc.Scan(&d.ID, &d.Name, &d.Provider, &sealed, &cr, &upd,
		&d.Check.State, &checked, &d.Check.Error, &d.Check.Domain); err != nil {
		return DNSCredential{}, err
	}
	d.Check.CheckedAt = fromMillis(checked)
	plain, err := r.box.Open(sealed, "dns_credential:"+d.ID)
	if err != nil {
		return DNSCredential{}, fmt.Errorf("dns credential %s: open values: %w", d.ID, err)
	}
	if err := json.Unmarshal(plain, &d.Values); err != nil {
		return DNSCredential{}, fmt.Errorf("dns credential %s: decode values: %w", d.ID, err)
	}
	d.CreatedAt, d.UpdatedAt = fromMillis(cr), fromMillis(upd)
	return d, nil
}

func (r *Repo) sealValues(d *DNSCredential) (string, error) {
	b, err := json.Marshal(d.Values)
	if err != nil {
		return "", err
	}
	return r.box.Seal(b, "dns_credential:"+d.ID)
}

func (r *Repo) ListDNSCredentials(ctx context.Context, q hosts.DBTX) ([]DNSCredential, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+credSelect+" FROM dns_credentials ORDER BY name, id"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DNSCredential
	for rows.Next() {
		d, err := r.scanCred(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (r *Repo) GetDNSCredential(ctx context.Context, q hosts.DBTX, id string) (DNSCredential, error) {
	d, err := r.scanCred(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+credSelect+" FROM dns_credentials WHERE id = ?"), id))
	if errors.Is(err, sql.ErrNoRows) {
		return DNSCredential{}, hosts.ErrNotFound
	}
	return d, err
}

// CreateDNSCredential sets ID (when empty), CreatedAt and UpdatedAt.
func (r *Repo) CreateDNSCredential(ctx context.Context, q hosts.DBTX, d *DNSCredential) error {
	if err := newID(&d.ID); err != nil {
		return err
	}
	sealed, err := r.sealValues(d)
	if err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "INSERT INTO dns_credentials ("+credCols+") VALUES (?, ?, ?, ?, ?, ?)",
		d.ID, d.Name, d.Provider, sealed, now.UnixMilli(), now.UnixMilli()); err != nil {
		if store.IsUniqueViolation(err) {
			return hosts.ErrNameTaken
		}
		return err
	}
	d.CreatedAt, d.UpdatedAt = now, now
	d.Check = CredentialCheck{State: CheckUntested}
	return nil
}

// UpdateDNSCredential replaces name, provider and values. Changed values reset the check to untested.
func (r *Repo) UpdateDNSCredential(ctx context.Context, q hosts.DBTX, d *DNSCredential) error {
	old, err := r.GetDNSCredential(ctx, q, d.ID)
	if err != nil {
		return err
	}
	sealed, err := r.sealValues(d)
	if err != nil {
		return err
	}
	check := old.Check
	if old.Provider != d.Provider || !maps.Equal(old.Values, d.Values) {
		check = CredentialCheck{State: CheckUntested}
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "UPDATE dns_credentials SET name = ?, provider = ?, values_sealed = ?, updated_at = ?, check_state = ?, checked_at = ?, check_error = ?, check_domain = ? WHERE id = ?",
		d.Name, d.Provider, sealed, now.UnixMilli(), check.State, toMillis(check.CheckedAt), check.Error, check.Domain, d.ID); err != nil {
		if store.IsUniqueViolation(err) {
			return hosts.ErrNameTaken
		}
		return err
	}
	d.CreatedAt, d.UpdatedAt, d.Check = old.CreatedAt, now, check
	return nil
}

// SetCredentialCheck stores the result of a test of the credential. hosts.ErrNotFound when it is gone.
func (r *Repo) SetCredentialCheck(ctx context.Context, q hosts.DBTX, id string, c CredentialCheck) error {
	n, err := r.exec(ctx, q, "UPDATE dns_credentials SET check_state = ?, checked_at = ?, check_error = ?, check_domain = ? WHERE id = ?",
		c.State, toMillis(c.CheckedAt), c.Error, c.Domain, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return hosts.ErrNotFound
	}
	return nil
}

// DeleteDNSCredential returns ErrInUse while a certificate references the credential.
func (r *Repo) DeleteDNSCredential(ctx context.Context, q hosts.DBTX, id string) error {
	used, err := r.exists(ctx, q, "SELECT id FROM certificates WHERE dns_credential_id = ?", id)
	if err != nil {
		return err
	}
	if used {
		return ErrInUse
	}
	n, err := r.exec(ctx, q, "DELETE FROM dns_credentials WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n == 0 {
		return hosts.ErrNotFound
	}
	return nil
}

// ---- ACME accounts ----

// GetAccount returns the account for the CA and email, or hosts.ErrNotFound.
func (r *Repo) GetAccount(ctx context.Context, caURL, email string) (Account, error) {
	var (
		a      Account
		sealed string
		reg    string
	)
	err := r.s.DB.QueryRowContext(ctx, r.s.Rebind("SELECT id, ca_url, email, key_sealed, registration_json FROM acme_accounts WHERE ca_url = ? AND email = ?"),
		caURL, email).Scan(&a.ID, &a.CAURL, &a.Email, &sealed, &reg)
	if errors.Is(err, sql.ErrNoRows) {
		return Account{}, hosts.ErrNotFound
	}
	if err != nil {
		return Account{}, err
	}
	key, err := r.box.Open(sealed, "acme_account:"+a.ID)
	if err != nil {
		return Account{}, fmt.Errorf("acme account %s: open key: %w", a.ID, err)
	}
	a.KeyPEM, a.Registration = string(key), json.RawMessage(reg)
	return a, nil
}

// SaveAccount inserts the account, or replaces key and registration of the existing account for the same CA and email.
func (r *Repo) SaveAccount(ctx context.Context, a *Account) error {
	reg := string(a.Registration)
	if reg == "" {
		reg = "{}"
	}
	var existing string
	err := r.s.DB.QueryRowContext(ctx, r.s.Rebind("SELECT id FROM acme_accounts WHERE ca_url = ? AND email = ?"), a.CAURL, a.Email).Scan(&existing)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if existing != "" {
		a.ID = existing
	}
	if err := newID(&a.ID); err != nil {
		return err
	}
	sealed, err := r.box.Seal([]byte(a.KeyPEM), "acme_account:"+a.ID)
	if err != nil {
		return err
	}
	if existing != "" {
		_, err = r.exec(ctx, r.s.DB, "UPDATE acme_accounts SET key_sealed = ?, registration_json = ? WHERE id = ?", sealed, reg, a.ID)
		return err
	}
	_, err = r.exec(ctx, r.s.DB, "INSERT INTO acme_accounts (id, ca_url, email, key_sealed, registration_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
		a.ID, a.CAURL, a.Email, sealed, reg, r.stamp().UnixMilli())
	return err
}
