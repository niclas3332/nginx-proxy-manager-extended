package configdoc

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// ErrBlocked is returned by Import for a run that is not a dry run while the plan has blocked items. Nothing is changed.
var ErrBlocked = errors.New("config import: the plan has blocked items")

// Result is the outcome of Import: the plan and the nginx config diff of the changes (empty when nothing changes).
type Result struct {
	Plan   Plan
	Diff   string
	DryRun bool
}

// ItemFailure is an error of one document object while the changes are applied. Err is the *proxy.ItemError or
// *certs.ItemError of the service.
type ItemFailure struct {
	Kind, Name string
	Err        error
}

func (e *ItemFailure) Error() string { return fmt.Sprintf("%s %q: %v", Label(e.Kind), e.Name, e.Err) }

func (e *ItemFailure) Unwrap() error { return e.Err }

// Label names the object for a message, for example `host "shop"`.
func (e *ItemFailure) Label() string { return fmt.Sprintf("%s %q", Label(e.Kind), e.Name) }

// services is the Source of a running instance.
type services struct {
	p *proxy.Service
	c *certs.Service
}

// NewSource returns the Source that reads the proxy and certs services. Its secret methods return stored secrets:
// callers decide when Export may use them.
func NewSource(p *proxy.Service, c *certs.Service) Source { return services{p, c} }

func (s services) ListNetworks(ctx context.Context) ([]hosts.Network, error) {
	return s.p.ListNetworks(ctx)
}
func (s services) ListProxyProfiles(ctx context.Context) ([]hosts.ProxyProfile, error) {
	return s.p.ListProxyProfiles(ctx)
}
func (s services) ListAccessLists(ctx context.Context) ([]hosts.AccessList, error) {
	return s.p.ListAccessLists(ctx)
}
func (s services) ListHosts(ctx context.Context) ([]hosts.Host, error) { return s.p.ListHosts(ctx) }
func (s services) ListCertificates(ctx context.Context) ([]certs.Certificate, error) {
	return s.c.ListCertificates(ctx)
}
func (s services) ListDNSCredentials(ctx context.Context) ([]certs.DNSCredential, error) {
	return s.c.ListDNSCredentials(ctx)
}
func (s services) CertificateKeyPEM(ctx context.Context, id string) (string, error) {
	return s.c.CertificateKeyPEM(ctx, id)
}
func (s services) DNSCredentialValues(ctx context.Context, id string) (map[string]string, error) {
	return s.c.DNSCredentialValues(ctx, id)
}
func (s services) AccessListHashes(ctx context.Context, id string) (map[string]string, error) {
	return s.p.AccessListHashes(ctx, id)
}

// txSource is a Source that reads everything in one transaction.
type txSource struct {
	tx *sql.Tx
	h  *hosts.Repo
	c  *certs.Repo
}

func (s txSource) ListNetworks(ctx context.Context) ([]hosts.Network, error) {
	return s.h.ListNetworks(ctx, s.tx)
}
func (s txSource) ListProxyProfiles(ctx context.Context) ([]hosts.ProxyProfile, error) {
	return s.h.ListProxyProfiles(ctx, s.tx)
}
func (s txSource) ListAccessLists(ctx context.Context) ([]hosts.AccessList, error) {
	return s.h.ListAccessLists(ctx, s.tx)
}
func (s txSource) ListHosts(ctx context.Context) ([]hosts.Host, error) {
	return s.h.ListHosts(ctx, s.tx)
}
func (s txSource) ListCertificates(ctx context.Context) ([]certs.Certificate, error) {
	return s.c.ListCertificates(ctx, s.tx)
}
func (s txSource) ListDNSCredentials(ctx context.Context) ([]certs.DNSCredential, error) {
	return s.c.ListDNSCredentials(ctx, s.tx)
}
func (s txSource) CertificateKeyPEM(ctx context.Context, id string) (string, error) {
	c, err := s.c.GetCertificate(ctx, s.tx, id)
	return c.KeyPEM, err
}
func (s txSource) DNSCredentialValues(ctx context.Context, id string) (map[string]string, error) {
	d, err := s.c.GetDNSCredential(ctx, s.tx, id)
	return d.Values, err
}
func (s txSource) AccessListHashes(ctx context.Context, id string) (map[string]string, error) {
	al, err := s.h.GetAccessList(ctx, s.tx, id)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(al.Users))
	for _, u := range al.Users {
		out[u.Username] = u.PasswordHash
	}
	return out, nil
}

// ExportSnapshot runs Export on one read-only transaction, so the document is one consistent state (a host created
// meanwhile cannot refer to an access list the export did not read). wrap (may be nil) wraps the Source, for example
// to hide the secret methods. With SQLite nothing else may use the database while it runs (one connection).
func ExportSnapshot(ctx context.Context, st *store.Store, c *certs.Service, wrap func(Source) Source, o ExportOptions) (Doc, error) {
	opts := &sql.TxOptions{}
	if st.Dialect == config.DriverPostgres {
		opts = &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	}
	tx, err := st.DB.BeginTx(ctx, opts)
	if err != nil {
		return Doc{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var src Source = txSource{tx: tx, h: hosts.NewRepo(st, time.Now), c: c.Repo()}
	if wrap != nil {
		src = wrap(src)
	}
	return Export(ctx, src, o)
}

// LoadCurrent reads the stored state the plan compares with, including the access-list hashes (never DNS values or
// keys).
func LoadCurrent(ctx context.Context, src Source) (Current, error) {
	var cur Current
	var err error
	if cur.Networks, err = src.ListNetworks(ctx); err != nil {
		return Current{}, err
	}
	if cur.ProxyProfiles, err = src.ListProxyProfiles(ctx); err != nil {
		return Current{}, err
	}
	if cur.AccessLists, err = src.ListAccessLists(ctx); err != nil {
		return Current{}, err
	}
	if cur.DNSCredentials, err = src.ListDNSCredentials(ctx); err != nil {
		return Current{}, err
	}
	if cur.Certificates, err = src.ListCertificates(ctx); err != nil {
		return Current{}, err
	}
	if cur.Hosts, err = src.ListHosts(ctx); err != nil {
		return Current{}, err
	}
	cur.AccessListHashes = make(map[string]map[string]string, len(cur.AccessLists))
	for _, al := range cur.AccessLists {
		if cur.AccessListHashes[al.ID], err = src.AccessListHashes(ctx, al.ID); err != nil {
			return Current{}, err
		}
	}
	return cur, nil
}

// Import plans the document against the stored state and applies the plan. A run that is not a dry run with a blocked
// item returns the plan and ErrBlocked without changing anything; a dry run applies the items that are not blocked
// and discards them, so the diff shows their effect.
func Import(ctx context.Context, p *proxy.Service, c *certs.Service, a proxy.Actor, d Doc, dryRun bool) (Result, error) {
	cur, err := LoadCurrent(ctx, NewSource(p, c))
	if err != nil {
		return Result{}, err
	}
	cur.CheckHost = func(h hosts.Host) error { _, err := p.CheckHost(ctx, h); return err }
	plan, ch, err := BuildPlan(d, cur)
	if err != nil {
		return Result{}, err
	}
	res := Result{Plan: plan, DryRun: dryRun}
	if plan.Blocked && !dryRun {
		return res, ErrBlocked
	}
	res.Diff, err = Apply(ctx, p, c, a, ch, dryRun)
	return res, err
}

// empty reports whether the changes write nothing.
func (ch Changes) empty() bool {
	b := ch.Batch
	return len(ch.Credentials) == 0 && len(ch.Certificates) == 0 && len(b.Networks) == 0 && len(b.Profiles) == 0 &&
		len(b.AccessLists) == 0 && len(b.Hosts) == 0 && len(b.Update.Networks) == 0 && len(b.Update.Profiles) == 0 &&
		len(b.Update.AccessLists) == 0 && len(b.Update.Hosts) == 0
}

// Apply writes the changes in one atomic change: certs.Service.Import (new DNS credentials and certificates) with
// proxy.Service.ImportBatch as its apply step, so there is one transaction, one nginx -t and one reload. It returns
// the nginx config diff. Changes that write nothing return "" without rendering or reloading. An error of one object
// is an *ItemFailure; nginx test errors and proxy.ErrActivateFailed come back as from the services.
func Apply(ctx context.Context, p *proxy.Service, c *certs.Service, a proxy.Actor, ch Changes, dryRun bool) (string, error) {
	if ch.empty() {
		return "", nil
	}
	var diff string
	err := c.Import(ctx, a, certs.ImportSet{Credentials: ch.Credentials, Certificates: ch.Certificates}, dryRun,
		func(insert func(context.Context, *sql.Tx) error) error {
			b := ch.Batch
			b.Pre = insert
			br, err := p.ImportBatch(ctx, a, b, dryRun)
			diff = br.Diff
			return err
		})
	if err != nil && !errors.Is(err, proxy.ErrActivateFailed) {
		return "", ch.failure(err)
	}
	return diff, err
}

// failure names the document object of a service item error.
func (ch Changes) failure(err error) error {
	at := func(kind string, names []string, i int) error {
		if i >= 0 && i < len(names) {
			return &ItemFailure{Kind: kind, Name: names[i], Err: err}
		}
		return err
	}
	var ce *certs.ItemError
	if errors.As(err, &ce) {
		if ce.Kind == "dns_credential" {
			return at(KindDNSCredential, names(ch.Credentials, func(x certs.DNSCredential) string { return x.Name }), ce.Index)
		}
		return at(KindCertificate, names(ch.Certificates, func(x certs.Certificate) string { return x.Name }), ce.Index)
	}
	var pe *proxy.ItemError
	if !errors.As(err, &pe) {
		return err
	}
	b := ch.Batch
	if pe.Update {
		b = proxy.Batch{Networks: b.Update.Networks, Profiles: b.Update.Profiles, AccessLists: b.Update.AccessLists, Hosts: b.Update.Hosts}
	}
	switch pe.Kind {
	case "network":
		return at(KindNetwork, names(b.Networks, func(x hosts.Network) string { return x.Name }), pe.Index)
	case "proxy_profile":
		return at(KindProxyProfile, names(b.Profiles, func(x hosts.ProxyProfile) string { return x.Name }), pe.Index)
	case "access_list":
		return at(KindAccessList, names(b.AccessLists, func(x hosts.AccessList) string { return x.Name }), pe.Index)
	case "host":
		return at(KindHost, names(b.Hosts, func(x hosts.Host) string { return x.Name }), pe.Index)
	}
	return err
}

func names[T any](list []T, name func(T) string) []string {
	out := make([]string, len(list))
	for i, x := range list {
		out[i] = name(x)
	}
	return out
}
