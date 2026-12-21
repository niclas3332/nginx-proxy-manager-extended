package hosts

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

var (
	ErrNotFound  = errors.New("not found")
	ErrNameTaken = errors.New("name already taken")
	ErrInUse     = errors.New("still in use by a host")
	ErrConflict  = errors.New("conflict")
	// ErrAdminHostExists: another host is already the admin host. It wraps ErrConflict.
	ErrAdminHostExists = fmt.Errorf("an admin host already exists: %w", ErrConflict)
)

// DomainTakenError says a domain already belongs to another host.
type DomainTakenError struct{ Domain, HostID string }

func (e *DomainTakenError) Error() string {
	return fmt.Sprintf("domain %q is already used by another host", e.Domain)
}

func (e *DomainTakenError) Is(target error) bool { return target == ErrConflict }

// PortTakenError says a stream port and protocol overlap with another stream host.
type PortTakenError struct {
	Port             int
	Protocol, HostID string
}

func (e *PortTakenError) Error() string {
	return fmt.Sprintf("stream port %d/%s is already used by another host", e.Port, e.Protocol)
}

func (e *PortTakenError) Is(target error) bool { return target == ErrConflict }

// DBTX is satisfied by *sql.DB and *sql.Tx, so the service can run repo calls inside one transaction.
type DBTX interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Repo stores hosts, access lists, networks and proxy profiles. It never calls Normalize or Validate.
// Write methods (Create, Update, Delete of every entity) must run inside a transaction; on error the caller
// rolls back (CreateHost, for example, writes the host row before it claims the domains).
type Repo struct {
	s   *store.Store
	now func() time.Time
}

func NewRepo(s *store.Store, now func() time.Time) *Repo { return &Repo{s: s, now: now} }

const seededKey = "hosts.seeded"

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

func toJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

func fromMillis(ms int64) time.Time { return time.UnixMilli(ms).UTC() }

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (r *Repo) exec(ctx context.Context, q DBTX, query string, args ...any) (int64, error) {
	res, err := q.ExecContext(ctx, r.s.Rebind(query), args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---- hosts ----

type hostConfig struct {
	Domains        []string
	Proxy          *ProxyConfig
	Redirect       *RedirectConfig
	Stream         *StreamConfig
	Site           *SiteConfig
	App            *AppConfig
	Honeypot       *HoneypotConfig `json:",omitempty"`
	DeployEndpoint bool            `json:",omitempty"`
	CrowdSecAppSec bool            `json:",omitempty"`
	Limits         *HostLimits     `json:",omitempty"`
	BlockResponse  *Response       `json:",omitempty"`
	LimitResponse  *Response       `json:",omitempty"`
}

const hostCols = "id, kind, name, enabled, config_json, snippet, access_list_id, network_json, proxy_profiles_json, certificate_id, tls_json, privacy, security_headers, created_at, updated_at"

type scanner interface{ Scan(dest ...any) error }

func scanHost(sc scanner) (Host, error) {
	var (
		h                       Host
		kind                    string
		enabled                 int
		cfgJSON, netJSON, pJSON string
		tlsJSON                 string
		created, updated        int64
	)
	if err := sc.Scan(&h.ID, &kind, &h.Name, &enabled, &cfgJSON, &h.Snippet, &h.AccessListID, &netJSON, &pJSON, &h.CertificateID, &tlsJSON, &h.Privacy, &h.SecurityHeaders, &created, &updated); err != nil {
		return Host{}, err
	}
	var cfg hostConfig
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		return Host{}, fmt.Errorf("host %s: decode config: %w", h.ID, err)
	}
	if err := json.Unmarshal([]byte(netJSON), &h.Network); err != nil {
		return Host{}, fmt.Errorf("host %s: decode network: %w", h.ID, err)
	}
	if err := json.Unmarshal([]byte(pJSON), &h.ProxyProfileIDs); err != nil {
		return Host{}, fmt.Errorf("host %s: decode proxy profiles: %w", h.ID, err)
	}
	if err := json.Unmarshal([]byte(tlsJSON), &h.TLS); err != nil {
		return Host{}, fmt.Errorf("host %s: decode tls: %w", h.ID, err)
	}
	h.Kind, h.Enabled = Kind(kind), enabled != 0
	h.Domains, h.Proxy, h.Redirect, h.Stream = cfg.Domains, cfg.Proxy, cfg.Redirect, cfg.Stream
	h.Site, h.App, h.DeployEndpoint, h.CrowdSecAppSec = cfg.Site, cfg.App, cfg.DeployEndpoint, cfg.CrowdSecAppSec
	h.Honeypot, h.BlockResponse, h.LimitResponse = cfg.Honeypot, cfg.BlockResponse, cfg.LimitResponse
	if cfg.Limits != nil {
		h.Limits = *cfg.Limits
	}
	h.CreatedAt, h.UpdatedAt = fromMillis(created), fromMillis(updated)
	return h, nil
}

// ListHosts returns all hosts ordered by name, id.
func (r *Repo) ListHosts(ctx context.Context, q DBTX) ([]Host, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+hostCols+" FROM hosts ORDER BY name, id"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Host
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (r *Repo) GetHost(ctx context.Context, q DBTX, id string) (Host, error) {
	h, err := scanHost(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+hostCols+" FROM hosts WHERE id = ?"), id))
	if errors.Is(err, sql.ErrNoRows) {
		return Host{}, ErrNotFound
	}
	return h, err
}

// checkStreamPort compares a stream host with all other stream hosts, enabled or not. "both" overlaps tcp and udp.
func (r *Repo) checkStreamPort(ctx context.Context, q DBTX, h *Host) error {
	if h.Kind != KindStream || h.Stream == nil {
		return nil
	}
	all, err := r.ListHosts(ctx, q)
	if err != nil {
		return err
	}
	for _, o := range all {
		if o.ID == h.ID || o.Kind != KindStream || o.Stream == nil || o.Stream.Port != h.Stream.Port {
			continue
		}
		if o.Stream.Protocol == h.Stream.Protocol || o.Stream.Protocol == "both" || h.Stream.Protocol == "both" {
			return &PortTakenError{Port: h.Stream.Port, Protocol: h.Stream.Protocol, HostID: o.ID}
		}
	}
	return nil
}

// checkAdminHost allows at most one admin host, enabled or not. The service mutex serializes all host changes.
func (r *Repo) checkAdminHost(ctx context.Context, q DBTX, h *Host) error {
	if h.Kind != KindAdmin {
		return nil
	}
	var other string
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT id FROM hosts WHERE kind = ? AND id <> ? LIMIT 1"), string(KindAdmin), h.ID).Scan(&other)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return ErrAdminHostExists
}

// claimDomains reserves the host's domains. The lookup runs first so that no failed statement
// aborts a surrounding Postgres transaction; the unique violation only covers races.
func (r *Repo) claimDomains(ctx context.Context, q DBTX, h *Host) error {
	for _, d := range h.Domains {
		var owner string
		err := q.QueryRowContext(ctx, r.s.Rebind("SELECT host_id FROM host_domains WHERE domain = ? AND host_id <> ?"), d, h.ID).Scan(&owner)
		if err == nil {
			return &DomainTakenError{Domain: d, HostID: owner}
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	for _, d := range h.Domains {
		if _, err := r.exec(ctx, q, "INSERT INTO host_domains (domain, host_id) VALUES (?, ?)", d, h.ID); err != nil {
			if store.IsUniqueViolation(err) {
				return &DomainTakenError{Domain: d}
			}
			return err
		}
	}
	return nil
}

func hostJSON(h *Host) (cfg, netw, profiles, tls string, err error) {
	var limits *HostLimits // the default (everything inherits) is not stored
	if !h.Limits.IsZero() {
		l := h.Limits
		limits = &l
	}
	if cfg, err = toJSON(hostConfig{Domains: h.Domains, Proxy: h.Proxy, Redirect: h.Redirect, Stream: h.Stream,
		Site: h.Site, App: h.App, Honeypot: h.Honeypot, DeployEndpoint: h.DeployEndpoint, CrowdSecAppSec: h.CrowdSecAppSec, Limits: limits,
		BlockResponse: h.BlockResponse, LimitResponse: h.LimitResponse}); err != nil {
		return
	}
	if netw, err = toJSON(h.Network); err != nil {
		return
	}
	if profiles, err = toJSON(h.ProxyProfileIDs); err != nil {
		return
	}
	tls, err = toJSON(h.TLS)
	return
}

// CreateHost sets ID (when empty), CreatedAt and UpdatedAt.
func (r *Repo) CreateHost(ctx context.Context, q DBTX, h *Host) error {
	if err := newID(&h.ID); err != nil {
		return err
	}
	cfg, netw, profiles, tls, err := hostJSON(h)
	if err != nil {
		return err
	}
	if err := r.checkStreamPort(ctx, q, h); err != nil {
		return err
	}
	if err := r.checkAdminHost(ctx, q, h); err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "INSERT INTO hosts ("+hostCols+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		h.ID, string(h.Kind), h.Name, boolInt(h.Enabled), cfg, h.Snippet, h.AccessListID, netw, profiles, h.CertificateID, tls, h.Privacy, h.SecurityHeaders, now.UnixMilli(), now.UnixMilli()); err != nil {
		return err
	}
	if err := r.claimDomains(ctx, q, h); err != nil {
		return err
	}
	h.CreatedAt, h.UpdatedAt = now, now
	return nil
}

// UpdateHost replaces the host and keeps CreatedAt.
func (r *Repo) UpdateHost(ctx context.Context, q DBTX, h *Host) error {
	var created int64
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT created_at FROM hosts WHERE id = ?"), h.ID).Scan(&created)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	cfg, netw, profiles, tls, err := hostJSON(h)
	if err != nil {
		return err
	}
	if err := r.checkStreamPort(ctx, q, h); err != nil {
		return err
	}
	if err := r.checkAdminHost(ctx, q, h); err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "UPDATE hosts SET kind = ?, name = ?, enabled = ?, config_json = ?, snippet = ?, access_list_id = ?, network_json = ?, proxy_profiles_json = ?, certificate_id = ?, tls_json = ?, privacy = ?, security_headers = ?, updated_at = ? WHERE id = ?",
		string(h.Kind), h.Name, boolInt(h.Enabled), cfg, h.Snippet, h.AccessListID, netw, profiles, h.CertificateID, tls, h.Privacy, h.SecurityHeaders, now.UnixMilli(), h.ID); err != nil {
		return err
	}
	if _, err := r.exec(ctx, q, "DELETE FROM host_domains WHERE host_id = ?", h.ID); err != nil {
		return err
	}
	if err := r.claimDomains(ctx, q, h); err != nil {
		return err
	}
	h.CreatedAt, h.UpdatedAt = fromMillis(created), now
	return nil
}

func (r *Repo) DeleteHost(ctx context.Context, q DBTX, id string) error {
	if _, err := r.exec(ctx, q, "DELETE FROM host_domains WHERE host_id = ?", id); err != nil {
		return err
	}
	n, err := r.exec(ctx, q, "DELETE FROM hosts WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- access lists ----

type accessUser struct{ Username, PasswordHash string }

type accessListConfig struct {
	Satisfy  string
	PassAuth bool
	Users    []accessUser
	Rules    []IPRule
}

func accessListJSON(a *AccessList) (string, error) {
	cfg := accessListConfig{Satisfy: a.Satisfy, PassAuth: a.PassAuth, Rules: a.Rules}
	if a.Users != nil {
		cfg.Users = make([]accessUser, 0, len(a.Users))
	}
	for i, u := range a.Users {
		if u.PasswordHash == "" {
			return "", invalid(fieldIdx("access_list.users", i)+".password_hash", "must be set before storing")
		}
		cfg.Users = append(cfg.Users, accessUser{Username: u.Username, PasswordHash: u.PasswordHash})
	}
	return toJSON(cfg)
}

func scanAccessList(sc scanner) (AccessList, error) {
	var (
		a                AccessList
		cfgJSON          string
		created, updated int64
	)
	if err := sc.Scan(&a.ID, &a.Name, &cfgJSON, &created, &updated); err != nil {
		return AccessList{}, err
	}
	var cfg accessListConfig
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		return AccessList{}, fmt.Errorf("access list %s: decode config: %w", a.ID, err)
	}
	a.Satisfy, a.PassAuth, a.Rules = cfg.Satisfy, cfg.PassAuth, cfg.Rules
	if cfg.Users != nil {
		a.Users = make([]BasicUser, 0, len(cfg.Users))
	}
	for _, u := range cfg.Users {
		a.Users = append(a.Users, BasicUser{Username: u.Username, PasswordHash: u.PasswordHash})
	}
	a.CreatedAt, a.UpdatedAt = fromMillis(created), fromMillis(updated)
	return a, nil
}

const accessListCols = "id, name, config_json, created_at, updated_at"

func (r *Repo) ListAccessLists(ctx context.Context, q DBTX) ([]AccessList, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+accessListCols+" FROM access_lists ORDER BY name, id"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessList
	for rows.Next() {
		a, err := scanAccessList(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (r *Repo) GetAccessList(ctx context.Context, q DBTX, id string) (AccessList, error) {
	a, err := scanAccessList(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+accessListCols+" FROM access_lists WHERE id = ?"), id))
	if errors.Is(err, sql.ErrNoRows) {
		return AccessList{}, ErrNotFound
	}
	return a, err
}

// CreateAccessList sets ID (when empty), CreatedAt and UpdatedAt. Every user needs a PasswordHash; Password is never stored.
func (r *Repo) CreateAccessList(ctx context.Context, q DBTX, a *AccessList) error {
	if err := newID(&a.ID); err != nil {
		return err
	}
	cfg, err := accessListJSON(a)
	if err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "INSERT INTO access_lists ("+accessListCols+") VALUES (?, ?, ?, ?, ?)",
		a.ID, a.Name, cfg, now.UnixMilli(), now.UnixMilli()); err != nil {
		if store.IsUniqueViolation(err) {
			return ErrNameTaken
		}
		return err
	}
	a.CreatedAt, a.UpdatedAt = now, now
	return nil
}

func (r *Repo) UpdateAccessList(ctx context.Context, q DBTX, a *AccessList) error {
	cfg, err := accessListJSON(a)
	if err != nil {
		return err
	}
	var created int64
	err = q.QueryRowContext(ctx, r.s.Rebind("SELECT created_at FROM access_lists WHERE id = ?"), a.ID).Scan(&created)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "UPDATE access_lists SET name = ?, config_json = ?, updated_at = ? WHERE id = ?", a.Name, cfg, now.UnixMilli(), a.ID); err != nil {
		if store.IsUniqueViolation(err) {
			return ErrNameTaken
		}
		return err
	}
	a.CreatedAt, a.UpdatedAt = fromMillis(created), now
	return nil
}

func (r *Repo) DeleteAccessList(ctx context.Context, q DBTX, id string) error {
	return r.deleteReferenced(ctx, q, "access_lists", id, func(h Host) bool { return h.AccessListID == id })
}

// deleteReferenced deletes the row unless a host references it (checked in Go, dialect independent).
func (r *Repo) deleteReferenced(ctx context.Context, q DBTX, table, id string, refs func(Host) bool) error {
	all, err := r.ListHosts(ctx, q)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(all, refs) {
		return ErrInUse
	}
	n, err := r.exec(ctx, q, "DELETE FROM "+table+" WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- networks ----

func scanNetwork(sc scanner) (Network, error) {
	var (
		n                Network
		cidrs            string
		created, updated int64
	)
	if err := sc.Scan(&n.ID, &n.Name, &cidrs, &created, &updated); err != nil {
		return Network{}, err
	}
	if err := json.Unmarshal([]byte(cidrs), &n.CIDRs); err != nil {
		return Network{}, fmt.Errorf("network %s: decode cidrs: %w", n.ID, err)
	}
	n.CreatedAt, n.UpdatedAt = fromMillis(created), fromMillis(updated)
	return n, nil
}

const networkCols = "id, name, cidrs_json, created_at, updated_at"

func (r *Repo) ListNetworks(ctx context.Context, q DBTX) ([]Network, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+networkCols+" FROM networks ORDER BY name, id"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Network
	for rows.Next() {
		n, err := scanNetwork(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (r *Repo) GetNetwork(ctx context.Context, q DBTX, id string) (Network, error) {
	n, err := scanNetwork(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+networkCols+" FROM networks WHERE id = ?"), id))
	if errors.Is(err, sql.ErrNoRows) {
		return Network{}, ErrNotFound
	}
	return n, err
}

func (r *Repo) CreateNetwork(ctx context.Context, q DBTX, n *Network) error {
	if err := newID(&n.ID); err != nil {
		return err
	}
	cidrs, err := toJSON(n.CIDRs)
	if err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "INSERT INTO networks ("+networkCols+") VALUES (?, ?, ?, ?, ?)",
		n.ID, n.Name, cidrs, now.UnixMilli(), now.UnixMilli()); err != nil {
		if store.IsUniqueViolation(err) {
			return ErrNameTaken
		}
		return err
	}
	n.CreatedAt, n.UpdatedAt = now, now
	return nil
}

func (r *Repo) UpdateNetwork(ctx context.Context, q DBTX, n *Network) error {
	cidrs, err := toJSON(n.CIDRs)
	if err != nil {
		return err
	}
	var created int64
	err = q.QueryRowContext(ctx, r.s.Rebind("SELECT created_at FROM networks WHERE id = ?"), n.ID).Scan(&created)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "UPDATE networks SET name = ?, cidrs_json = ?, updated_at = ? WHERE id = ?", n.Name, cidrs, now.UnixMilli(), n.ID); err != nil {
		if store.IsUniqueViolation(err) {
			return ErrNameTaken
		}
		return err
	}
	n.CreatedAt, n.UpdatedAt = fromMillis(created), now
	return nil
}

func (r *Repo) DeleteNetwork(ctx context.Context, q DBTX, id string) error {
	return r.deleteReferenced(ctx, q, "networks", id, func(h Host) bool { return slices.Contains(h.Network.NetworkIDs, id) })
}

// ---- proxy profiles ----

type profileConfig struct {
	Kind, Header string
	CIDRs        []string
	AutoUpdate   bool
}

func scanProfile(sc scanner) (ProxyProfile, error) {
	var (
		p                ProxyProfile
		cfgJSON          string
		enabled          int
		created, updated int64
	)
	if err := sc.Scan(&p.ID, &p.Name, &cfgJSON, &enabled, &created, &updated); err != nil {
		return ProxyProfile{}, err
	}
	var cfg profileConfig
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		return ProxyProfile{}, fmt.Errorf("proxy profile %s: decode config: %w", p.ID, err)
	}
	p.Kind, p.Header, p.CIDRs, p.AutoUpdate, p.Enabled = cfg.Kind, cfg.Header, cfg.CIDRs, cfg.AutoUpdate, enabled != 0
	p.CreatedAt, p.UpdatedAt = fromMillis(created), fromMillis(updated)
	return p, nil
}

const profileCols = "id, name, config_json, enabled, created_at, updated_at"

func (r *Repo) ListProxyProfiles(ctx context.Context, q DBTX) ([]ProxyProfile, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT "+profileCols+" FROM proxy_profiles ORDER BY name, id"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProxyProfile
	for rows.Next() {
		p, err := scanProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (r *Repo) GetProxyProfile(ctx context.Context, q DBTX, id string) (ProxyProfile, error) {
	p, err := scanProfile(q.QueryRowContext(ctx, r.s.Rebind("SELECT "+profileCols+" FROM proxy_profiles WHERE id = ?"), id))
	if errors.Is(err, sql.ErrNoRows) {
		return ProxyProfile{}, ErrNotFound
	}
	return p, err
}

func (r *Repo) CreateProxyProfile(ctx context.Context, q DBTX, p *ProxyProfile) error {
	if err := newID(&p.ID); err != nil {
		return err
	}
	cfg, err := toJSON(profileConfig{Kind: p.Kind, Header: p.Header, CIDRs: p.CIDRs, AutoUpdate: p.AutoUpdate})
	if err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "INSERT INTO proxy_profiles ("+profileCols+") VALUES (?, ?, ?, ?, ?, ?)",
		p.ID, p.Name, cfg, boolInt(p.Enabled), now.UnixMilli(), now.UnixMilli()); err != nil {
		if store.IsUniqueViolation(err) {
			return ErrNameTaken
		}
		return err
	}
	p.CreatedAt, p.UpdatedAt = now, now
	return nil
}

func (r *Repo) UpdateProxyProfile(ctx context.Context, q DBTX, p *ProxyProfile) error {
	cfg, err := toJSON(profileConfig{Kind: p.Kind, Header: p.Header, CIDRs: p.CIDRs, AutoUpdate: p.AutoUpdate})
	if err != nil {
		return err
	}
	var created int64
	err = q.QueryRowContext(ctx, r.s.Rebind("SELECT created_at FROM proxy_profiles WHERE id = ?"), p.ID).Scan(&created)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	now := r.stamp()
	if _, err := r.exec(ctx, q, "UPDATE proxy_profiles SET name = ?, config_json = ?, enabled = ?, updated_at = ? WHERE id = ?",
		p.Name, cfg, boolInt(p.Enabled), now.UnixMilli(), p.ID); err != nil {
		if store.IsUniqueViolation(err) {
			return ErrNameTaken
		}
		return err
	}
	p.CreatedAt, p.UpdatedAt = fromMillis(created), now
	return nil
}

func (r *Repo) DeleteProxyProfile(ctx context.Context, q DBTX, id string) error {
	return r.deleteReferenced(ctx, q, "proxy_profiles", id, func(h Host) bool { return slices.Contains(h.ProxyProfileIDs, id) })
}

// ---- state and seed ----

// LoadState reads everything a config is rendered from.
func (r *Repo) LoadState(ctx context.Context, q DBTX) (State, error) {
	var (
		st  State
		err error
	)
	if st.Hosts, err = r.ListHosts(ctx, q); err != nil {
		return State{}, err
	}
	if st.AccessLists, err = r.ListAccessLists(ctx, q); err != nil {
		return State{}, err
	}
	if st.Networks, err = r.ListNetworks(ctx, q); err != nil {
		return State{}, err
	}
	if st.Profiles, err = r.ListProxyProfiles(ctx, q); err != nil {
		return State{}, err
	}
	if st.ReadyCerts, err = r.readyCerts(ctx, q); err != nil {
		return State{}, err
	}
	if st.Apps, err = r.AppTargets(ctx, q); err != nil {
		return State{}, err
	}
	if st.Sites, err = r.SiteNames(ctx, q); err != nil {
		return State{}, err
	}
	return st, nil
}

// SiteNames maps the IDs of the static sites to their names.
func (r *Repo) SiteNames(ctx context.Context, q DBTX) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT id, name FROM sites"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, rows.Err()
}

// readyCerts returns the IDs of certificates that have a PEM.
func (r *Repo) readyCerts(ctx context.Context, q DBTX) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT id FROM certificates WHERE cert_pem <> ''"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// CertificateExists reports whether a certificate with the ID exists (ready or not).
func (r *Repo) CertificateExists(ctx context.Context, q DBTX, id string) (bool, error) {
	var found string
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT id FROM certificates WHERE id = ?"), id).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// SiteExists reports whether a static site with the ID exists.
func (r *Repo) SiteExists(ctx context.Context, q DBTX, id string) (bool, error) {
	var found string
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT id FROM sites WHERE id = ?"), id).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// AppExists reports whether an app with the ID exists.
func (r *Repo) AppExists(ctx context.Context, q DBTX, id string) (bool, error) {
	var found string
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT id FROM apps WHERE id = ?"), id).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// AppTargets returns the nginx targets of all apps by app ID with their previews that have a port and a version. Of
// config_json it reads only php.document_root, php.upload_max_mb and max_body_mb (the json tags of apps.Config; hosts must not
// import apps). An app whose config_json cannot be read is logged and left out (its hosts answer 503, its preview
// hosts 404), so one bad row does not stop every host from rendering.
func (r *Repo) AppTargets(ctx context.Context, q DBTX) (map[string]AppTarget, error) {
	rows, err := q.QueryContext(ctx, r.s.Rebind("SELECT id, port, runtime_kind, active_version_id, config_json FROM apps"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]AppTarget{}
	for rows.Next() {
		var (
			id, cfgJSON string
			t           AppTarget
			cfg         struct {
				MaxBodyMB int `json:"max_body_mb"`
				PHP       struct {
					DocumentRoot string `json:"document_root"`
					UploadMaxMB  int    `json:"upload_max_mb"`
				} `json:"php"`
			}
		)
		if err := rows.Scan(&id, &t.Port, &t.Runtime, &t.VersionID, &cfgJSON); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
			slog.Error("app config is unreadable: its hosts answer 503", "app", id, "error", err)
			continue
		}
		t.DocumentRoot, t.UploadMaxMB, t.MaxBodyMB = cfg.PHP.DocumentRoot, cfg.PHP.UploadMaxMB, cfg.MaxBodyMB
		out[id] = t
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	prows, err := q.QueryContext(ctx, r.s.Rebind("SELECT app_id, slug, port, version_id FROM app_previews WHERE port > 0 AND version_id <> '' ORDER BY app_id, slug"))
	if err != nil {
		return nil, err
	}
	defer prows.Close()
	for prows.Next() {
		var (
			appID string
			p     AppPreview
		)
		if err := prows.Scan(&appID, &p.Slug, &p.Port, &p.VersionID); err != nil {
			return nil, err
		}
		if t, ok := out[appID]; ok {
			t.Previews = append(t.Previews, p)
			out[appID] = t
		}
	}
	return out, prows.Err()
}

// SeedDefaults creates the Cloudflare proxy profile once (kv marker "hosts.seeded").
func (r *Repo) SeedDefaults(ctx context.Context, q DBTX) error {
	var v string
	err := q.QueryRowContext(ctx, r.s.Rebind("SELECT value FROM kv WHERE key = ?"), seededKey).Scan(&v)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	p := &ProxyProfile{
		Name: "Cloudflare", Kind: "cloudflare", Header: "CF-Connecting-IP",
		CIDRs: slices.Clone(CloudflareRanges), Enabled: true, AutoUpdate: true,
	}
	if err := r.CreateProxyProfile(ctx, q, p); err != nil {
		return err
	}
	_, err = r.exec(ctx, q, "INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", seededKey, "1")
	return err
}
