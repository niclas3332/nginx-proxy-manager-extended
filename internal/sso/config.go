package sso

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	configKey = "auth.oidc"
	secretKey = "auth.oidc_secret"
	secretAAD = "oidc_client_secret"

	// DefaultDisplayName is the button label when none is set.
	DefaultDisplayName = "Single sign-on"

	maxIssuerLen      = 512
	maxClientIDLen    = 255
	maxDisplayNameLen = 40
	maxSecretLen      = 1024

	// DefaultGroupsClaim is the claim that lists the groups of an identity when none is set.
	DefaultGroupsClaim = "groups"
	// MaxRequiredGroups caps the required groups.
	MaxRequiredGroups = 20
	maxGroupLen       = 255
	maxClaimLen       = 128
)

// Config is the stored provider config (kv auth.oidc). The client secret is stored apart, sealed.
type Config struct {
	Enabled     bool   `json:"enabled"`
	Issuer      string `json:"issuer"`
	ClientID    string `json:"client_id"`
	DisplayName string `json:"display_name"`
	// OIDCOnly turns password and passkey sign-in off (only with OIDC on and a linked identity; npme reset-admin
	// turns it off).
	OIDCOnly bool `json:"oidc_only"`
	// RequiredGroups: a sign-in needs one of these groups in GroupsClaim of the ID token or userinfo; empty = no check.
	RequiredGroups []string `json:"required_groups"`
	GroupsClaim    string   `json:"groups_claim"`
	SecretSet      bool     `json:"-"` // filled on read from auth.oidc_secret
}

// ConfigInput is a new config. ClientSecret nil keeps the stored secret, "" clears it, a value replaces it.
type ConfigInput struct {
	Enabled                       bool
	Issuer, ClientID, DisplayName string
	ClientSecret                  *string
	OIDCOnly                      bool
	RequiredGroups                []string
	GroupsClaim                   string // "" = DefaultGroupsClaim
}

// Config returns the stored config; without one it is off with the default display name.
func (s *Service) Config(ctx context.Context) (Config, error) {
	cfg, _, err := s.load(ctx)
	return cfg, err
}

// load returns the config and the plain client secret ("" when none).
func (s *Service) load(ctx context.Context) (Config, string, error) {
	cfg := Config{DisplayName: DefaultDisplayName, GroupsClaim: DefaultGroupsClaim, RequiredGroups: []string{}}
	raw, ok, err := s.st.KVGet(ctx, configKey)
	if err != nil {
		return Config{}, "", err
	}
	if ok {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			return Config{}, "", fmt.Errorf("sso: stored config: %w", err)
		}
		if cfg.DisplayName == "" {
			cfg.DisplayName = DefaultDisplayName
		}
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = DefaultGroupsClaim
	}
	if cfg.RequiredGroups == nil {
		cfg.RequiredGroups = []string{}
	}
	sealed, ok, err := s.st.KVGet(ctx, secretKey)
	if err != nil {
		return Config{}, "", err
	}
	secret := ""
	if ok && sealed != "" {
		b, err := s.box.Open(sealed, secretAAD)
		if err != nil {
			return Config{}, "", fmt.Errorf("sso: open client secret: %w", err)
		}
		secret, cfg.SecretSet = string(b), true
	}
	return cfg, secret, nil
}

func invalid(field, reason string) error { return &hosts.ValidationError{Field: field, Reason: reason} }

// hasControl reports whether v has control characters or is not valid UTF-8.
func hasControl(v string) bool {
	return !utf8.ValidString(v) || strings.IndexFunc(v, unicode.IsControl) >= 0
}

// validate checks in (Ruling 5) and returns the config to store. Errors are *hosts.ValidationError.
func validate(in ConfigInput) (Config, error) {
	c := Config{Enabled: in.Enabled, Issuer: strings.TrimSpace(in.Issuer), ClientID: strings.TrimSpace(in.ClientID),
		DisplayName: strings.TrimSpace(in.DisplayName)}
	if c.DisplayName == "" {
		c.DisplayName = DefaultDisplayName
	}
	if utf8.RuneCountInString(c.DisplayName) > maxDisplayNameLen || hasControl(c.DisplayName) {
		return Config{}, invalid("display_name", "must be 1 to 40 characters without control characters")
	}
	if c.Issuer == "" {
		if c.Enabled {
			return Config{}, invalid("issuer", "is required when OIDC is enabled")
		}
	} else {
		u, err := url.Parse(c.Issuer)
		switch {
		case len(c.Issuer) > maxIssuerLen || hasControl(c.Issuer):
			return Config{}, invalid("issuer", "must be at most 512 characters without control characters")
		case err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Opaque != "":
			return Config{}, invalid("issuer", "must be an https URL such as https://auth.example.com")
		case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(c.Issuer, "?#"):
			return Config{}, invalid("issuer", "must not have a query or fragment")
		}
	}
	if c.ClientID == "" {
		if c.Enabled {
			return Config{}, invalid("client_id", "is required when OIDC is enabled")
		}
	} else if len(c.ClientID) > maxClientIDLen || hasControl(c.ClientID) {
		return Config{}, invalid("client_id", "must be 1 to 255 characters without control characters")
	}
	if in.ClientSecret != nil && (len(*in.ClientSecret) > maxSecretLen || hasControl(*in.ClientSecret)) {
		return Config{}, invalid("client_secret", "must be at most 1024 characters without control characters")
	}
	c.GroupsClaim = strings.TrimSpace(in.GroupsClaim)
	if c.GroupsClaim == "" {
		c.GroupsClaim = DefaultGroupsClaim
	}
	if len(c.GroupsClaim) > maxClaimLen || hasControl(c.GroupsClaim) {
		return Config{}, invalid("groups_claim", "must be 1 to 128 characters without control characters")
	}
	if len(in.RequiredGroups) > MaxRequiredGroups {
		return Config{}, invalid("required_groups", "must have at most 20 groups")
	}
	c.RequiredGroups = []string{}
	for _, g := range in.RequiredGroups {
		g = strings.TrimSpace(g)
		if g == "" || len(g) > maxGroupLen || hasControl(g) {
			return Config{}, invalid("required_groups", "every group must be 1 to 255 characters without control characters")
		}
		if !slices.Contains(c.RequiredGroups, g) {
			c.RequiredGroups = append(c.RequiredGroups, g)
		}
	}
	c.OIDCOnly = in.OIDCOnly
	if c.OIDCOnly && !c.Enabled {
		return Config{}, ErrOIDCOnlyNotLinked
	}
	return c, nil
}

// SaveConfig validates in (Ruling 5), runs discovery when in.Enabled (422-class ErrDiscovery on failure), seals the
// secret and deletes the links of other issuers in the same transaction. With dryRun it saves nothing and reports
// the links that would be deleted. It returns before/after for the audit (no secret) and secretChanged.
func (s *Service) SaveConfig(ctx context.Context, in ConfigInput, dryRun bool) (before, after Config, secretChanged bool, deletedLinks int, err error) {
	after, err = validate(in)
	if err != nil {
		return Config{}, Config{}, false, 0, err
	}
	before, oldSecret, err := s.load(ctx)
	if err != nil {
		return Config{}, Config{}, false, 0, err
	}
	newSecret := oldSecret
	if in.ClientSecret != nil {
		newSecret = *in.ClientSecret
	}
	secretChanged = newSecret != oldSecret
	after.SecretSet = newSecret != ""
	if after.OIDCOnly {
		// OIDC-only needs an identity that can still sign in after the save: one linked at the new issuer.
		var n int
		err := s.st.DB.QueryRowContext(ctx, s.st.Rebind("SELECT COUNT(*) FROM oidc_links WHERE issuer = ?"), after.Issuer).Scan(&n)
		if err != nil {
			return Config{}, Config{}, false, 0, err
		}
		if n == 0 {
			return Config{}, Config{}, false, 0, ErrOIDCOnlyNotLinked
		}
	}
	if after.Enabled {
		// network call before the transaction (SQLite has one connection)
		if _, err := s.discover(ctx, after.Issuer); err != nil {
			return Config{}, Config{}, false, 0, err
		}
	}
	if dryRun {
		var n int
		err := s.st.DB.QueryRowContext(ctx, s.st.Rebind("SELECT COUNT(*) FROM oidc_links WHERE issuer <> ?"), after.Issuer).Scan(&n)
		if err != nil {
			return Config{}, Config{}, false, 0, err
		}
		return before, after, secretChanged, n, nil
	}
	raw, err := json.Marshal(after)
	if err != nil {
		return Config{}, Config{}, false, 0, err
	}
	sealed := ""
	if newSecret != "" && secretChanged {
		if sealed, err = s.box.Seal([]byte(newSecret), secretAAD); err != nil {
			return Config{}, Config{}, false, 0, err
		}
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if err := s.st.KVSetTx(ctx, tx, configKey, string(raw)); err != nil {
			return err
		}
		switch {
		case secretChanged && newSecret == "":
			if _, err := tx.ExecContext(ctx, s.st.Rebind("DELETE FROM kv WHERE key = ?"), secretKey); err != nil {
				return err
			}
		case secretChanged:
			if err := s.st.KVSetTx(ctx, tx, secretKey, sealed); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx, s.st.Rebind("DELETE FROM oidc_links WHERE issuer <> ?"), after.Issuer)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		deletedLinks = int(n)
		return err
	})
	if err != nil {
		return Config{}, Config{}, false, 0, err
	}
	s.dropProvider()
	return before, after, secretChanged, deletedLinks, nil
}

func (s *Service) inTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// OIDCOnly reports whether password and passkey sign-in are off: OIDC is on and oidc_only is set. A config that
// cannot be read counts as off (logged): OIDC sign-in cannot work then either, so the password stays usable.
func (s *Service) OIDCOnly(ctx context.Context) bool {
	cfg, _, err := s.load(ctx)
	if err != nil {
		s.log.Error("oidc: read settings for oidc_only", "error", err)
		return false
	}
	return cfg.Enabled && cfg.OIDCOnly
}

// CheckDeleteLink returns ErrLastLink when l is the last identity linked at the configured issuer while OIDC-only
// sign-in is on (deleting it would lock the admin out).
func (s *Service) CheckDeleteLink(ctx context.Context, l Link) error {
	cfg, _, err := s.load(ctx)
	if err != nil {
		return err
	}
	if !cfg.OIDCOnly || l.Issuer != cfg.Issuer {
		return nil
	}
	var n int
	if err := s.st.DB.QueryRowContext(ctx, s.st.Rebind("SELECT COUNT(*) FROM oidc_links WHERE issuer = ? AND id <> ?"),
		cfg.Issuer, l.ID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrLastLink
	}
	return nil
}

// DisableOIDCOnly turns oidc_only off in the stored config (npme reset-admin) and reports whether it was on. It keeps
// every other field as stored and needs no master key.
func DisableOIDCOnly(ctx context.Context, st *store.Store) (bool, error) {
	raw, ok, err := st.KVGet(ctx, configKey)
	if err != nil || !ok {
		return false, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return false, fmt.Errorf("sso: stored config: %w", err)
	}
	var on bool
	if v, ok := m["oidc_only"]; !ok || json.Unmarshal(v, &on) != nil || !on {
		return false, nil
	}
	m["oidc_only"] = json.RawMessage("false")
	b, err := json.Marshal(m)
	if err != nil {
		return false, err
	}
	return true, st.KVSet(ctx, configKey, string(b))
}
