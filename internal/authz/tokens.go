package authz

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

var (
	ErrGrantExceedsOwn = errors.New("grant exceeds the creator's own grants")
	ErrNoGrants        = errors.New("token needs at least one grant")
	ErrInvalidGrant    = errors.New("invalid grant: unknown resource kind or empty resource id")
	ErrTokenInvalid    = errors.New("invalid token")
	ErrTokenNotFound   = errors.New("token not found")

	ErrExpiryRequired      = errors.New("a token created by a token needs an expiry")
	ErrExpiryExceedsParent = errors.New("expiry is later than the expiry of the creating token")
	ErrExpiryInPast        = errors.New("expiry is in the past")
)

const (
	TokenKindAPI   = "api"
	TokenKindOAuth = "oauth"
	// TokenKindFleet is the token a managed instance holds for its controller. It has no usable secret, never
	// appears in the tokens list and is managed only by the fleet page.
	TokenKindFleet = "fleet"
)

const (
	tokenPrefix = "npme_"
	idHexLen    = 32
	secretLen   = 43
)

type Token struct {
	ID, Name, CreatedBy string
	CreatedAt           time.Time
	ExpiresAt           *time.Time
	LastUsedAt          *time.Time
	LastUsedIP          string
	Grants              []Grant
	Kind                string `json:"kind"`
	OAuthClientID       string `json:"oauth_client_id,omitempty"`
	// OAuthRedirectURI is the redirect URI the admin approved for an OAuth grant ("" for grants from before v1.1).
	OAuthRedirectURI string `json:"oauth_redirect_uri,omitempty"`
}

type Tokens struct {
	s   *store.Store
	now func() time.Time
}

func NewTokens(s *store.Store, now func() time.Time) *Tokens {
	return &Tokens{s: s, now: now}
}

func hashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// normalize validates scopes and returns de-duplicated grants with Kind "*"
// stored as ID "*".
func normalize(grants []Grant) ([]Grant, error) {
	if len(grants) == 0 {
		return nil, ErrNoGrants
	}
	seen := map[Grant]bool{}
	out := make([]Grant, 0, len(grants))
	for _, g := range grants {
		if _, err := ParseScope(string(g.Scope)); err != nil {
			return nil, err
		}
		switch g.Kind {
		case KindAll:
			g.ID = "*"
		case KindHost, KindSite, KindApp:
			if g.ID == "" {
				return nil, ErrInvalidGrant
			}
		default:
			return nil, ErrInvalidGrant
		}
		if !seen[g] {
			seen[g] = true
			out = append(out, g)
		}
	}
	return out, nil
}

// checkExpiry rejects an expiry in the past. A token created by a token must
// expire, and not later than the creating token.
func (t *Tokens) checkExpiry(creator Principal, expiresAt *time.Time) error {
	if expiresAt != nil && expiresAt.Before(t.now()) {
		return ErrExpiryInPast
	}
	if creator.Kind != PrincipalToken && creator.Kind != PrincipalFleet {
		return nil
	}
	if expiresAt == nil {
		return ErrExpiryRequired
	}
	// Compared in milliseconds, the precision the database stores.
	if creator.ExpiresAt != nil && expiresAt.UnixMilli() > creator.ExpiresAt.UnixMilli() {
		return ErrExpiryExceedsParent
	}
	return nil
}

// rootOf is the root token of a token with this id created by creator: the creator's root when a token creates it,
// else the token itself.
func rootOf(creator Principal, id string) string {
	if creator.Kind == PrincipalToken || creator.Kind == PrincipalFleet {
		return cmp.Or(creator.RootTokenID, creator.TokenID, id)
	}
	return id
}

// Create stores a new token and returns its plaintext, which is shown once.
func (t *Tokens) Create(ctx context.Context, creator Principal, name string, grants []Grant, expiresAt *time.Time) (string, Token, error) {
	grants, err := normalize(grants)
	if err != nil {
		return "", Token{}, err
	}
	for _, g := range grants {
		if !creator.Covers(g) {
			return "", Token{}, ErrGrantExceedsOwn
		}
	}
	if err := t.checkExpiry(creator, expiresAt); err != nil {
		return "", Token{}, err
	}

	uid, err := uuid.NewV7()
	if err != nil {
		return "", Token{}, err
	}
	id := hex.EncodeToString(uid[:])
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", Token{}, err
	}
	secret := base64.RawURLEncoding.EncodeToString(raw)

	created := t.now().UTC()
	var exp any
	if expiresAt != nil {
		exp = expiresAt.UTC().UnixMilli()
	}

	tx, err := t.s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", Token{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, t.s.Rebind(
		"INSERT INTO api_tokens (id, name, secret_hash, created_by, created_at, expires_at, root_id) VALUES (?, ?, ?, ?, ?, ?, ?)"),
		id, name, hashSecret(secret), creator.UserID, created.UnixMilli(), exp, rootOf(creator, id)); err != nil {
		return "", Token{}, err
	}
	for _, g := range grants {
		if _, err := tx.ExecContext(ctx, t.s.Rebind(
			"INSERT INTO token_grants (token_id, scope, resource_kind, resource_id) VALUES (?, ?, ?, ?)"),
			id, string(g.Scope), string(g.Kind), g.ID); err != nil {
			return "", Token{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", Token{}, err
	}

	tok := Token{ID: id, Name: name, CreatedBy: creator.UserID, CreatedAt: created, Grants: grants, Kind: TokenKindAPI}
	if expiresAt != nil {
		e := expiresAt.UTC()
		tok.ExpiresAt = &e
	}
	return tokenPrefix + id + "_" + secret, tok, nil
}

// CreateGrant stores an OAuth grant: a token row of kind "oauth" without a usable secret. Access and refresh
// tokens of the grant live in oauth_tokens. The creator must cover every grant and the expiry follows the rules
// of Create. With tx != nil it runs inside that transaction (SQLite has one connection).
func (t *Tokens) CreateGrant(ctx context.Context, tx *sql.Tx, creator Principal, clientID, name string, grants []Grant, expiresAt time.Time) (Token, error) {
	grants, err := normalize(grants)
	if err != nil {
		return Token{}, err
	}
	for _, g := range grants {
		if !creator.Covers(g) {
			return Token{}, ErrGrantExceedsOwn
		}
	}
	if err := t.checkExpiry(creator, &expiresAt); err != nil {
		return Token{}, err
	}
	uid, err := uuid.NewV7()
	if err != nil {
		return Token{}, err
	}
	id := hex.EncodeToString(uid[:])
	// A random value nobody sees: no plaintext matches it, and Authenticate only accepts kind "api" anyway.
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Token{}, err
	}
	created := t.now().UTC()
	own := tx == nil
	if own {
		if tx, err = t.s.DB.BeginTx(ctx, nil); err != nil {
			return Token{}, err
		}
		defer func() { _ = tx.Rollback() }()
	}
	if _, err := tx.ExecContext(ctx, t.s.Rebind(
		"INSERT INTO api_tokens (id, name, secret_hash, created_by, created_at, expires_at, kind, oauth_client_id, root_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"),
		id, name, hashSecret(base64.RawURLEncoding.EncodeToString(raw)), creator.UserID, created.UnixMilli(),
		expiresAt.UTC().UnixMilli(), TokenKindOAuth, clientID, rootOf(creator, id)); err != nil {
		return Token{}, err
	}
	for _, g := range grants {
		if _, err := tx.ExecContext(ctx, t.s.Rebind(
			"INSERT INTO token_grants (token_id, scope, resource_kind, resource_id) VALUES (?, ?, ?, ?)"),
			id, string(g.Scope), string(g.Kind), g.ID); err != nil {
			return Token{}, err
		}
	}
	if own {
		if err := tx.Commit(); err != nil {
			return Token{}, err
		}
	}
	e := expiresAt.UTC()
	return Token{ID: id, Name: name, CreatedBy: creator.UserID, CreatedAt: created, ExpiresAt: &e, Grants: grants,
		Kind: TokenKindOAuth, OAuthClientID: clientID}, nil
}

// CreateFleet stores a fleet token: a row of kind "fleet" without a usable secret, no expiry, root = own id.
// Authenticate never accepts it; fleet code builds its principal with PrincipalFor.
func (t *Tokens) CreateFleet(ctx context.Context, name string, createdBy string, grants []Grant) (Token, error) {
	grants, err := normalize(grants)
	if err != nil {
		return Token{}, err
	}
	uid, err := uuid.NewV7()
	if err != nil {
		return Token{}, err
	}
	id := hex.EncodeToString(uid[:])
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Token{}, err
	}
	created := t.now().UTC()
	tx, err := t.s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Token{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, t.s.Rebind(
		"INSERT INTO api_tokens (id, name, secret_hash, created_by, created_at, expires_at, kind, root_id) VALUES (?, ?, ?, ?, ?, NULL, ?, ?)"),
		id, name, hashSecret(base64.RawURLEncoding.EncodeToString(raw)), createdBy, created.UnixMilli(), TokenKindFleet, id); err != nil {
		return Token{}, err
	}
	for _, g := range grants {
		if _, err := tx.ExecContext(ctx, t.s.Rebind(
			"INSERT INTO token_grants (token_id, scope, resource_kind, resource_id) VALUES (?, ?, ?, ?)"),
			id, string(g.Scope), string(g.Kind), g.ID); err != nil {
			return Token{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Token{}, err
	}
	return Token{ID: id, Name: name, CreatedBy: createdBy, CreatedAt: created, Grants: grants, Kind: TokenKindFleet}, nil
}

// RevokeFleet revokes a fleet token and every token created through it (root_id = the fleet token, OAuth grants
// included). Revoke (the tokens API) refuses fleet tokens.
func (t *Tokens) RevokeFleet(ctx context.Context, id string) error {
	now := t.now().UTC().UnixMilli()
	res, err := t.s.DB.ExecContext(ctx, t.s.Rebind(
		"UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ? AND kind = ?"), now, id, TokenKindFleet)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrTokenNotFound
	}
	_, err = t.s.DB.ExecContext(ctx, t.s.Rebind(
		"UPDATE api_tokens SET revoked_at = ? WHERE root_id = ? AND id <> ? AND revoked_at IS NULL"), now, id, id)
	return err
}

// RevokeAllFleet revokes every fleet token that is not revoked yet and every token created through a fleet token
// (root_id = a fleet token, also an already revoked one). It returns how many fleet tokens it revoked.
func (t *Tokens) RevokeAllFleet(ctx context.Context) (int64, error) {
	now := t.now().UTC().UnixMilli()
	res, err := t.s.DB.ExecContext(ctx, t.s.Rebind(
		"UPDATE api_tokens SET revoked_at = ? WHERE kind = ? AND revoked_at IS NULL"), now, TokenKindFleet)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if _, err := t.s.DB.ExecContext(ctx, t.s.Rebind(
		"UPDATE api_tokens SET revoked_at = ? WHERE kind <> ? AND revoked_at IS NULL AND root_id IN (SELECT id FROM api_tokens WHERE kind = ?)"),
		now, TokenKindFleet, TokenKindFleet); err != nil {
		return n, err
	}
	return n, nil
}

// PrincipalFor loads an active (not revoked, not expired) token row of any kind with its grants and records the
// use like Authenticate. ErrTokenInvalid otherwise. The caller has already verified the secret.
func (t *Tokens) PrincipalFor(ctx context.Context, tokenID, ip string) (Principal, error) {
	var (
		name, createdBy, root string
		expiresAt, revokedAt  sql.NullInt64
	)
	err := t.s.DB.QueryRowContext(ctx, t.s.Rebind(
		"SELECT name, created_by, expires_at, revoked_at, root_id FROM api_tokens WHERE id = ?"), tokenID).
		Scan(&name, &createdBy, &expiresAt, &revokedAt, &root)
	if errors.Is(err, sql.ErrNoRows) {
		return Principal{}, ErrTokenInvalid
	}
	if err != nil {
		return Principal{}, err
	}
	now := t.now().UTC().UnixMilli()
	if revokedAt.Valid || (expiresAt.Valid && expiresAt.Int64 <= now) {
		return Principal{}, ErrTokenInvalid
	}
	grants, err := t.loadGrants(ctx, tokenID)
	if err != nil {
		return Principal{}, err
	}
	if _, err := t.s.DB.ExecContext(ctx, t.s.Rebind(
		"UPDATE api_tokens SET last_used_at = ?, last_used_ip = ? WHERE id = ?"), now, ip, tokenID); err != nil {
		return Principal{}, err
	}
	p := Principal{Kind: PrincipalToken, UserID: createdBy, TokenID: tokenID, RootTokenID: cmp.Or(root, tokenID), Label: name, Grants: grants}
	if expiresAt.Valid {
		e := time.UnixMilli(expiresAt.Int64).UTC()
		p.ExpiresAt = &e
	}
	return p, nil
}

func parseToken(plaintext string) (id, secret string, ok bool) {
	if len(plaintext) != len(tokenPrefix)+idHexLen+1+secretLen || !strings.HasPrefix(plaintext, tokenPrefix) {
		return "", "", false
	}
	rest := plaintext[len(tokenPrefix):]
	id, secret = rest[:idHexLen], rest[idHexLen+1:]
	if rest[idHexLen] != '_' {
		return "", "", false
	}
	if _, err := hex.DecodeString(id); err != nil || id != strings.ToLower(id) {
		return "", "", false
	}
	return id, secret, true
}

func (t *Tokens) loadGrants(ctx context.Context, id string) ([]Grant, error) {
	rows, err := t.s.DB.QueryContext(ctx, t.s.Rebind(
		"SELECT scope, resource_kind, resource_id FROM token_grants WHERE token_id = ? ORDER BY scope, resource_kind, resource_id"), id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Grant
	for rows.Next() {
		var g Grant
		var scope, kind string
		if err := rows.Scan(&scope, &kind, &g.ID); err != nil {
			return nil, err
		}
		g.Scope, g.Kind = Scope(scope), ResourceKind(kind)
		out = append(out, g)
	}
	return out, rows.Err()
}

// Authenticate checks the plaintext token and records the use.
func (t *Tokens) Authenticate(ctx context.Context, plaintext, ip string) (Principal, error) {
	id, secret, ok := parseToken(plaintext)
	if !ok {
		return Principal{}, ErrTokenInvalid
	}
	var (
		name, hash, createdBy, root string
		expiresAt, revokedAt        sql.NullInt64
	)
	err := t.s.DB.QueryRowContext(ctx, t.s.Rebind(
		"SELECT name, secret_hash, created_by, expires_at, revoked_at, root_id FROM api_tokens WHERE id = ? AND kind = 'api'"), id).
		Scan(&name, &hash, &createdBy, &expiresAt, &revokedAt, &root)
	if errors.Is(err, sql.ErrNoRows) {
		return Principal{}, ErrTokenInvalid
	}
	if err != nil {
		return Principal{}, err
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(hashSecret(secret))) != 1 {
		return Principal{}, ErrTokenInvalid
	}
	now := t.now().UTC().UnixMilli()
	if revokedAt.Valid || (expiresAt.Valid && expiresAt.Int64 <= now) {
		return Principal{}, ErrTokenInvalid
	}
	grants, err := t.loadGrants(ctx, id)
	if err != nil {
		return Principal{}, err
	}
	if _, err := t.s.DB.ExecContext(ctx, t.s.Rebind(
		"UPDATE api_tokens SET last_used_at = ?, last_used_ip = ? WHERE id = ?"), now, ip, id); err != nil {
		return Principal{}, err
	}
	p := Principal{Kind: PrincipalToken, UserID: createdBy, TokenID: id, RootTokenID: cmp.Or(root, id), Label: name, Grants: grants}
	if expiresAt.Valid {
		e := time.UnixMilli(expiresAt.Int64).UTC()
		p.ExpiresAt = &e
	}
	return p, nil
}

// Active checks that the token with this ID can still be used, with the rules of Authenticate: ErrTokenInvalid
// when it is missing, revoked or expired. It does not record a use.
func (t *Tokens) Active(ctx context.Context, id string) error {
	var expiresAt, revokedAt sql.NullInt64
	err := t.s.DB.QueryRowContext(ctx, t.s.Rebind(
		"SELECT expires_at, revoked_at FROM api_tokens WHERE id = ?"), id).Scan(&expiresAt, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrTokenInvalid
	}
	if err != nil {
		return err
	}
	if revokedAt.Valid || (expiresAt.Valid && expiresAt.Int64 <= t.now().UTC().UnixMilli()) {
		return ErrTokenInvalid
	}
	return nil
}

// List returns all tokens that are not revoked, oldest first.
func (t *Tokens) List(ctx context.Context) ([]Token, error) {
	rows, err := t.s.DB.QueryContext(ctx, t.s.Rebind(
		"SELECT id, name, created_by, created_at, expires_at, last_used_at, last_used_ip, kind, oauth_client_id, oauth_redirect_uri FROM api_tokens WHERE revoked_at IS NULL AND kind <> 'fleet' ORDER BY created_at, id"))
	if err != nil {
		return nil, err
	}
	var out []Token
	for rows.Next() {
		var (
			tok       Token
			created   int64
			exp, used sql.NullInt64
			ip        sql.NullString
		)
		if err := rows.Scan(&tok.ID, &tok.Name, &tok.CreatedBy, &created, &exp, &used, &ip, &tok.Kind, &tok.OAuthClientID, &tok.OAuthRedirectURI); err != nil {
			_ = rows.Close()
			return nil, err
		}
		tok.CreatedAt = time.UnixMilli(created).UTC()
		if exp.Valid {
			v := time.UnixMilli(exp.Int64).UTC()
			tok.ExpiresAt = &v
		}
		if used.Valid {
			v := time.UnixMilli(used.Int64).UTC()
			tok.LastUsedAt = &v
		}
		tok.LastUsedIP = ip.String
		out = append(out, tok)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()
	for i := range out {
		if out[i].Grants, err = t.loadGrants(ctx, out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Revoke marks a token as revoked (not fleet tokens, see RevokeFleet). Revoking twice keeps the first time.
func (t *Tokens) Revoke(ctx context.Context, id string) error {
	res, err := t.s.DB.ExecContext(ctx, t.s.Rebind(
		"UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ? AND kind <> 'fleet'"), t.now().UTC().UnixMilli(), id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrTokenNotFound
	}
	return nil
}
