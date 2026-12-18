package auth

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// ResetAdmin gives the admin account (the only user: the oldest by created_at) a new password, turns TOTP off,
// deletes its passkeys, OIDC links and ends all its sessions, and revokes every OAuth grant (MCP clients) with
// its access and refresh tokens, in one transaction. API tokens stay unless o.RevokeTokens is set. With
// o.AdminPortOnly nothing of the account changes (password is ignored, the returned User is empty): only the
// tokens are revoked when o.RevokeTokens is set. It returns ErrNotFound when no user exists.
// It needs no master key: the sealed TOTP secret is deleted, not decrypted.
func ResetAdmin(ctx context.Context, s *store.Store, password string, o ResetOptions) (User, error) {
	if o.AdminPortOnly {
		if o.RevokeTokens {
			err := revokeAPITokens(ctx, s)
			return User{}, err
		}
		return User{}, nil
	}
	if err := checkPassword(password); err != nil {
		return User{}, err
	}
	// argon2 runs before the transaction, so the transaction stays short.
	hash, err := HashPassword(ctx, password)
	if err != nil {
		return User{}, err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer func() { _ = tx.Rollback() }()

	// The write comes first: SQLite then takes the write lock at once (waiting up to the busy timeout while a
	// running server writes) instead of failing on a lock upgrade after a read.
	const admin = "(SELECT id FROM users ORDER BY created_at, id LIMIT 1)"
	res, err := tx.ExecContext(ctx, s.Rebind(
		"UPDATE users SET password_hash = ?, totp_enabled = 0, totp_secret_enc = NULL, totp_last_step = 0, updated_at = ? WHERE id = "+admin),
		hash, time.Now().UTC().UnixMilli())
	if err != nil {
		return User{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return User{}, err
	} else if n == 0 {
		return User{}, ErrNotFound
	}
	var (
		u       User
		created int64
	)
	err = tx.QueryRowContext(ctx, "SELECT id, username, created_at FROM users WHERE id = "+admin).Scan(&u.ID, &u.Username, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	u.CreatedAt = time.UnixMilli(created).UTC()
	for _, q := range []string{"DELETE FROM passkeys WHERE user_id = ?", "DELETE FROM oidc_links WHERE user_id = ?", "DELETE FROM sessions WHERE user_id = ?"} {
		if _, err := tx.ExecContext(ctx, s.Rebind(q), u.ID); err != nil {
			return User{}, err
		}
	}
	// An attacker with the old password could have approved an own MCP client: end every grant like the links.
	if _, err := tx.ExecContext(ctx, s.Rebind("UPDATE api_tokens SET revoked_at = ? WHERE kind = 'oauth' AND revoked_at IS NULL"),
		time.Now().UTC().UnixMilli()); err != nil {
		return User{}, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM oauth_tokens"); err != nil {
		return User{}, err
	}
	if o.RevokeTokens {
		if _, err := tx.ExecContext(ctx, s.Rebind("UPDATE api_tokens SET revoked_at = ? WHERE kind = 'api' AND revoked_at IS NULL"),
			time.Now().UTC().UnixMilli()); err != nil {
			return User{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return User{}, err
	}
	return u, nil
}

// ResetOptions are the opt-in parts of ResetAdmin.
type ResetOptions struct {
	// AdminPortOnly leaves the account alone (no new password, TOTP, passkeys, links, sessions or grants).
	AdminPortOnly bool
	// RevokeTokens also revokes every API token (kind "api"; OAuth grants are revoked by a full reset anyway).
	RevokeTokens bool
}

func revokeAPITokens(ctx context.Context, s *store.Store) error {
	_, err := s.DB.ExecContext(ctx, s.Rebind("UPDATE api_tokens SET revoked_at = ? WHERE kind = 'api' AND revoked_at IS NULL"),
		time.Now().UTC().UnixMilli())
	return err
}
