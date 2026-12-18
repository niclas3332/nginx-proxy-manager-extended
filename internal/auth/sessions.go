package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	sessionLifetime    = 7 * 24 * time.Hour
	sessionIdleTimeout = 24 * time.Hour
)

var ErrSessionInvalid = errors.New("session invalid or expired")

type Session struct {
	ID         string
	UserID     string
	IP         string
	UserAgent  string
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
}

type Sessions struct {
	s   *store.Store
	now func() time.Time
}

func NewSessions(s *store.Store, now func() time.Time) *Sessions {
	return &Sessions{s: s, now: now}
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Create stores a new session and returns the raw token. Only its SHA-256 is stored.
func (x *Sessions) Create(ctx context.Context, userID, ip, ua string) (string, Session, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", Session{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	id, err := uuid.NewV7()
	if err != nil {
		return "", Session{}, err
	}
	now := x.now().UTC()
	sess := Session{
		ID: id.String(), UserID: userID, IP: ip, UserAgent: ua,
		CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(sessionLifetime),
	}
	_, err = x.s.DB.ExecContext(ctx, x.s.Rebind(
		"INSERT INTO sessions (id, token_hash, user_id, ip, user_agent, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"),
		sess.ID, hashToken(token), userID, ip, ua, now.UnixMilli(), now.UnixMilli(), sess.ExpiresAt.UnixMilli())
	if err != nil {
		return "", Session{}, err
	}
	return token, sess, nil
}

// Lookup returns the session for a token and slides its idle timeout.
func (x *Sessions) Lookup(ctx context.Context, token string) (Session, error) {
	var (
		sess                      Session
		created, lastSeen, expiry int64
	)
	err := x.s.DB.QueryRowContext(ctx, x.s.Rebind(
		"SELECT id, user_id, ip, user_agent, created_at, last_seen_at, expires_at FROM sessions WHERE token_hash = ?"),
		hashToken(token)).Scan(&sess.ID, &sess.UserID, &sess.IP, &sess.UserAgent, &created, &lastSeen, &expiry)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrSessionInvalid
	}
	if err != nil {
		return Session{}, err
	}
	now := x.now().UTC()
	sess.CreatedAt = time.UnixMilli(created).UTC()
	sess.LastSeenAt = time.UnixMilli(lastSeen).UTC()
	sess.ExpiresAt = time.UnixMilli(expiry).UTC()
	if now.After(sess.ExpiresAt) || now.Sub(sess.LastSeenAt) > sessionIdleTimeout {
		return Session{}, ErrSessionInvalid
	}
	if _, err := x.s.DB.ExecContext(ctx, x.s.Rebind("UPDATE sessions SET last_seen_at = ? WHERE id = ?"),
		now.UnixMilli(), sess.ID); err != nil {
		return Session{}, err
	}
	sess.LastSeenAt = now
	return sess, nil
}

// Active reports whether the session with sessionID exists for userID and is neither expired nor idle too long.
// Unlike Lookup it takes the ID, not the cookie token, and does not touch last_seen_at.
func (x *Sessions) Active(ctx context.Context, sessionID, userID string) (bool, error) {
	var owner string
	var lastSeen, expiry int64
	err := x.s.DB.QueryRowContext(ctx, x.s.Rebind("SELECT user_id, last_seen_at, expires_at FROM sessions WHERE id = ?"),
		sessionID).Scan(&owner, &lastSeen, &expiry)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	now := x.now().UTC()
	return owner == userID && !now.After(time.UnixMilli(expiry).UTC()) &&
		now.Sub(time.UnixMilli(lastSeen).UTC()) <= sessionIdleTimeout, nil
}

func (x *Sessions) Revoke(ctx context.Context, sessionID string) error {
	_, err := x.s.DB.ExecContext(ctx, x.s.Rebind("DELETE FROM sessions WHERE id = ?"), sessionID)
	return err
}

func (x *Sessions) RevokeAllForUser(ctx context.Context, userID string) error {
	_, err := x.s.DB.ExecContext(ctx, x.s.Rebind("DELETE FROM sessions WHERE user_id = ?"), userID)
	return err
}

// DeleteExpired deletes sessions past their absolute lifetime or idle longer than the idle timeout and returns
// how many it deleted. Lookup already rejects them; this only keeps the table small.
func (x *Sessions) DeleteExpired(ctx context.Context) (int64, error) {
	now := x.now().UTC()
	res, err := x.s.DB.ExecContext(ctx, x.s.Rebind("DELETE FROM sessions WHERE expires_at < ? OR last_seen_at < ?"),
		now.UnixMilli(), now.Add(-sessionIdleTimeout).UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
