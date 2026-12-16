package auth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

var (
	ErrUsernameTaken = errors.New("username already taken")
	ErrNotFound      = errors.New("not found")
)

type User struct {
	ID          string
	Username    string
	TOTPEnabled bool
	CreatedAt   time.Time
}

type Users struct {
	s *store.Store
}

func NewUsers(s *store.Store) *Users { return &Users{s: s} }

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Create stores a new user. The username is trimmed and lowercased.
func (u *Users) Create(ctx context.Context, username, password string) (User, error) {
	if err := checkPassword(password); err != nil {
		return User{}, err
	}
	hash, err := HashPassword(ctx, password)
	if err != nil {
		return User{}, err
	}
	return u.insert(ctx, u.s.DB, username, hash)
}

func (u *Users) insert(ctx context.Context, db execer, username, hash string) (User, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return User{}, err
	}
	now := time.Now().UTC().UnixMilli()
	username = strings.ToLower(strings.TrimSpace(username))
	_, err = db.ExecContext(ctx, u.s.Rebind(
		"INSERT INTO users (id, username, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?)"),
		id.String(), username, hash, now, now)
	if store.IsUniqueViolation(err) {
		return User{}, ErrUsernameTaken
	}
	if err != nil {
		return User{}, err
	}
	return User{ID: id.String(), Username: username, CreatedAt: time.UnixMilli(now).UTC()}, nil
}

func scanUser(row *sql.Row) (User, string, error) {
	var (
		usr     User
		hash    string
		enabled int
		created int64
	)
	err := row.Scan(&usr.ID, &usr.Username, &hash, &enabled, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, "", ErrNotFound
	}
	if err != nil {
		return User{}, "", err
	}
	usr.TOTPEnabled = enabled != 0
	usr.CreatedAt = time.UnixMilli(created).UTC()
	return usr, hash, nil
}

const userColumns = "SELECT id, username, password_hash, totp_enabled, created_at FROM users WHERE "

// GetByUsername returns the user and its password hash.
func (u *Users) GetByUsername(ctx context.Context, username string) (User, string, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	return scanUser(u.s.DB.QueryRowContext(ctx, u.s.Rebind(userColumns+"username = ?"), username))
}

func (u *Users) GetByID(ctx context.Context, id string) (User, error) {
	usr, _, err := scanUser(u.s.DB.QueryRowContext(ctx, u.s.Rebind(userColumns+"id = ?"), id))
	return usr, err
}

// SetPassword replaces the password of a user and deletes all sessions of the
// user in the same transaction. It returns ErrPasswordTooShort for short
// passwords and ErrNotFound for unknown users.
func (u *Users) SetPassword(ctx context.Context, id, password string) error {
	if err := checkPassword(password); err != nil {
		return err
	}
	// argon2 runs before the transaction, so the transaction stays short.
	hash, err := HashPassword(ctx, password)
	if err != nil {
		return err
	}
	tx, err := u.s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, u.s.Rebind(
		"UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?"),
		hash, time.Now().UTC().UnixMilli(), id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, u.s.Rebind("DELETE FROM sessions WHERE user_id = ?"), id); err != nil {
		return err
	}
	return tx.Commit()
}

func (u *Users) Count(ctx context.Context) (int, error) {
	var n int
	err := u.s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&n)
	return n, err
}
