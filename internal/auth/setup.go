package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	setupCodeKey      = "setup.code_hash"
	setupCodeAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
)

var (
	ErrAlreadyClaimed   = errors.New("instance is already claimed")
	ErrInvalidSetupCode = errors.New("invalid setup code")
)

type Setup struct {
	s *store.Store
	u *Users
}

func NewSetup(s *store.Store, u *Users) *Setup { return &Setup{s: s, u: u} }

// Claimed reports whether an admin account exists.
func (st *Setup) Claimed(ctx context.Context) (bool, error) {
	n, err := st.u.Count(ctx)
	return n > 0, err
}

// RotateCode generates a new one-time setup code (XXXX-XXXX-XXXX), stores its
// SHA-256 hash and returns the plain code. It fails once the instance is claimed.
func (st *Setup) RotateCode(ctx context.Context) (string, error) {
	claimed, err := st.Claimed(ctx)
	if err != nil {
		return "", err
	}
	if claimed {
		return "", ErrAlreadyClaimed
	}
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	var b strings.Builder
	for i, v := range raw {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		// 256 % 31 != 0 gives a negligible bias; acceptable for a 60-bit one-time code.
		b.WriteByte(setupCodeAlphabet[int(v)%len(setupCodeAlphabet)])
	}
	code := b.String()
	if err := st.s.KVSet(ctx, setupCodeKey, hashCode(normalizeCode(code))); err != nil {
		return "", err
	}
	return code, nil
}

func normalizeCode(code string) string {
	code = strings.ToUpper(code)
	return strings.NewReplacer("-", "", " ", "").Replace(code)
}

func hashCode(normalized string) string {
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}

// Claim verifies the setup code and creates the admin user in one transaction.
func (st *Setup) Claim(ctx context.Context, code, username, password string) (User, error) {
	// Cheap check first, so a claimed instance never runs argon2; the transaction checks again.
	claimed, err := st.Claimed(ctx)
	if err != nil {
		return User{}, err
	}
	if claimed {
		return User{}, ErrAlreadyClaimed
	}
	if err := checkPassword(password); err != nil {
		return User{}, err
	}
	hash, err := HashPassword(ctx, password)
	if err != nil {
		return User{}, err
	}

	tx, err := st.s.DB.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer func() { _ = tx.Rollback() }()

	// FOR UPDATE serializes parallel claims on PostgreSQL; SQLite has one connection.
	query := "SELECT value FROM kv WHERE key = ?"
	if st.s.Dialect == config.DriverPostgres {
		query += " FOR UPDATE"
	}
	var stored string
	err = tx.QueryRowContext(ctx, st.s.Rebind(query), setupCodeKey).Scan(&stored)
	hasCode := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return User{}, err
	}

	var n int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&n); err != nil {
		return User{}, err
	}
	if n > 0 {
		return User{}, ErrAlreadyClaimed
	}
	if !hasCode {
		return User{}, ErrInvalidSetupCode
	}
	got := hashCode(normalizeCode(code))
	if subtle.ConstantTimeCompare([]byte(got), []byte(stored)) != 1 {
		return User{}, ErrInvalidSetupCode
	}

	user, err := st.u.insert(ctx, tx, username, hash)
	if err != nil {
		return User{}, err
	}
	if _, err := tx.ExecContext(ctx, st.s.Rebind("DELETE FROM kv WHERE key = ?"), setupCodeKey); err != nil {
		return User{}, err
	}
	// A new instance starts the setup wizard; instances claimed before it existed have no key (completed).
	wizard, err := wizardValue(WizardState{Status: WizardInProgress})
	if err != nil {
		return User{}, err
	}
	if err := st.s.KVSetTx(ctx, tx, WizardKey, wizard); err != nil {
		return User{}, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, err
	}
	return user, nil
}

// CheckCode verifies the setup code without claiming (the restore before the claim, P18): ErrAlreadyClaimed once an
// admin exists, ErrInvalidSetupCode for a wrong or missing code.
func (st *Setup) CheckCode(ctx context.Context, code string) error {
	claimed, err := st.Claimed(ctx)
	if err != nil {
		return err
	}
	if claimed {
		return ErrAlreadyClaimed
	}
	stored, ok, err := st.s.KVGet(ctx, setupCodeKey)
	if err != nil {
		return err
	}
	got := hashCode(normalizeCode(code))
	if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(stored)) != 1 {
		return ErrInvalidSetupCode
	}
	return nil
}
