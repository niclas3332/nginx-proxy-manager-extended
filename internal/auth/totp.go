package auth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	totpIssuer = "npme"
	totpPeriod = 30
)

var (
	ErrTOTPInvalid     = errors.New("invalid TOTP code")
	ErrTOTPReplay      = errors.New("TOTP code already used")
	ErrTOTPNotEnrolled = errors.New("TOTP is not enrolled")

	ErrTOTPAlreadyEnabled = errors.New("TOTP is already enabled")
)

type TOTP struct {
	s   *store.Store
	box *secretbox.Box
	now func() time.Time
}

func NewTOTP(s *store.Store, box *secretbox.Box, now func() time.Time) *TOTP {
	return &TOTP{s: s, box: box, now: now}
}

func totpAAD(userID string) string { return "users.totp_secret:" + userID }

// BeginEnroll generates a secret and stores it encrypted. TOTP stays disabled until ConfirmEnroll.
// It fails with ErrTOTPAlreadyEnabled if TOTP is on; call Disable first.
func (t *TOTP) BeginEnroll(ctx context.Context, userID, username string) (string, string, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      totpIssuer,
		AccountName: username,
		Period:      totpPeriod,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		return "", "", err
	}
	sealed, err := t.box.Seal([]byte(key.Secret()), totpAAD(userID))
	if err != nil {
		return "", "", err
	}
	res, err := t.s.DB.ExecContext(ctx, t.s.Rebind(
		"UPDATE users SET totp_secret_enc = ?, totp_last_step = 0 WHERE id = ? AND totp_enabled = 0"), sealed, userID)
	if err != nil {
		return "", "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var enabled int
		err := t.s.DB.QueryRowContext(ctx, t.s.Rebind("SELECT totp_enabled FROM users WHERE id = ?"), userID).Scan(&enabled)
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", ErrNotFound
		}
		if err != nil {
			return "", "", err
		}
		return "", "", ErrTOTPAlreadyEnabled
	}
	return key.Secret(), key.URL(), nil
}

// load returns the decrypted secret and whether TOTP is enabled.
func (t *TOTP) load(ctx context.Context, userID string) (string, bool, error) {
	var (
		sealed  sql.NullString
		enabled int
	)
	err := t.s.DB.QueryRowContext(ctx, t.s.Rebind("SELECT totp_secret_enc, totp_enabled FROM users WHERE id = ?"),
		userID).Scan(&sealed, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, ErrNotFound
	}
	if err != nil {
		return "", false, err
	}
	if !sealed.Valid || sealed.String == "" {
		return "", false, ErrTOTPNotEnrolled
	}
	secret, err := t.box.Open(sealed.String, totpAAD(userID))
	if err != nil {
		return "", false, err
	}
	return string(secret), enabled != 0, nil
}

// matchStep returns the time step (now-1, now, now+1) whose code equals the given one.
func (t *TOTP) matchStep(secret, code string) (int64, error) {
	now := t.now().UTC()
	opts := totp.ValidateOpts{Period: totpPeriod, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}
	matched := int64(-1)
	for d := -1; d <= 1; d++ {
		at := now.Add(time.Duration(d*totpPeriod) * time.Second)
		want, err := totp.GenerateCodeCustom(secret, at, opts)
		if err != nil {
			return 0, err
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			matched = at.Unix() / totpPeriod
		}
	}
	if matched < 0 {
		return 0, ErrTOTPInvalid
	}
	return matched, nil
}

// consume checks the code and atomically stores its step; a step <= the stored one is a replay.
func (t *TOTP) consume(ctx context.Context, userID, secret, code string) error {
	step, err := t.matchStep(secret, code)
	if err != nil {
		return err
	}
	res, err := t.s.DB.ExecContext(ctx, t.s.Rebind(
		"UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?"), step, userID, step)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrTOTPReplay
	}
	return nil
}

// ConfirmEnroll enables TOTP after the user proved they hold the secret.
func (t *TOTP) ConfirmEnroll(ctx context.Context, userID, code string) error {
	secret, _, err := t.load(ctx, userID)
	if err != nil {
		return err
	}
	if err := t.consume(ctx, userID, secret, code); err != nil {
		return err
	}
	_, err = t.s.DB.ExecContext(ctx, t.s.Rebind("UPDATE users SET totp_enabled = 1 WHERE id = ?"), userID)
	return err
}

func (t *TOTP) Verify(ctx context.Context, userID, code string) error {
	secret, enabled, err := t.load(ctx, userID)
	if err != nil {
		return err
	}
	if !enabled {
		return ErrTOTPNotEnrolled
	}
	return t.consume(ctx, userID, secret, code)
}

// Disable verifies the code, then removes the secret and turns TOTP off.
func (t *TOTP) Disable(ctx context.Context, userID, code string) error {
	if err := t.Verify(ctx, userID, code); err != nil {
		return err
	}
	_, err := t.s.DB.ExecContext(ctx, t.s.Rebind(
		"UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL, totp_last_step = 0 WHERE id = ?"), userID)
	return err
}
