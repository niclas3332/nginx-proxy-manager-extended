package sso

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// Link binds an OIDC identity (issuer, subject) to an account.
type Link struct {
	ID, UserID, Issuer, Subject, Label string
	CreatedAt, LastLoginAt             time.Time // LastLoginAt is zero before the first sign-in
}

const linkColumns = "id, user_id, issuer, subject, label, created_at, last_login_at"

type scanner interface{ Scan(dest ...any) error }

func scanLink(r scanner) (Link, error) {
	var l Link
	var created, last int64
	if err := r.Scan(&l.ID, &l.UserID, &l.Issuer, &l.Subject, &l.Label, &created, &last); err != nil {
		return Link{}, err
	}
	l.CreatedAt = time.UnixMilli(created).UTC()
	if last != 0 {
		l.LastLoginAt = time.UnixMilli(last).UTC()
	}
	return l, nil
}

func (s *Service) linkWhere(ctx context.Context, where string, args ...any) (Link, error) {
	l, err := scanLink(s.st.DB.QueryRowContext(ctx, s.st.Rebind("SELECT "+linkColumns+" FROM oidc_links WHERE "+where), args...))
	if errors.Is(err, sql.ErrNoRows) {
		return Link{}, ErrNotLinked
	}
	return l, err
}

// FindLink returns the link of (issuer, subject); ErrNotLinked when there is none.
func (s *Service) FindLink(ctx context.Context, issuer, subject string) (Link, error) {
	return s.linkWhere(ctx, "issuer = ? AND subject = ?", issuer, subject)
}

// AddLink links the identity of r to userID. The same identity linked to the same user again returns the existing
// link (created false); linked to another user it is an error.
func (s *Service) AddLink(ctx context.Context, userID string, r Result) (Link, bool, error) {
	if r.Issuer == "" || r.Subject == "" {
		return Link{}, false, fmt.Errorf("sso: link without identity")
	}
	u, err := uuid.NewV7()
	if err != nil {
		return Link{}, false, err
	}
	l := Link{ID: u.String(), UserID: userID, Issuer: r.Issuer, Subject: r.Subject, Label: r.Label,
		CreatedAt: time.UnixMilli(s.now().UnixMilli()).UTC()}
	_, err = s.st.DB.ExecContext(ctx, s.st.Rebind("INSERT INTO oidc_links ("+linkColumns+") VALUES (?, ?, ?, ?, ?, ?, 0)"),
		l.ID, l.UserID, l.Issuer, l.Subject, l.Label, l.CreatedAt.UnixMilli())
	if store.IsUniqueViolation(err) {
		old, ferr := s.FindLink(ctx, r.Issuer, r.Subject)
		if ferr != nil {
			return Link{}, false, ferr
		}
		if old.UserID != userID {
			return Link{}, false, fmt.Errorf("sso: identity is linked to another account")
		}
		return old, false, nil
	}
	if err != nil {
		return Link{}, false, err
	}
	return l, true, nil
}

// TouchLink stores the time of a sign-in with the link.
func (s *Service) TouchLink(ctx context.Context, id string) error {
	_, err := s.st.DB.ExecContext(ctx, s.st.Rebind("UPDATE oidc_links SET last_login_at = ? WHERE id = ?"), s.now().UnixMilli(), id)
	return err
}

// Links returns all links, newest first.
func (s *Service) Links(ctx context.Context) ([]Link, error) {
	rows, err := s.st.DB.QueryContext(ctx, "SELECT "+linkColumns+" FROM oidc_links ORDER BY created_at DESC, id DESC")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	list := []Link{}
	for rows.Next() {
		l, err := scanLink(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, l)
	}
	return list, rows.Err()
}

// DeleteLink deletes the link with id and returns it; ErrNotLinked when there is none.
func (s *Service) DeleteLink(ctx context.Context, id string) (Link, error) {
	l, err := s.linkWhere(ctx, "id = ?", id)
	if err != nil {
		return Link{}, err
	}
	res, err := s.st.DB.ExecContext(ctx, s.st.Rebind("DELETE FROM oidc_links WHERE id = ?"), id)
	if err != nil {
		return Link{}, err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return Link{}, ErrNotLinked
	}
	return l, nil
}

// Link returns the link with id; ErrNotLinked when there is none.
func (s *Service) Link(ctx context.Context, id string) (Link, error) {
	return s.linkWhere(ctx, "id = ?", id)
}
