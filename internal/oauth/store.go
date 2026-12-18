package oauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// activeGrant is the SQL condition of an OAuth grant that is neither revoked nor expired (one ? = now in ms).
const activeGrant = "t.kind = 'oauth' AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > ?)"

func (s *Service) insertDCR(ctx context.Context, c Client, ip string) error {
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return err
	}
	_, err = s.st.DB.ExecContext(ctx, s.st.Rebind(
		"INSERT INTO oauth_clients (id, kind, name, client_uri, redirect_uris, created_at, created_ip) VALUES (?, ?, ?, ?, ?, ?, ?)"),
		c.ID, KindDCR, c.Name, c.ClientURI, string(uris), c.CreatedAt.UnixMilli(), ip)
	return err
}

func (s *Service) countDCR(ctx context.Context) (int, error) {
	var n int
	err := s.st.DB.QueryRowContext(ctx, s.st.Rebind("SELECT COUNT(*) FROM oauth_clients WHERE kind = ?"), KindDCR).Scan(&n)
	return n, err
}

// dcrClient loads a DCR client row; ok false when there is none.
func (s *Service) dcrClient(ctx context.Context, id string) (Client, bool, error) {
	var (
		c             Client
		uris          string
		created, used int64
	)
	err := s.st.DB.QueryRowContext(ctx, s.st.Rebind(
		"SELECT id, kind, name, client_uri, redirect_uris, created_at, last_used_at FROM oauth_clients WHERE id = ? AND kind = ?"),
		id, KindDCR).Scan(&c.ID, &c.Kind, &c.Name, &c.ClientURI, &uris, &created, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return Client{}, false, nil
	}
	if err != nil {
		return Client{}, false, err
	}
	if err := json.Unmarshal([]byte(uris), &c.RedirectURIs); err != nil {
		return Client{}, false, err
	}
	c.CreatedAt, c.LastUsedAt = msTime(created), msTime(used)
	return c, true, nil
}

func (s *Service) listClients(ctx context.Context) ([]Client, error) {
	rows, err := s.st.DB.QueryContext(ctx, s.st.Rebind(
		"SELECT c.id, c.kind, c.name, c.client_uri, c.redirect_uris, c.created_at, c.last_used_at, "+
			"(SELECT COUNT(*) FROM api_tokens t WHERE t.oauth_client_id = c.id AND "+activeGrant+") "+
			"FROM oauth_clients c ORDER BY c.created_at, c.id"), s.now().UTC().UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Client{}
	for rows.Next() {
		var (
			c             Client
			uris          string
			created, used int64
		)
		if err := rows.Scan(&c.ID, &c.Kind, &c.Name, &c.ClientURI, &uris, &created, &used, &c.ActiveGrants); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(uris), &c.RedirectURIs); err != nil {
			return nil, err
		}
		c.CreatedAt, c.LastUsedAt, c.Verified = msTime(created), msTime(used), c.Kind == KindCIMD
		out = append(out, c)
	}
	return out, rows.Err()
}

// deleteClient revokes the client's grants, removes their access and refresh tokens and deletes the row, in one
// transaction. found is false when there is no client row.
func (s *Service) deleteClient(ctx context.Context, id string) (revoked int, found bool, err error) {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, s.st.Rebind("DELETE FROM oauth_clients WHERE id = ?"), id)
	if err != nil {
		return 0, false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return 0, false, err
	}
	if _, err := tx.ExecContext(ctx, s.st.Rebind(
		"DELETE FROM oauth_tokens WHERE grant_id IN (SELECT id FROM api_tokens WHERE kind = 'oauth' AND oauth_client_id = ?)"), id); err != nil {
		return 0, false, err
	}
	res, err = tx.ExecContext(ctx, s.st.Rebind(
		"UPDATE api_tokens SET revoked_at = ? WHERE kind = 'oauth' AND oauth_client_id = ? AND revoked_at IS NULL"),
		s.now().UTC().UnixMilli(), id)
	if err != nil {
		return 0, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, false, err
	}
	return int(n), true, tx.Commit()
}

// msTime converts unix ms to UTC; 0 stays the zero time.
func msTime(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}
