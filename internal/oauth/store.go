package oauth

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// activeGrant is the SQL condition of an OAuth grant that is neither revoked nor expired (one ? = now in ms).
const activeGrant = "t.kind = 'oauth' AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > ?)"

// insertClient stores a DCR or confidential client row; secretHash is "" for DCR clients.
func (s *Service) insertClient(ctx context.Context, c Client, secretHash, ip string) error {
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return err
	}
	_, err = s.st.DB.ExecContext(ctx, s.st.Rebind(
		"INSERT INTO oauth_clients (id, kind, name, client_uri, redirect_uris, created_at, created_ip, secret_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"),
		c.ID, c.Kind, c.Name, c.ClientURI, string(uris), c.CreatedAt.UnixMilli(), ip, secretHash)
	return err
}

// clientSecretHash returns the stored secret hash of a confidential client; confidential is false for every other
// client ID (DCR, CIMD, unknown).
func (s *Service) clientSecretHash(ctx context.Context, id string) (hash string, confidential bool, err error) {
	if id == "" || len(id) > 64 || strings.HasPrefix(id, "https://") {
		return "", false, nil
	}
	err = s.st.DB.QueryRowContext(ctx, s.st.Rebind("SELECT secret_hash FROM oauth_clients WHERE id = ? AND kind = ?"),
		id, KindConfidential).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return hash, err == nil, err
}

func (s *Service) countDCR(ctx context.Context) (int, error) {
	var n int
	err := s.st.DB.QueryRowContext(ctx, s.st.Rebind("SELECT COUNT(*) FROM oauth_clients WHERE kind = ?"), KindDCR).Scan(&n)
	return n, err
}

// storedClient loads a DCR or confidential client row; ok false when there is none.
func (s *Service) storedClient(ctx context.Context, id string) (Client, bool, error) {
	var (
		c             Client
		uris          string
		created, used int64
	)
	err := s.st.DB.QueryRowContext(ctx, s.st.Rebind(
		"SELECT id, kind, name, client_uri, redirect_uris, created_at, last_used_at FROM oauth_clients WHERE id = ? AND kind IN (?, ?)"),
		id, KindDCR, KindConfidential).Scan(&c.ID, &c.Kind, &c.Name, &c.ClientURI, &uris, &created, &used)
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
// transaction. found is false when there is no client row. covers (nil = no check) must allow every grant of the
// client's active grants, else authz.ErrGrantExceedsOwn and nothing changes; the check runs after the row is deleted
// in the same transaction, so a grant created at the same moment is either seen by the check or created after the
// delete (a new approval).
func (s *Service) deleteClient(ctx context.Context, id string, covers func(authz.Grant) bool) (revoked int, found bool, err error) {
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
	if covers != nil {
		if err := s.checkClientGrants(ctx, tx, id, covers); err != nil {
			return 0, false, err
		}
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

// checkClientGrants returns authz.ErrGrantExceedsOwn when covers refuses a grant of an active grant of the client.
func (s *Service) checkClientGrants(ctx context.Context, tx *sql.Tx, clientID string, covers func(authz.Grant) bool) error {
	rows, err := tx.QueryContext(ctx, s.st.Rebind(
		"SELECT g.scope, g.resource_kind, g.resource_id FROM token_grants g JOIN api_tokens t ON t.id = g.token_id "+
			"WHERE t.oauth_client_id = ? AND "+activeGrant), clientID, s.now().UTC().UnixMilli())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var scope, kind, rid string
		if err := rows.Scan(&scope, &kind, &rid); err != nil {
			return err
		}
		if !covers(authz.Grant{Scope: authz.Scope(scope), Kind: authz.ResourceKind(kind), ID: rid}) {
			return authz.ErrGrantExceedsOwn
		}
	}
	return rows.Err()
}

// msTime converts unix ms to UTC; 0 stays the zero time.
func msTime(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

// querier is *sql.DB or *sql.Tx.
type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// countActiveGrants counts OAuth grants that are neither revoked nor expired.
func (s *Service) countActiveGrants(ctx context.Context, q querier) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, s.st.Rebind("SELECT COUNT(*) FROM api_tokens t WHERE "+activeGrant),
		s.now().UTC().UnixMilli()).Scan(&n)
	return n, err
}

// insertPair stores a new access token (1 h) and refresh token (until the grant expires, at most 30 days).
func (s *Service) insertPair(ctx context.Context, tx *sql.Tx, grantID, resource string, now, grantExpiry time.Time) (TokenResponse, error) {
	ins := s.st.Rebind("INSERT INTO oauth_tokens (id, grant_id, kind, secret_hash, resource, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
	aid, access, ahash := newOpaque(accessPrefix)
	if _, err := tx.ExecContext(ctx, ins, aid, grantID, kindAccess, ahash, resource, now.UnixMilli(), now.Add(accessTTL).UnixMilli()); err != nil {
		return TokenResponse{}, err
	}
	rid, refresh, rhash := newOpaque(refreshPrefix)
	rexp := min(now.Add(refreshIdle).UnixMilli(), grantExpiry.UnixMilli())
	if _, err := tx.ExecContext(ctx, ins, rid, grantID, kindRefresh, rhash, resource, now.UnixMilli(), rexp); err != nil {
		return TokenResponse{}, err
	}
	return TokenResponse{AccessToken: access, TokenType: "Bearer", ExpiresIn: int(accessTTL / time.Second), RefreshToken: refresh}, nil
}

// errClientGone: the DCR client of an exchange was deleted meanwhile.
var errClientGone = errors.New("oauth: client deleted")

// upsertClient writes the row of a CIMD client (for the Tokens page; G10) or records the use of a DCR client
// (errClientGone when its row is gone).
func (s *Service) upsertClient(ctx context.Context, tx *sql.Tx, c Client, now time.Time) error {
	if c.Kind != KindCIMD {
		res, err := tx.ExecContext(ctx, s.st.Rebind("UPDATE oauth_clients SET last_used_at = ? WHERE id = ?"), now.UnixMilli(), c.ID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return cmp.Or(err, errClientGone)
		}
		return nil
	}
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, s.st.Rebind(
		"INSERT INTO oauth_clients (id, kind, name, client_uri, redirect_uris, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?, ?) "+
			"ON CONFLICT (id) DO UPDATE SET name = excluded.name, client_uri = excluded.client_uri, "+
			"redirect_uris = excluded.redirect_uris, last_used_at = excluded.last_used_at"),
		c.ID, KindCIMD, c.Name, c.ClientURI, string(uris), now.UnixMilli(), now.UnixMilli())
	return err
}

type tokenRow struct {
	id, grantID, hash, resource string
	expiresAt, usedAt           int64
}

// tokenRow loads an access or refresh token row by ID.
func (s *Service) tokenRow(ctx context.Context, kind, id string) (tokenRow, bool, error) {
	r := tokenRow{id: id}
	err := s.st.DB.QueryRowContext(ctx, s.st.Rebind(
		"SELECT grant_id, secret_hash, resource, expires_at, used_at FROM oauth_tokens WHERE id = ? AND kind = ?"), id, kind).
		Scan(&r.grantID, &r.hash, &r.resource, &r.expiresAt, &r.usedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return tokenRow{}, false, nil
	}
	return r, err == nil, err
}

type grantRow struct {
	clientID  string
	expiresAt time.Time
	revoked   bool
}

func (g grantRow) active(now time.Time) bool { return !g.revoked && now.Before(g.expiresAt) }

// grantRow loads the OAuth grant row (api_tokens kind oauth).
func (s *Service) grantRow(ctx context.Context, id string) (grantRow, bool, error) {
	var (
		g       grantRow
		exp     sql.NullInt64
		revoked sql.NullInt64
	)
	err := s.st.DB.QueryRowContext(ctx, s.st.Rebind(
		"SELECT oauth_client_id, expires_at, revoked_at FROM api_tokens WHERE id = ? AND kind = 'oauth'"), id).
		Scan(&g.clientID, &exp, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return grantRow{}, false, nil
	}
	if err != nil {
		return grantRow{}, false, err
	}
	g.expiresAt, g.revoked = time.UnixMilli(exp.Int64).UTC(), revoked.Valid
	return g, true, nil
}

// grantScopes returns the scopes of a grant, sorted.
func (s *Service) grantScopes(ctx context.Context, tx *sql.Tx, grantID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, s.st.Rebind("SELECT DISTINCT scope FROM token_grants WHERE token_id = ? ORDER BY scope"), grantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var sc string
		if err := rows.Scan(&sc); err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// dcrPruneTo: once the cap of 200 DCR clients is reached, the prune deletes grant-less clients down to this count,
// so real clients find room again.
const dcrPruneTo = 180

// noGrant is the SQL condition of a client without a grant that is not revoked.
const noGrant = "NOT EXISTS (SELECT 1 FROM api_tokens t WHERE t.kind = 'oauth' AND t.oauth_client_id = oauth_clients.id AND t.revoked_at IS NULL)"

// orphanGrant is the SQL condition of an active OAuth grant without an unused, unexpired refresh token (two ? = now in
// ms): its client can never get a new access token (refresh token unused for 30 days, or its row is gone).
const orphanGrant = "kind = 'oauth' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) AND NOT EXISTS (" +
	"SELECT 1 FROM oauth_tokens o WHERE o.grant_id = api_tokens.id AND o.kind = 'refresh' AND o.used_at = 0 AND o.expires_at > ?)"

// prune deletes expired tokens, revokes grants without a usable refresh token (they would stay listed and count to
// the cap of 100), deletes the tokens of revoked or expired grants, DCR clients without a grant after 24 h, CIMD
// client rows without a grant, the oldest DCR clients without a grant down to 180 once there are 200, and expired
// state in memory (Rulings 14, 20).
func (s *Service) prune(ctx context.Context) error {
	now := s.now()
	ms := now.UTC().UnixMilli()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{"DELETE FROM oauth_tokens WHERE expires_at <= ?", []any{ms}},
		{"UPDATE api_tokens SET revoked_at = ? WHERE " + orphanGrant, []any{ms, ms, ms}},
		{"DELETE FROM oauth_tokens WHERE grant_id IN (SELECT id FROM api_tokens WHERE revoked_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= ?))", []any{ms}},
		{"DELETE FROM oauth_clients WHERE kind = 'dcr' AND created_at <= ? AND " + noGrant, []any{now.Add(-24 * time.Hour).UnixMilli()}},
		{"DELETE FROM oauth_clients WHERE kind = 'cimd' AND " + noGrant, nil},
	} {
		if _, err := s.st.DB.ExecContext(ctx, s.st.Rebind(q.sql), q.args...); err != nil {
			return err
		}
	}
	n, err := s.countDCR(ctx)
	if err != nil {
		return err
	}
	if n >= maxDCRClients {
		rows, err := s.st.DB.QueryContext(ctx, s.st.Rebind(
			"SELECT id FROM oauth_clients WHERE kind = 'dcr' AND "+noGrant+" ORDER BY created_at, id LIMIT ?"), n-dcrPruneTo)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := s.st.DB.ExecContext(ctx, s.st.Rebind("DELETE FROM oauth_clients WHERE id = ?"), id); err != nil {
				return err
			}
		}
	}
	s.mu.Lock()
	s.pruneLocked(now)
	for id, e := range s.cimdCache {
		if !now.Before(e.expires) {
			delete(s.cimdCache, id)
		}
	}
	s.mu.Unlock()
	for _, w := range []*window{s.registrations, s.authorizes, s.tokenFails} {
		w.sweep(now)
	}
	return nil
}
