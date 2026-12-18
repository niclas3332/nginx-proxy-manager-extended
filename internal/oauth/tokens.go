package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
)

const (
	accessPrefix  = "npmoa_"
	refreshPrefix = "npmor_"
	kindAccess    = "access"
	kindRefresh   = "refresh"

	accessTTL   = time.Hour
	refreshIdle = 30 * 24 * time.Hour
	// reuseGrace: a used refresh token presented again this soon is a client retry, not a theft.
	reuseGrace = 10 * time.Second

	// EventClientAuthorized is published when a code is exchanged for a new grant (Ruling 23).
	EventClientAuthorized = events.OAuthClientAuthorized
)

// ErrTokenInvalid: the bearer value is no valid, unexpired access token of an active grant for this resource.
var ErrTokenInvalid = authz.ErrTokenInvalid

// TokenResponse is the RFC 6749 §5.1 answer.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

// Basic is the HTTP Basic credential of a token or revocation request (r.BasicAuth()); OK false = none. Public
// clients may send their client_id there with an empty password (x/oauth2 tries that first).
type Basic struct {
	User, Password string
	OK             bool
}

// IsAccessToken reports whether bearer has the OAuth access token prefix.
func IsAccessToken(bearer string) bool { return strings.HasPrefix(bearer, accessPrefix) }

func hashSecret(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// newOpaque returns a token "<prefix><32 hex id>_<43 base64url>", its ID and the hash of its secret.
func newOpaque(prefix string) (id, plain, hash string) {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails (crypto/rand)
	id = hex.EncodeToString(b)
	secret := randomString(32)
	return id, prefix + id + "_" + secret, hashSecret(secret)
}

// parseOpaque splits a token of newOpaque.
func parseOpaque(prefix, plain string) (id, secret string, ok bool) {
	if len(plain) != len(prefix)+32+1+43 || !strings.HasPrefix(plain, prefix) {
		return "", "", false
	}
	rest := plain[len(prefix):]
	if rest[32] != '_' {
		return "", "", false
	}
	id, secret = rest[:32], rest[33:]
	if _, err := hex.DecodeString(id); err != nil || id != strings.ToLower(id) {
		return "", "", false
	}
	if _, err := base64.RawURLEncoding.DecodeString(secret); err != nil {
		return "", "", false
	}
	return id, secret, true
}

// clientAuth reads and authenticates the client of a token or revocation request (RFC 6749 §2.3): the client ID
// from the form and/or HTTP Basic (both present must be equal, G2). Public clients (dcr, cimd) send no secret (Basic
// with an empty password is accepted); a confidential client must send its secret with exactly one of
// client_secret_basic (form-urlencoded in Basic, §2.3.1) or client_secret_post.
func (s *Service) clientAuth(ctx context.Context, form url.Values, basic Basic) (string, *Error) {
	id, ok := one(form, "client_id")
	if !ok {
		return "", oerr(http.StatusBadRequest, "invalid_request", "client_id is repeated.")
	}
	secret, ok := one(form, "client_secret")
	if !ok {
		return "", oerr(http.StatusBadRequest, "invalid_request", "client_secret is repeated.")
	}
	if basic.OK {
		user, err := url.QueryUnescape(basic.User)
		if err != nil || user == "" || (id != "" && id != user) {
			return "", oerr(http.StatusUnauthorized, "invalid_client", "The client_id in the Authorization header is invalid.")
		}
		id = user
		if basic.Password != "" {
			if secret != "" {
				return "", oerr(http.StatusBadRequest, "invalid_request", "Use one client authentication method, not HTTP Basic and client_secret.")
			}
			if secret, err = url.QueryUnescape(basic.Password); err != nil {
				return "", oerr(http.StatusUnauthorized, "invalid_client", "The client secret in the Authorization header is invalid.")
			}
		}
	}
	if id == "" {
		return "", oerr(http.StatusBadRequest, "invalid_request", "client_id is missing.")
	}
	hash, confidential, err := s.clientSecretHash(ctx, id)
	switch {
	case err != nil:
		s.log.Error("oauth: read client", "error", err)
		return "", oerr(http.StatusInternalServerError, "server_error", "The client cannot be read.")
	case !confidential && secret != "":
		return "", oerr(http.StatusUnauthorized, "invalid_client", "Client secrets are not used by this client: it is a public client.")
	case confidential && secret == "":
		return "", oerr(http.StatusUnauthorized, "invalid_client", "This client must authenticate with its client secret.")
	case confidential && subtle.ConstantTimeCompare([]byte(hashSecret(secret)), []byte(hash)) != 1:
		return "", oerr(http.StatusUnauthorized, "invalid_client", "The client secret is wrong.")
	}
	return id, nil
}

// Token answers the token endpoint (authorization_code with PKCE, refresh_token with rotation; Ruling 20). Every
// check that does not need the code or refresh token runs before it is taken. Failed requests count per address;
// a failed request from an address with 20 failures in 15 minutes is answered 429 temporarily_unavailable. A valid
// request is always served, so a broken client cannot lock out the other clients of its address.
func (s *Service) Token(ctx context.Context, resource string, form url.Values, basic Basic, ip string) (TokenResponse, *Error) {
	tr, e := s.token(ctx, resource, form, basic, ip)
	if e != nil && e.Status >= 400 && e.Status < 500 && e.Status != http.StatusNotFound {
		now := s.now()
		wait, full := s.tokenFails.full(ip, now)
		s.tokenFails.add(ip, now)
		if full {
			e = oerr(http.StatusTooManyRequests, "temporarily_unavailable", "Too many failed token requests from this address.")
			e.RetryAfter = wait
		}
	}
	return tr, e
}

func (s *Service) token(ctx context.Context, resource string, form url.Values, basic Basic, ip string) (TokenResponse, *Error) {
	set, err := s.Settings(ctx)
	if err != nil {
		return TokenResponse{}, oerr(http.StatusInternalServerError, "server_error", "The OAuth settings cannot be read.")
	}
	if !set.Enabled {
		return TokenResponse{}, oerr(http.StatusNotFound, "invalid_request", "OAuth is turned off.")
	}
	clientID, e := s.clientAuth(ctx, form, basic)
	if e != nil {
		return TokenResponse{}, e
	}
	for _, k := range []string{"grant_type", "code", "code_verifier", "redirect_uri", "refresh_token", "resource"} {
		if _, ok := one(form, k); !ok {
			return TokenResponse{}, oerr(http.StatusBadRequest, "invalid_request", k+" is repeated.")
		}
	}
	if r := form.Get("resource"); r != "" && r != resource {
		return TokenResponse{}, oerr(http.StatusBadRequest, "invalid_target", "The only resource of this server is "+resource+".")
	}
	switch form.Get("grant_type") {
	case "authorization_code":
		return s.exchange(ctx, clientID, resource, form, ip)
	case "refresh_token":
		return s.refresh(ctx, clientID, resource, form, ip)
	case "":
		return TokenResponse{}, oerr(http.StatusBadRequest, "invalid_request", "grant_type is missing.")
	}
	return TokenResponse{}, oerr(http.StatusBadRequest, "unsupported_grant_type", "Only authorization_code and refresh_token are supported.")
}

func invalidGrant(desc string) (TokenResponse, *Error) {
	return TokenResponse{}, oerr(http.StatusBadRequest, "invalid_grant", desc)
}

func serverError() (TokenResponse, *Error) {
	return TokenResponse{}, oerr(http.StatusInternalServerError, "server_error", "The token could not be issued.")
}

// pkceOK checks code_verifier (RFC 7636: 43–128 unreserved characters) against the S256 challenge.
func pkceOK(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for _, c := range verifier {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~", c)) {
			return false
		}
	}
	sum := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(challenge)) == 1
}

// exchange redeems an authorization code. The client is compared before the code is taken, so a request of another
// client cannot burn it; after that the code is used up whatever the outcome. A second use revokes the grant.
func (s *Service) exchange(ctx context.Context, clientID, resource string, form url.Values, ip string) (TokenResponse, *Error) {
	plain := form.Get("code")
	if plain == "" {
		return TokenResponse{}, oerr(http.StatusBadRequest, "invalid_request", "code is missing.")
	}
	now := s.now()
	s.mu.Lock()
	c := s.codes[hashSecret(plain)]
	if c == nil || !now.Before(c.keepUntil) || (!c.used && !now.Before(c.expires)) {
		s.mu.Unlock()
		return invalidGrant("The authorization code is invalid or expired.")
	}
	if c.client.ID != clientID {
		s.mu.Unlock()
		return invalidGrant("The authorization code was issued to another client.")
	}
	if c.used {
		c.reused = true
		grantID := c.grantID
		s.mu.Unlock()
		if grantID != "" {
			s.revokeForReuse(ctx, grantID, clientID, "code_reused", ip)
		}
		return invalidGrant("The authorization code was already used.")
	}
	c.used = true
	cc := *c
	s.mu.Unlock()

	if form.Get("redirect_uri") != cc.redirectURI {
		return invalidGrant("redirect_uri does not match the authorization request.")
	}
	if cc.resource != resource {
		return TokenResponse{}, oerr(http.StatusBadRequest, "invalid_target", "The code was issued for another resource.")
	}
	if !pkceOK(form.Get("code_verifier"), cc.challenge) {
		return invalidGrant("code_verifier does not match the code_challenge.")
	}
	tr, grantID, err := s.issueGrant(ctx, &cc, now)
	switch {
	case errors.Is(err, ErrGrantLimit):
		return invalidGrant("There are already 100 active OAuth grants.")
	case errors.Is(err, authz.ErrGrantExceedsOwn), errors.Is(err, authz.ErrExpiryInPast):
		return invalidGrant("The approval is no longer valid.")
	case errors.Is(err, errClientGone):
		return invalidGrant("The client was deleted.")
	case err != nil:
		s.log.Error("oauth: issue grant", "error", err)
		return serverError()
	}
	s.mu.Lock()
	c.grantID = grantID
	reused := c.reused
	s.mu.Unlock()
	if reused { // a second use arrived while this exchange ran
		s.revokeForReuse(ctx, grantID, clientID, "code_reused", ip)
		return invalidGrant("The authorization code was already used.")
	}

	scopes := strings.Join(scopeStrings(cc.scopes), " ")
	s.audit(ctx, cc.approver, cc.approverIP, "oauth.grant_approved", "token", grantID, map[string]any{
		"client_id": cc.client.ID, "client_name": cc.client.Name, "scopes": scopeStrings(cc.scopes),
		"expires_at": cc.grantExpiry.UTC().Format(time.RFC3339),
	})
	redirectHost := RedirectHost(cc.redirectURI)
	label := cc.client.DisplayLabel()
	s.events.Publish(events.Event{
		Type: EventClientAuthorized, Key: grantID, Title: "MCP client authorized: " + label,
		Message: fmt.Sprintf("%s (redirect to %s) can now use the MCP endpoint with the scopes %s until %s. Revoke it on the Tokens page if you did not approve it.",
			label, redirectHost, scopes, cc.grantExpiry.UTC().Format(time.RFC3339)),
		Fields: map[string]string{"client_name": cc.client.Name, "client_id": cc.client.ID, "client_kind": cc.client.Kind,
			"redirect_host": redirectHost, "scopes": scopes, "expires_at": cc.grantExpiry.UTC().Format(time.RFC3339)},
		Path: "/tokens",
	})
	s.issued("authorization_code")
	return tr, nil
}

func scopeStrings(scopes []authz.Scope) []string {
	out := make([]string, len(scopes))
	for i, sc := range scopes {
		out[i] = string(sc)
	}
	return out
}

func (s *Service) issued(grantType string) {
	if s.metrics != nil {
		s.metrics.OAuthTokenIssued(grantType)
	}
}

// issueGrant creates the grant, its first access and refresh token and the client row in one transaction, under
// grantMu with the count of the cap.
func (s *Service) issueGrant(ctx context.Context, c *code, now time.Time) (TokenResponse, string, error) {
	s.grantMu.Lock()
	defer s.grantMu.Unlock()
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return TokenResponse{}, "", err
	}
	defer func() { _ = tx.Rollback() }()
	n, err := s.countActiveGrants(ctx, tx)
	if err != nil {
		return TokenResponse{}, "", err
	}
	if n >= maxGrants {
		return TokenResponse{}, "", ErrGrantLimit
	}
	grants := make([]authz.Grant, 0, len(c.scopes))
	for _, sc := range c.scopes {
		grants = append(grants, authz.Grant{Scope: sc, Kind: authz.KindAll, ID: "*"})
	}
	tok, err := s.tokens.CreateGrant(ctx, tx, c.approver, c.client.ID, "OAuth: "+c.client.Name, grants, c.grantExpiry)
	if err != nil {
		return TokenResponse{}, "", err
	}
	tr, err := s.insertPair(ctx, tx, tok.ID, c.resource, now, c.grantExpiry)
	if err != nil {
		return TokenResponse{}, "", err
	}
	if _, err := tx.ExecContext(ctx, s.st.Rebind("UPDATE api_tokens SET oauth_redirect_uri = ? WHERE id = ?"), c.redirectURI, tok.ID); err != nil {
		return TokenResponse{}, "", err
	}
	if err := s.upsertClient(ctx, tx, c.client, now); err != nil {
		return TokenResponse{}, "", err
	}
	if err := tx.Commit(); err != nil {
		return TokenResponse{}, "", err
	}
	tr.Scope = strings.Join(scopeStrings(c.scopes), " ")
	return tr, tok.ID, nil
}

// refresh rotates a refresh token. A used token presented again within 10 s is refused; later it revokes the grant.
func (s *Service) refresh(ctx context.Context, clientID, resource string, form url.Values, ip string) (TokenResponse, *Error) {
	id, secret, ok := parseOpaque(refreshPrefix, form.Get("refresh_token"))
	if !ok {
		return invalidGrant("The refresh token is invalid.")
	}
	row, found, err := s.tokenRow(ctx, kindRefresh, id)
	if err != nil {
		return serverError()
	}
	if !found || subtle.ConstantTimeCompare([]byte(row.hash), []byte(hashSecret(secret))) != 1 {
		return invalidGrant("The refresh token is invalid.")
	}
	g, found, err := s.grantRow(ctx, row.grantID)
	if err != nil {
		return serverError()
	}
	if !found || g.clientID != clientID {
		return invalidGrant("The refresh token was issued to another client.")
	}
	now := s.now()
	if row.usedAt != 0 {
		if now.UnixMilli()-row.usedAt <= reuseGrace.Milliseconds() {
			return invalidGrant("The refresh token was already used.")
		}
		s.revokeForReuse(ctx, row.grantID, clientID, "refresh_token_reused", ip)
		return invalidGrant("The refresh token was already used; the grant is revoked.")
	}
	if row.expiresAt <= now.UnixMilli() || !g.active(now) {
		return invalidGrant("The refresh token or its grant expired or was revoked.")
	}
	if row.resource != resource {
		return TokenResponse{}, oerr(http.StatusBadRequest, "invalid_target", "The grant was issued for another resource.")
	}
	tr, rotated, err := s.rotate(ctx, row, g, now)
	if err != nil {
		s.log.Error("oauth: rotate refresh token", "error", err)
		return serverError()
	}
	if !rotated { // a parallel request used it first
		return invalidGrant("The refresh token was already used.")
	}
	s.issued("refresh_token")
	return tr, nil
}

// rotate marks the refresh token used and stores a new pair; rotated is false when the token was used meanwhile.
func (s *Service) rotate(ctx context.Context, row tokenRow, g grantRow, now time.Time) (TokenResponse, bool, error) {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return TokenResponse{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, s.st.Rebind("UPDATE oauth_tokens SET used_at = ? WHERE id = ? AND used_at = 0"),
		now.UnixMilli(), row.id)
	if err != nil {
		return TokenResponse{}, false, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return TokenResponse{}, false, err
	}
	tr, err := s.insertPair(ctx, tx, row.grantID, row.resource, now, g.expiresAt)
	if err != nil {
		return TokenResponse{}, false, err
	}
	if _, err := tx.ExecContext(ctx, s.st.Rebind("UPDATE oauth_clients SET last_used_at = ? WHERE id = ?"),
		now.UnixMilli(), g.clientID); err != nil {
		return TokenResponse{}, false, err
	}
	scopes, err := s.grantScopes(ctx, tx, row.grantID)
	if err != nil {
		return TokenResponse{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return TokenResponse{}, false, err
	}
	tr.Scope = strings.Join(scopes, " ")
	return tr, true, nil
}

// revokeGrant revokes the grant and deletes its access and refresh tokens.
func (s *Service) revokeGrant(ctx context.Context, grantID string) error {
	if err := s.tokens.Revoke(ctx, grantID); err != nil && !errors.Is(err, authz.ErrTokenNotFound) {
		return err
	}
	_, err := s.st.DB.ExecContext(ctx, s.st.Rebind("DELETE FROM oauth_tokens WHERE grant_id = ?"), grantID)
	return err
}

// revokeForReuse revokes a grant whose code or refresh token was presented twice and audits it.
func (s *Service) revokeForReuse(ctx context.Context, grantID, clientID, reason, ip string) {
	if err := s.revokeGrant(ctx, grantID); err != nil {
		s.log.Error("oauth: revoke grant after reuse", "grant_id", grantID, "error", err)
		return
	}
	s.log.Warn("oauth: grant revoked after a reused credential", "grant_id", grantID, "client_id", clientID, "reason", reason)
	s.audit(ctx, authz.Principal{Kind: authz.PrincipalAnonymous}, ip, "oauth.grant_revoked_reuse", "token", grantID,
		map[string]any{"client_id": clientID, "reason": reason})
}

// Revoke answers RFC 7009 revocation (always 200 for the caller): a refresh token revokes its grant, an access token
// only itself. When a client ID is sent, it must be the grant's client; a grant of a confidential client is revoked
// only by that client with its secret.
func (s *Service) Revoke(ctx context.Context, form url.Values, basic Basic) {
	if !s.Enabled(ctx) {
		return
	}
	clientID, e := s.clientAuth(ctx, form, basic)
	if e != nil {
		clientID = ""
	}
	plain := form.Get("token")
	kind, prefix := kindRefresh, refreshPrefix
	if IsAccessToken(plain) {
		kind, prefix = kindAccess, accessPrefix
	}
	id, secret, ok := parseOpaque(prefix, plain)
	if !ok {
		return
	}
	row, found, err := s.tokenRow(ctx, kind, id)
	if err != nil || !found || subtle.ConstantTimeCompare([]byte(row.hash), []byte(hashSecret(secret))) != 1 {
		return
	}
	g, found, err := s.grantRow(ctx, row.grantID)
	if err != nil || !found || (clientID != "" && clientID != g.clientID) {
		return
	}
	if _, confidential, err := s.clientSecretHash(ctx, g.clientID); err != nil || (confidential && clientID != g.clientID) {
		return
	}
	if kind == kindRefresh {
		err = s.revokeGrant(ctx, row.grantID)
	} else {
		_, err = s.st.DB.ExecContext(ctx, s.st.Rebind("DELETE FROM oauth_tokens WHERE id = ?"), row.id)
	}
	if err != nil {
		s.log.Error("oauth: revoke", "error", err)
	}
}

// Authenticate checks an access token for resource (Ruling 21) and returns the grant's principal (Kind token,
// TokenID = grant ID, grants and expiry of the grant). ErrTokenInvalid when OAuth is off or the token is unknown,
// expired, issued for another resource or its grant is revoked or expired.
func (s *Service) Authenticate(ctx context.Context, bearer, resource, ip string) (authz.Principal, error) {
	id, secret, ok := parseOpaque(accessPrefix, bearer)
	if !ok || !s.Enabled(ctx) {
		return authz.Principal{}, ErrTokenInvalid
	}
	row, found, err := s.tokenRow(ctx, kindAccess, id)
	if err != nil {
		return authz.Principal{}, err
	}
	if !found || subtle.ConstantTimeCompare([]byte(row.hash), []byte(hashSecret(secret))) != 1 ||
		row.expiresAt <= s.now().UnixMilli() || row.resource != resource {
		return authz.Principal{}, ErrTokenInvalid
	}
	return s.tokens.PrincipalFor(ctx, row.grantID, ip)
}

// Run prunes expired tokens, unused clients and memory once at start and then every hour until ctx ends.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if err := s.prune(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("oauth: prune", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
