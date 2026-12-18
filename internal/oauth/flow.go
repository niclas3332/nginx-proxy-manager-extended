package oauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const (
	requestTTL       = 10 * time.Minute
	maxRequests      = 64
	maxRequestsPerIP = 8 // open requests per client network (auth.IPKey)
	codeTTL          = 60 * time.Second
	codeKeep         = 10 * time.Minute // a used code is kept this long, so a second use revokes its grant
	maxStateLen      = 2048
	maxUnknownScopes = 20
	maxUnknownLen    = 100
	maxGrants        = 100
	maxGrantDays     = 365
)

var (
	// ErrRequestMissing: the authorization request is unknown, expired or already decided.
	ErrRequestMissing = errors.New("oauth: authorization request missing or expired")
	// ErrGrantLimit: there are already 100 active OAuth grants.
	ErrGrantLimit = errors.New("oauth: too many OAuth grants")
)

var challengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43,128}$`)

// Request is a pending authorization request (memory, 10 min, single use).
type Request struct {
	ID                                      string
	Client                                  Client
	RedirectURI, State, Challenge, Resource string
	Requested                               []string // known npme scopes the client asked for
	Unknown                                 []string // other scope values (shown on the consent page)
	ExpiresAt                               time.Time
	issuer                                  string
	ipKey                                   string
}

// code is an approved authorization request waiting for its exchange.
type code struct {
	client                           Client
	redirectURI, challenge, resource string
	scopes                           []authz.Scope
	approver                         authz.Principal
	approverIP                       string
	grantExpiry                      time.Time
	expires, keepUntil               time.Time
	used, reused                     bool
	grantID                          string // set after the exchange committed
}

// randomString returns n random bytes in base64url.
func randomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails (crypto/rand)
	return base64.RawURLEncoding.EncodeToString(b)
}

// one returns the only value of key; ok is false when it is repeated.
func one(q url.Values, key string) (string, bool) {
	v := q[key]
	if len(v) > 1 {
		return "", false
	}
	if len(v) == 0 {
		return "", true
	}
	return v[0], true
}

// withParams returns redirect with the given query parameters appended (empty values skipped). The query of the
// registered redirect URI is kept as it is (RFC 6749 §3.1.2).
func withParams(redirect string, kv ...string) *url.URL {
	u, err := url.Parse(redirect)
	if err != nil { // redirect URIs were validated before they were stored
		return &url.URL{}
	}
	add := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			add.Set(kv[i], kv[i+1])
		}
	}
	if extra := add.Encode(); extra != "" {
		if u.RawQuery != "" {
			u.RawQuery += "&"
		}
		u.RawQuery += extra
	}
	return u
}

// parseScopes splits the scope parameter into known npme scopes and other values; offline_access is ignored
// (refresh tokens are always issued).
func parseScopes(v string) (known, unknown []string) {
	for _, f := range strings.Fields(v) {
		if f == "offline_access" || slices.Contains(known, f) || slices.Contains(unknown, f) {
			continue
		}
		if _, err := authz.ParseScope(f); err == nil {
			known = append(known, f)
			continue
		}
		if f = cleanName(f); f != "" && len(unknown) < maxUnknownScopes {
			if r := []rune(f); len(r) > maxUnknownLen {
				f = string(r[:maxUnknownLen])
			}
			unknown = append(unknown, f)
		}
	}
	return known, unknown
}

// Authorize validates an authorization request (Ruling 17, with the controller ruling after RFC 9700 §4.11.2) and
// stores it. Every error is a plain-text page (errPage): before the signed-in admin acted on the consent page, npme
// never redirects to the client's redirect URI, so the admin domain is no open redirector.
func (s *Service) Authorize(ctx context.Context, issuer, resource string, q url.Values, ip string) (id string, errPage *Error) {
	set, err := s.Settings(ctx)
	if err != nil {
		return "", oerr(http.StatusInternalServerError, "server_error", "The OAuth settings cannot be read.")
	}
	if !set.Enabled {
		return "", oerr(http.StatusNotFound, "invalid_request", "OAuth is turned off.")
	}
	if wait, ok := s.authorizes.take(ip, s.now()); !ok {
		e := oerr(http.StatusTooManyRequests, "temporarily_unavailable", "Too many authorization requests from this address.")
		e.RetryAfter = wait
		return "", e
	}
	clientID, ok := one(q, "client_id")
	if !ok || clientID == "" {
		return "", oerr(http.StatusBadRequest, "invalid_request", "client_id is missing or repeated.")
	}
	client, oe := s.ResolveClient(ctx, clientID)
	if oe != nil {
		return "", oe
	}
	redirect, ok := one(q, "redirect_uri")
	if !ok || !RedirectMatches(client.RedirectURIs, redirect) {
		return "", oerr(http.StatusBadRequest, "invalid_request", "The redirect_uri is not registered for this client.")
	}
	bad := func(code, desc string) (string, *Error) { return "", oerr(http.StatusBadRequest, code, desc) }
	for _, k := range []string{"response_type", "code_challenge", "code_challenge_method", "state", "scope"} {
		if _, ok := one(q, k); !ok {
			return bad("invalid_request", k+" is repeated.")
		}
	}
	state := q.Get("state")
	if len(state) > maxStateLen {
		return bad("invalid_request", "state is longer than 2048 characters.")
	}
	if q.Get("response_type") != "code" {
		return bad("unsupported_response_type", "Only response_type=code is supported.")
	}
	challenge := q.Get("code_challenge")
	if q.Get("code_challenge_method") != "S256" || !challengeRe.MatchString(challenge) {
		return bad("invalid_request", "PKCE with code_challenge_method=S256 is required.")
	}
	if res := q["resource"]; len(res) > 1 || (len(res) == 1 && res[0] != resource) {
		return bad("invalid_target", "The only resource of this server is "+resource+".")
	}
	known, unknown := parseScopes(q.Get("scope"))

	now := s.now()
	key := auth.IPKey(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	open := 0
	for _, r := range s.requests {
		if r.ipKey == key {
			open++
		}
	}
	if len(s.requests) >= maxRequests || open >= maxRequestsPerIP {
		e := oerr(http.StatusServiceUnavailable, "temporarily_unavailable", "Too many open authorization requests; try again in a few minutes.")
		e.RetryAfter = requestTTL
		return "", e
	}
	r := &Request{ID: randomString(16), Client: client, RedirectURI: redirect, State: state, Challenge: challenge,
		Resource: resource, Requested: known, Unknown: unknown, ExpiresAt: now.Add(requestTTL), issuer: issuer, ipKey: key}
	s.requests[r.ID] = r
	return r.ID, nil
}

// Request returns the pending request id.
func (s *Service) Request(id string) (Request, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[id]
	if !ok || !s.now().Before(r.ExpiresAt) {
		return Request{}, false
	}
	return *r, true
}

// take removes and returns the pending request id.
func (s *Service) take(id string) (*Request, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.requests[id]
	if !ok {
		return nil, false
	}
	delete(s.requests, id)
	return r, s.now().Before(r.ExpiresAt)
}

// Approve decides a request with the chosen scopes (on all resources) and lifetime and returns the client redirect
// with code, state and iss. The grant is created when the code is exchanged (Ruling 19). Errors: ErrRequestMissing,
// ErrGrantLimit, *hosts.ValidationError (scopes, expires_in_days), authz.ErrGrantExceedsOwn.
func (s *Service) Approve(ctx context.Context, id string, approver authz.Principal, scopes []authz.Scope, days int, ip string) (string, error) {
	if days < 1 || days > maxGrantDays {
		return "", &hosts.ValidationError{Field: "expires_in_days", Reason: "must be between 1 and 365"}
	}
	if len(scopes) == 0 {
		return "", &hosts.ValidationError{Field: "scopes", Reason: "choose at least one scope"}
	}
	var chosen []authz.Scope
	for _, sc := range scopes {
		if _, err := authz.ParseScope(string(sc)); err != nil {
			return "", &hosts.ValidationError{Field: "scopes", Reason: "unknown scope " + string(sc)}
		}
		if !approver.Covers(authz.Grant{Scope: sc, Kind: authz.KindAll, ID: "*"}) {
			return "", authz.ErrGrantExceedsOwn
		}
		if !slices.Contains(chosen, sc) {
			chosen = append(chosen, sc)
		}
	}
	slices.Sort(chosen)
	if _, ok := s.Request(id); !ok {
		return "", ErrRequestMissing
	}
	n, err := s.countActiveGrants(ctx, s.st.DB)
	if err != nil {
		return "", err
	}
	if n >= maxGrants {
		return "", ErrGrantLimit
	}
	r, ok := s.take(id)
	if !ok {
		return "", ErrRequestMissing
	}
	plain := randomString(32)
	now := s.now()
	s.mu.Lock()
	s.pruneLocked(now)
	s.codes[hashSecret(plain)] = &code{
		client: r.Client, redirectURI: r.RedirectURI, challenge: r.Challenge, resource: r.Resource,
		scopes: chosen, approver: approver, approverIP: ip, grantExpiry: now.Add(time.Duration(days) * 24 * time.Hour),
		expires: now.Add(codeTTL), keepUntil: now.Add(codeKeep),
	}
	s.mu.Unlock()
	return withParams(r.RedirectURI, "code", plain, "state", r.State, "iss", r.issuer).String(), nil
}

// Deny decides a request with access_denied and returns the client redirect.
func (s *Service) Deny(ctx context.Context, id string, approver authz.Principal, ip string) (string, error) {
	r, ok := s.take(id)
	if !ok {
		return "", ErrRequestMissing
	}
	s.audit(ctx, approver, ip, "oauth.grant_denied", "oauth_client", r.Client.ID, map[string]any{"client_id": r.Client.ID})
	return withParams(r.RedirectURI, "error", "access_denied", "error_description", "The request was denied.",
		"state", r.State, "iss", r.issuer).String(), nil
}

// pruneLocked drops expired requests and codes; s.mu is held.
func (s *Service) pruneLocked(now time.Time) {
	for id, r := range s.requests {
		if !now.Before(r.ExpiresAt) {
			delete(s.requests, id)
		}
	}
	for h, c := range s.codes {
		if !now.Before(c.keepUntil) || (!c.used && !now.Before(c.expires)) {
			delete(s.codes, h)
		}
	}
}
