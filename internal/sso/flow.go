package sso

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// FlowKind tells a sign-in from linking an identity to the logged-in account.
type FlowKind string

const (
	FlowLogin FlowKind = "login"
	FlowLink  FlowKind = "link"
)

const (
	flowTTL      = 10 * time.Minute
	maxFlows     = 64
	maxAddrFlows = 8 // open flows per client address (BeginFrom)
	pendingTTL   = 5 * time.Minute
	maxTOTPFails = 5 // wrong codes per pending login
	maxPending   = 64
	maxSubject   = 255
	maxLabel     = 200
	maxLogLength = 200
)

// Result is a finished flow: the verified identity and the flow's data.
type Result struct {
	Kind            FlowKind
	Issuer, Subject string
	Label           string // display label of the identity (never used to find the account)
	Next            string // login flows: the path to return to, as given to Begin
	UserID          string // link flows: the account that started the flow
	SessionID       string // link flows: the session that started the flow
}

type flow struct {
	kind                  FlowKind
	state, nonce, cookie  string
	verifier, redirectURI string
	next, userID          string
	sessionID             string
	issuer, clientID      string
	addr                  string // client address key of BeginFrom; "" = not limited
	created               time.Time
}

type pending struct {
	userID   string
	linkID   string
	fails    int
	inflight int // codes being checked: TOTPUser counts them, TOTPResult ends them
	created  time.Time
}

// random returns a 128-bit (or more) random value (base32 text, 26 characters).
func random() string { return rand.Text() }

// oauthConfig returns the x/oauth2 config of cfg; public clients (no secret) send the client ID in the form. With
// required groups the scope "groups" is asked for too when the provider lists it in scopes_supported (Authelia sends
// the groups claim only for that scope; providers that do not list it may refuse unknown scopes).
func oauthConfig(p *oidc.Provider, cfg Config, secret, redirectURI string) *oauth2.Config {
	ep := p.Endpoint()
	if secret == "" {
		ep.AuthStyle = oauth2.AuthStyleInParams
	}
	scopes := []string{oidc.ScopeOpenID, "profile", "email"}
	if len(cfg.RequiredGroups) > 0 {
		var meta struct {
			ScopesSupported []string `json:"scopes_supported"`
		}
		if p.Claims(&meta) == nil && slices.Contains(meta.ScopesSupported, "groups") {
			scopes = append(scopes, "groups")
		}
	}
	return &oauth2.Config{ClientID: cfg.ClientID, ClientSecret: secret, Endpoint: ep, RedirectURL: redirectURI, Scopes: scopes}
}

// hasGroup reports whether the claim value v (a string, a list of strings, or an object whose keys are the groups)
// names one of want. Groups compare exactly.
func hasGroup(v any, want []string) bool {
	switch g := v.(type) {
	case string:
		return slices.Contains(want, g)
	case []any:
		for _, e := range g {
			if s, ok := e.(string); ok && slices.Contains(want, s) {
				return true
			}
		}
	case map[string]any:
		for k := range g {
			if slices.Contains(want, k) {
				return true
			}
		}
	}
	return false
}

// groupsOK checks the required groups of cfg: first the claim of the ID token, then the claim of the userinfo answer
// of the same subject. A provider without a userinfo endpoint or a failed userinfo request counts as no group.
func (s *Service) groupsOK(ctx context.Context, p *oidc.Provider, cfg Config, idt *oidc.IDToken, tok *oauth2.Token) bool {
	if len(cfg.RequiredGroups) == 0 {
		return true
	}
	var claims map[string]any
	if idt.Claims(&claims) == nil && hasGroup(claims[cfg.GroupsClaim], cfg.RequiredGroups) {
		return true
	}
	if p.UserInfoEndpoint() == "" {
		return false
	}
	ui, err := p.UserInfo(ctx, oauth2.StaticTokenSource(tok))
	if err != nil {
		s.log.Debug("oidc: userinfo request failed", "class", errorClass(err, nil))
		return false
	}
	if ui.Subject != idt.Subject { // OIDC Core 5.3.2: the userinfo sub must equal the ID token's
		return false
	}
	claims = nil
	return ui.Claims(&claims) == nil && hasGroup(claims[cfg.GroupsClaim], cfg.RequiredGroups)
}

// Begin starts a flow and returns the URL of the IdP and the flow cookie value. next is kept for login flows,
// userID and sessionID (the session that starts it) for link flows. ErrUnavailable when OIDC is off, ErrProvider
// when discovery fails.
func (s *Service) Begin(ctx context.Context, kind FlowKind, redirectURI, next, userID, sessionID string) (authURL, flowCookie string, err error) {
	return s.BeginFrom(ctx, "", kind, redirectURI, next, userID, sessionID)
}

// BeginFrom is Begin for a client address key (auth.IPKey; "" = not limited): ErrTooManyFlows when the address
// already has 8 open flows, so unauthenticated starts of one address cannot push out the flows of others.
func (s *Service) BeginFrom(ctx context.Context, addr string, kind FlowKind, redirectURI, next, userID, sessionID string) (authURL, flowCookie string, err error) {
	cfg, secret, err := s.load(ctx)
	if err != nil {
		return "", "", err
	}
	if !cfg.Enabled || cfg.Issuer == "" || cfg.ClientID == "" {
		return "", "", ErrUnavailable
	}
	p, err := s.providerFor(ctx, cfg.Issuer)
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrProvider, err)
	}
	f := &flow{kind: kind, state: random(), nonce: random(), cookie: random(), verifier: oauth2.GenerateVerifier(),
		redirectURI: redirectURI, next: next, userID: userID, sessionID: sessionID, issuer: cfg.Issuer, clientID: cfg.ClientID,
		addr: addr, created: s.now()}
	authURL = oauthConfig(p, cfg, secret, redirectURI).AuthCodeURL(f.state,
		oauth2.S256ChallengeOption(f.verifier), oidc.Nonce(f.nonce))

	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked()
	if addr != "" && s.addrFlowsLocked(addr) >= maxAddrFlows {
		return "", "", ErrTooManyFlows
	}
	if len(s.flows) >= maxFlows { // drop the oldest
		var oldest *flow
		for _, o := range s.flows {
			if oldest == nil || o.created.Before(oldest.created) {
				oldest = o
			}
		}
		delete(s.flows, oldest.state)
	}
	s.flows[f.state] = f
	return authURL, f.cookie, nil
}

// addrFlowsLocked counts the open flows of addr. s.mu is held.
func (s *Service) addrFlowsLocked(addr string) int {
	n := 0
	for _, f := range s.flows {
		if f.addr == addr {
			n++
		}
	}
	return n
}

// sweepLocked removes expired flows and pending TOTP logins. s.mu is held.
func (s *Service) sweepLocked() {
	now := s.now()
	for k, f := range s.flows {
		if now.Sub(f.created) >= flowTTL {
			delete(s.flows, k)
		}
	}
	for k, p := range s.pending {
		if now.Sub(p.created) >= pendingTTL {
			delete(s.pending, k)
		}
	}
}

// take removes and returns the flow of state when the cookie matches and it is not expired.
func (s *Service) take(state, cookie string) (*flow, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.flows[state]
	if !ok {
		return nil, false
	}
	if subtle.ConstantTimeCompare([]byte(f.cookie), []byte(cookie)) != 1 {
		// another browser's cookie: the flow stays for its owner
		return nil, false
	}
	delete(s.flows, state)
	return f, s.now().Sub(f.created) < flowTTL
}

var errorCodePattern = regexp.MustCompile(`^[a-z_]{1,64}$`)

// Finish checks the IdP redirect back (query q with code, state, iss, error) against the flow of flowCookie and
// returns the verified identity. The flow is single use. On an error after the flow was found, the Result still
// carries Kind, Next and UserID, so the caller can answer like the flow (login or link page).
func (s *Service) Finish(ctx context.Context, flowCookie string, q url.Values, redirectURI string) (Result, error) {
	state := q.Get("state")
	if state == "" || flowCookie == "" {
		return Result{}, ErrStateInvalid
	}
	f, ok := s.take(state, flowCookie)
	if f == nil {
		return Result{}, ErrStateInvalid
	}
	res := Result{Kind: f.kind, Next: f.next, UserID: f.userID, SessionID: f.sessionID}
	if !ok || f.redirectURI != redirectURI {
		return res, ErrStateInvalid
	}
	if e := q.Get("error"); e != "" {
		desc := q.Get("error_description")
		if len(desc) > maxLogLength {
			desc = strings.ToValidUTF8(desc[:maxLogLength], "")
		}
		code := "error"
		if errorCodePattern.MatchString(e) {
			code = e
		}
		s.log.Debug("oidc: the identity provider answered with an error", "error", code, "description", desc)
		return res, fmt.Errorf("%w: %s", ErrProvider, code)
	}
	cfg, secret, err := s.load(ctx)
	if err != nil {
		return res, err
	}
	if !cfg.Enabled {
		return res, ErrUnavailable
	}
	if cfg.Issuer != f.issuer || cfg.ClientID != f.clientID {
		return res, ErrStateInvalid // config changed during the flow
	}
	if iss, sent := q["iss"]; sent && (len(iss) != 1 || iss[0] != cfg.Issuer) { // RFC 9207 mix-up defence
		return res, ErrStateInvalid
	}
	code := q.Get("code")
	if code == "" {
		return res, ErrStateInvalid
	}
	p, err := s.providerFor(ctx, cfg.Issuer)
	if err != nil {
		return res, fmt.Errorf("%w: %w", ErrProvider, err)
	}
	tctx, cancel := context.WithTimeout(ctx, httpTimeout)
	defer cancel()
	cctx, rec := s.clientContext(tctx)
	tok, err := oauthConfig(p, cfg, secret, redirectURI).Exchange(cctx, code, oauth2.VerifierOption(f.verifier))
	if err != nil {
		class := errorClass(err, rec)
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && errorCodePattern.MatchString(re.ErrorCode) {
			class += " " + re.ErrorCode
		}
		s.log.Debug("oidc: token request failed", "class", class)
		return res, fmt.Errorf("%w: token request: %s", ErrProvider, class)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return res, fmt.Errorf("%w: no ID token", ErrProvider)
	}
	idt, err := p.Verifier(&oidc.Config{ClientID: cfg.ClientID, Now: s.now}).Verify(cctx, raw)
	if err != nil {
		s.log.Debug("oidc: ID token rejected", "class", verifyClass(err))
		return res, fmt.Errorf("%w: ID token %s", ErrProvider, verifyClass(err))
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(f.nonce)) != 1 {
		return res, ErrStateInvalid
	}
	var claims struct {
		AZP               string `json:"azp"`
		PreferredUsername string `json:"preferred_username"`
		Email             string `json:"email"`
		Name              string `json:"name"`
	}
	if err := idt.Claims(&claims); err != nil {
		return res, fmt.Errorf("%w: ID token claims", ErrProvider)
	}
	if claims.AZP != "" && claims.AZP != cfg.ClientID {
		return res, fmt.Errorf("%w: ID token for another client", ErrProvider)
	}
	if len(idt.Audience) > 1 && claims.AZP == "" { // OIDC Core 3.1.3.7: several audiences need azp
		return res, fmt.Errorf("%w: ID token for several audiences without azp", ErrProvider)
	}
	if idt.Subject == "" || len(idt.Subject) > maxSubject {
		return res, fmt.Errorf("%w: ID token subject", ErrProvider)
	}
	if !s.groupsOK(cctx, p, cfg, idt, tok) {
		return res, ErrGroupMissing
	}
	res.Issuer, res.Subject = cfg.Issuer, idt.Subject
	for _, v := range []string{claims.PreferredUsername, claims.Email, claims.Name} {
		if v = cleanLabel(v); v != "" {
			res.Label = v
			break
		}
	}
	return res, nil
}

// verifyClass names why an ID token was rejected.
func verifyClass(err error) string {
	var expired *oidc.TokenExpiredError
	switch {
	case errors.As(err, &expired):
		return "expired"
	case strings.Contains(err.Error(), "audience"):
		return "for another audience"
	case strings.Contains(err.Error(), "different provider"):
		return "from another issuer"
	}
	return "invalid"
}

// cleanLabel removes control characters and cuts v to 200 characters.
func cleanLabel(v string) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(v, ""))
	v = strings.TrimSpace(v)
	if r := []rune(v); len(r) > maxLabel {
		v = string(r[:maxLabel])
	}
	return v
}

// HoldTOTP stores a login with linkID that waits for the TOTP code (5 min, at most 5 wrong codes) and returns its
// cookie value.
func (s *Service) HoldTOTP(userID, linkID string) (cookie string) {
	cookie = random()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked()
	if len(s.pending) >= maxPending {
		var oldestKey string
		var oldest *pending
		for k, p := range s.pending {
			if oldest == nil || p.created.Before(oldest.created) {
				oldestKey, oldest = k, p
			}
		}
		delete(s.pending, oldestKey)
	}
	s.pending[cookie] = &pending{userID: userID, linkID: linkID, created: s.now()}
	return cookie
}

// TOTPUser returns the user and link of a held login without using it up and counts one code check, which
// TOTPResult ends; false when unknown, expired, or when the wrong codes and the checks still running reach 5, so
// parallel requests cannot try more than 5 codes.
func (s *Service) TOTPUser(cookie string) (userID, linkID string, ok bool) {
	if cookie == "" {
		return "", "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, found := s.pending[cookie]
	if !found {
		return "", "", false
	}
	if s.now().Sub(p.created) >= pendingTTL {
		delete(s.pending, cookie)
		return "", "", false
	}
	if p.fails+p.inflight >= maxTOTPFails {
		return "", "", false
	}
	p.inflight++
	return p.userID, p.linkID, true
}

// TOTPRelease ends a code check of TOTPUser that could not be decided (internal error): the slot is free again and
// no wrong code is counted.
func (s *Service) TOTPRelease(cookie string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, found := s.pending[cookie]; found {
		p.inflight = max(p.inflight-1, 0)
	}
}

// TOTPResult ends a held login after success (or when it can no longer finish); a wrong code ends it at the 5th.
func (s *Service) TOTPResult(cookie string, done bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, found := s.pending[cookie]
	if !found {
		return
	}
	if done {
		delete(s.pending, cookie)
		return
	}
	p.inflight = max(p.inflight-1, 0)
	if p.fails++; p.fails >= maxTOTPFails {
		delete(s.pending, cookie)
	}
}
