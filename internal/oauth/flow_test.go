package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

const (
	testIssuer   = "https://npme.example.test"
	testResource = testIssuer + "/mcp"
	testRedirect = "https://app.example.com/cb"
)

var session = authz.SessionPrincipal("u1", "admin")

type flowEnv struct {
	t       *testing.T
	ctx     context.Context
	svc     *Service
	tokens  *authz.Tokens
	clock   *fakeClock
	clientA string
	clientB string
}

func (e *flowEnv) register(name string) string {
	e.t.Helper()
	raw, oe := e.svc.Register(e.ctx, []byte(`{"client_name":"`+name+`","redirect_uris":["`+testRedirect+`"]}`), "198.51.100."+name)
	if oe != nil {
		e.t.Fatalf("register: %+v", oe)
	}
	var v struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		e.t.Fatal(err)
	}
	return v.ClientID
}

// authorize sends an authorization request of client with a fresh verifier; mod changes the query first.
func (e *flowEnv) authorize(client string, mod func(q url.Values)) (id, verifier string, redirect *url.URL, page *Error) {
	verifier = oauth2.GenerateVerifier()
	q := url.Values{
		"response_type": {"code"}, "client_id": {client}, "redirect_uri": {testRedirect}, "state": {"st-1"},
		"code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}, "code_challenge_method": {"S256"},
		"resource": {testResource}, "scope": {"hosts:read offline_access other:thing"},
	}
	if mod != nil {
		mod(q)
	}
	id, redirect, page = e.svc.Authorize(e.ctx, testIssuer, testResource, q, "192.0.2.10")
	return id, verifier, redirect, page
}

// code runs authorize + approve with the given scopes and days and returns the code and verifier.
func (e *flowEnv) code(client string, scopes []authz.Scope, days int) (code, verifier string) {
	e.t.Helper()
	id, verifier, redirect, page := e.authorize(client, nil)
	if id == "" {
		e.t.Fatalf("authorize: %v %+v", redirect, page)
	}
	to, err := e.svc.Approve(e.ctx, id, session, scopes, days, "192.0.2.10")
	if err != nil {
		e.t.Fatal(err)
	}
	u, err := url.Parse(to)
	if err != nil || !strings.HasPrefix(to, testRedirect+"?") || u.Query().Get("state") != "st-1" || u.Query().Get("iss") != testIssuer {
		e.t.Fatalf("approve redirect %q", to)
	}
	return u.Query().Get("code"), verifier
}

func (e *flowEnv) exchange(client, code, verifier string, mod func(f url.Values)) (TokenResponse, *Error) {
	f := url.Values{"grant_type": {"authorization_code"}, "client_id": {client}, "code": {code},
		"code_verifier": {verifier}, "redirect_uri": {testRedirect}, "resource": {testResource}}
	if mod != nil {
		mod(f)
	}
	return e.svc.Token(e.ctx, testIssuer, testResource, f, Basic{}, "192.0.2.10")
}

func (e *flowEnv) refresh(client, refresh string) (TokenResponse, *Error) {
	f := url.Values{"grant_type": {"refresh_token"}, "client_id": {client}, "refresh_token": {refresh}, "resource": {testResource}}
	return e.svc.Token(e.ctx, testIssuer, testResource, f, Basic{}, "192.0.2.10")
}

func (e *flowEnv) pair(client string, days int) TokenResponse {
	e.t.Helper()
	code, verifier := e.code(client, []authz.Scope{authz.ScopeHostsRead}, days)
	tr, oe := e.exchange(client, code, verifier, nil)
	if oe != nil {
		e.t.Fatalf("exchange: %+v", oe)
	}
	return tr
}

func (e *flowEnv) valid(access string) bool {
	_, err := e.svc.Authenticate(e.ctx, access, testResource, "192.0.2.10")
	if err != nil && !errors.Is(err, authz.ErrTokenInvalid) {
		e.t.Fatal(err)
	}
	return err == nil
}

func wantErr(t *testing.T, name string, oe *Error, code string) {
	t.Helper()
	if oe == nil || oe.Code != code {
		t.Fatalf("%s: want %s, got %+v", name, code, oe)
	}
}

func TestFlow(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		clock := newClock()
		e := &flowEnv{t: t, ctx: context.Background(), clock: clock, tokens: authz.NewTokens(s, clock.Now)}
		e.svc = New(Options{Store: s, Tokens: e.tokens, Now: clock.Now, Version: "test"})
		e.clientA, e.clientB = e.register("1"), e.register("2")

		// Happy path: the first token request sends client_id only in HTTP Basic (x/oauth2 auto-detect).
		id, verifier, _, page := e.authorize(e.clientA, nil)
		req, ok := e.svc.Request(id)
		if page != nil || !ok || strings.Join(req.Requested, ",") != "hosts:read" || strings.Join(req.Unknown, ",") != "other:thing" {
			t.Fatalf("request %+v %v %+v", req, ok, page)
		}
		approvedAt := clock.Now()
		to, err := e.svc.Approve(e.ctx, id, session, []authz.Scope{authz.ScopeHostsRead}, 90, "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(to)
		f := url.Values{"grant_type": {"authorization_code"}, "code": {u.Query().Get("code")}, "code_verifier": {verifier},
			"redirect_uri": {testRedirect}, "resource": {testResource}}
		tr, oe := e.svc.Token(e.ctx, testIssuer, testResource, f, Basic{User: url.QueryEscape(e.clientA), OK: true}, "192.0.2.10")
		if oe != nil || tr.TokenType != "Bearer" || tr.ExpiresIn != 3600 || tr.Scope != "hosts:read" ||
			!IsAccessToken(tr.AccessToken) || !strings.HasPrefix(tr.RefreshToken, "npmor_") {
			t.Fatalf("token: %+v %+v", tr, oe)
		}
		p, err := e.svc.Authenticate(e.ctx, tr.AccessToken, testResource, "192.0.2.10")
		if err != nil || !p.Can(authz.ScopeHostsRead, authz.KindHost, "h1") || p.CanAny(authz.ScopeHostsWrite) ||
			p.ExpiresAt == nil || p.ExpiresAt.UnixMilli() != approvedAt.Add(90*24*time.Hour).UnixMilli() {
			t.Fatalf("principal %+v %v", p, err)
		}
		if _, err := e.svc.Authenticate(e.ctx, tr.AccessToken, "https://other.example.com/mcp", "192.0.2.10"); err == nil {
			t.Fatal("access token accepted for another resource")
		}
		clock.Add(time.Minute)
		tr2, oe := e.refresh(e.clientA, tr.RefreshToken)
		if oe != nil || tr2.AccessToken == tr.AccessToken || tr2.RefreshToken == tr.RefreshToken || !e.valid(tr.AccessToken) || !e.valid(tr2.AccessToken) {
			t.Fatalf("refresh: %+v %+v", tr2, oe)
		}
		clock.Add(5 * time.Second)
		_, oe = e.refresh(e.clientA, tr.RefreshToken)
		wantErr(t, "refresh reuse within 10 s", oe, "invalid_grant")
		if !e.valid(tr2.AccessToken) {
			t.Fatal("grant revoked by a reuse within 10 s")
		}
		clock.Add(6 * time.Second)
		_, oe = e.refresh(e.clientA, tr.RefreshToken)
		wantErr(t, "refresh reuse after 11 s", oe, "invalid_grant")
		if e.valid(tr2.AccessToken) {
			t.Fatal("grant still active after a refresh token reuse")
		}

		// Authorization request errors.
		_, _, redirect, _ := e.authorize(e.clientA, func(q url.Values) { q.Set("code_challenge_method", "plain") })
		if redirect == nil || redirect.Query().Get("error") != "invalid_request" || redirect.Query().Get("iss") != testIssuer {
			t.Fatalf("plain: %v", redirect)
		}
		_, _, redirect, _ = e.authorize(e.clientA, func(q url.Values) { q.Del("code_challenge"); q.Del("code_challenge_method") })
		if redirect == nil || redirect.Query().Get("error") != "invalid_request" {
			t.Fatalf("missing challenge: %v", redirect)
		}
		for _, r := range []string{"http://app.example.com/cb", "https://app.example.com/other"} {
			_, _, redirect, page = e.authorize(e.clientA, func(q url.Values) { q.Set("redirect_uri", r) })
			if redirect != nil || page == nil || page.Status != 400 {
				t.Fatalf("redirect %s: %v %+v", r, redirect, page)
			}
		}
		_, _, redirect, _ = e.authorize(e.clientA, func(q url.Values) { q.Set("resource", "https://other.example.com/mcp") })
		if redirect == nil || redirect.Query().Get("error") != "invalid_target" || redirect.Query().Get("state") != "st-1" {
			t.Fatalf("other resource: %v", redirect)
		}

		// Code errors.
		code, verifier := e.code(e.clientA, []authz.Scope{authz.ScopeHostsRead}, 90)
		_, oe = e.exchange(e.clientA, code, oauth2.GenerateVerifier(), nil)
		wantErr(t, "wrong verifier", oe, "invalid_grant")
		code, verifier = e.code(e.clientA, []authz.Scope{authz.ScopeHostsRead}, 90)
		_, oe = e.exchange(e.clientA, code, verifier, func(f url.Values) { f.Set("resource", "https://other.example.com/mcp") })
		wantErr(t, "token resource", oe, "invalid_target")
		code, verifier = e.code(e.clientA, []authz.Scope{authz.ScopeHostsRead}, 90)
		_, oe = e.exchange(e.clientB, code, verifier, nil)
		wantErr(t, "code of A at B", oe, "invalid_grant")
		first, oe := e.exchange(e.clientA, code, verifier, nil)
		if oe != nil || !e.valid(first.AccessToken) {
			t.Fatalf("exchange after a foreign client try: %+v", oe)
		}
		_, oe = e.exchange(e.clientA, code, verifier, nil)
		wantErr(t, "code used twice", oe, "invalid_grant")
		if e.valid(first.AccessToken) {
			t.Fatal("grant of a reused code still active")
		}

		// A missing resource means /mcp.
		id, verifier, _, _ = e.authorize(e.clientA, func(q url.Values) { q.Del("resource") })
		to, err = e.svc.Approve(e.ctx, id, session, []authz.Scope{authz.ScopeHostsRead}, 90, "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		u, _ = url.Parse(to)
		tr, oe = e.exchange(e.clientA, u.Query().Get("code"), verifier, func(f url.Values) { f.Del("resource") })
		if oe != nil || !e.valid(tr.AccessToken) {
			t.Fatalf("missing resource: %+v", oe)
		}

		// Revocation and expiry.
		p, _ = e.svc.Authenticate(e.ctx, tr.AccessToken, testResource, "192.0.2.10")
		if err := e.tokens.Revoke(e.ctx, p.TokenID); err != nil || e.valid(tr.AccessToken) {
			t.Fatalf("revoked grant still valid: %v", err)
		}
		tr = e.pair(e.clientA, 90)
		clock.Add(61 * time.Minute)
		if e.valid(tr.AccessToken) {
			t.Fatal("expired access token accepted")
		}
		tr = e.pair(e.clientA, 1)
		clock.Add(25 * time.Hour)
		_, oe = e.refresh(e.clientA, tr.RefreshToken)
		wantErr(t, "refresh after grant expiry", oe, "invalid_grant")
		tr = e.pair(e.clientA, 90)
		e.svc.Revoke(e.ctx, url.Values{"token": {tr.RefreshToken}, "client_id": {e.clientA}}, Basic{})
		if e.valid(tr.AccessToken) {
			t.Fatal("revocation of the refresh token left the grant active")
		}

		// Approve and deny.
		id, _, _, _ = e.authorize(e.clientA, nil)
		if _, err := e.svc.Approve(e.ctx, id, session, []authz.Scope{authz.ScopeHostsRead}, 90, "192.0.2.10"); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.Approve(e.ctx, id, session, []authz.Scope{authz.ScopeHostsRead}, 90, "192.0.2.10"); !errors.Is(err, ErrRequestMissing) {
			t.Fatalf("approve twice: %v", err)
		}
		id, _, _, _ = e.authorize(e.clientA, nil)
		to, err = e.svc.Deny(e.ctx, id, session, "192.0.2.10")
		u, _ = url.Parse(to)
		if err != nil || u.Query().Get("error") != "access_denied" || u.Query().Get("state") != "st-1" || u.Query().Get("iss") != testIssuer {
			t.Fatalf("deny: %q %v", to, err)
		}
		for {
			n, err := e.svc.countActiveGrants(e.ctx, s.DB)
			if err != nil {
				t.Fatal(err)
			}
			if n >= maxGrants {
				break
			}
			if _, err := e.tokens.CreateGrant(e.ctx, nil, session, e.clientA, "OAuth: filler", []authz.Grant{{Scope: authz.ScopeHostsRead, Kind: authz.KindAll}}, clock.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
		id, _, _, _ = e.authorize(e.clientA, nil)
		if _, err := e.svc.Approve(e.ctx, id, session, []authz.Scope{authz.ScopeHostsRead}, 90, "192.0.2.10"); !errors.Is(err, ErrGrantLimit) {
			t.Fatalf("101st grant: %v", err)
		}
		if err := e.svc.prune(e.ctx); err != nil {
			t.Fatal(err)
		}
	})
}
