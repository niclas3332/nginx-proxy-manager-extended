package oauth

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestConfidentialClient(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		clock := newClock()
		e := &flowEnv{t: t, ctx: context.Background(), clock: clock, tokens: authz.NewTokens(s, clock.Now)}
		e.svc = New(Options{Store: s, Tokens: e.tokens, Now: clock.Now, Version: "test"})

		var verr *hosts.ValidationError
		if _, _, err := e.svc.CreateClient(e.ctx, "Agent", []string{"javascript:alert(1)"}, false); !errors.As(err, &verr) {
			t.Fatalf("bad redirect URI: %v", err)
		}
		c, secret, err := e.svc.CreateClient(e.ctx, "Agent", []string{testRedirect}, false)
		if err != nil || c.Kind != KindConfidential || !strings.HasPrefix(secret, secretPrefix) {
			t.Fatalf("create: %+v %q %v", c, secret, err)
		}
		var stored string
		if err := s.DB.QueryRowContext(e.ctx, s.Rebind("SELECT secret_hash FROM oauth_clients WHERE id = ?"), c.ID).Scan(&stored); err != nil ||
			stored != hashSecret(secret) {
			t.Fatalf("stored hash %q %v", stored, err)
		}

		// Without the secret, with a wrong one, or with both methods at once the exchange is refused before the code is
		// used; client_secret_basic then works.
		code, verifier := e.code(c.ID, []authz.Scope{authz.ScopeHostsRead}, 30)
		_, oe := e.exchange(c.ID, code, verifier, nil)
		wantErr(t, "no secret", oe, "invalid_client")
		_, oe = e.exchange(c.ID, code, verifier, func(f url.Values) { f.Set("client_secret", "npmocs_wrong") })
		wantErr(t, "wrong secret", oe, "invalid_client")
		f := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier},
			"redirect_uri": {testRedirect}, "resource": {testResource}, "client_secret": {secret}}
		basic := Basic{User: url.QueryEscape(c.ID), Password: url.QueryEscape(secret), OK: true}
		_, oe = e.svc.Token(e.ctx, testResource, f, basic, "192.0.2.10")
		wantErr(t, "two methods", oe, "invalid_request")
		f.Del("client_secret")
		tr, oe := e.svc.Token(e.ctx, testResource, f, basic, "192.0.2.10")
		if oe != nil || !e.valid(tr.AccessToken) {
			t.Fatalf("client_secret_basic: %+v", oe)
		}

		// The grant keeps the approved redirect URI.
		list, err := e.tokens.List(e.ctx)
		if err != nil || len(list) != 1 || list[0].OAuthRedirectURI != testRedirect {
			t.Fatalf("grants %+v %v", list, err)
		}

		// Refresh with client_secret_post; without the secret it is refused.
		_, oe = e.refresh(c.ID, tr.RefreshToken)
		wantErr(t, "refresh without secret", oe, "invalid_client")
		rf := url.Values{"grant_type": {"refresh_token"}, "client_id": {c.ID}, "client_secret": {secret},
			"refresh_token": {tr.RefreshToken}, "resource": {testResource}}
		if _, oe := e.svc.Token(e.ctx, testResource, rf, Basic{}, "192.0.2.10"); oe != nil {
			t.Fatalf("client_secret_post refresh: %+v", oe)
		}

		// A public client still may not send a secret.
		pub := e.register("3")
		_, oe = e.exchange(pub, "x", "y", func(f url.Values) { f.Set("client_secret", "s") })
		wantErr(t, "public client with secret", oe, "invalid_client")
	})
}

func TestCORSOrigins(t *testing.T) {
	got, err := NormalizeCORSOrigins([]string{"HTTP://LocalHost:6274", "http://localhost:6274", "https://inspector.example.com"})
	if err != nil || strings.Join(got, ",") != "http://localhost:6274,https://inspector.example.com" {
		t.Fatalf("normalize: %v %v", got, err)
	}
	for _, bad := range []string{"*", "null", "https://example.com/", "https://example.com/path", "ftp://example.com",
		"https://user@example.com", "https://*.example.com", "https://example.com?x"} {
		if _, err := NormalizeCORSOrigins([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
