package authz

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

var tokenRe = regexp.MustCompile(`^npme_[0-9a-f]{32}_[A-Za-z0-9_-]{43}$`)

var fixedNow = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

func admin() Principal {
	return Principal{Kind: PrincipalSession, UserID: "u1", Grants: fullAdminGrants()}
}

func TestTokenCreateAuthenticate(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		tk := NewTokens(s, func() time.Time { return fixedNow })
		grants := []Grant{{ScopeSitesDeploy, KindSite, "shop"}, {ScopeAnalyticsRead, KindAll, "*"}}
		plain, tok, err := tk.Create(ctx, admin(), "ci", grants, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !tokenRe.MatchString(plain) {
			t.Fatalf("bad plaintext format %q", plain)
		}
		p, err := tk.Authenticate(ctx, plain, "10.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		if p.Kind != PrincipalToken || p.TokenID != tok.ID || len(p.Grants) != 2 {
			t.Fatalf("unexpected principal %+v", p)
		}
		if !p.Can(ScopeSitesDeploy, KindSite, "shop") || p.Can(ScopeSitesDeploy, KindSite, "blog") {
			t.Error("grants not applied")
		}

		var hash string
		if err := s.DB.QueryRowContext(ctx, s.Rebind("SELECT secret_hash FROM api_tokens WHERE id = ?"), tok.ID).Scan(&hash); err != nil {
			t.Fatal(err)
		}
		secret := plain[strings.LastIndex(plain, "_")+1:]
		if hash == secret || strings.Contains(plain, hash) {
			t.Error("secret stored in plain form")
		}
		list, err := tk.List(ctx)
		if err != nil || len(list) != 1 || list[0].LastUsedIP != "10.0.0.1" || list[0].LastUsedAt == nil {
			t.Fatalf("list: %+v %v", list, err)
		}
	})
}

func TestGrantExceedsOwn(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		tk := NewTokens(s, func() time.Time { return fixedNow })
		creator := Principal{Kind: PrincipalToken, UserID: "u1", Grants: []Grant{
			{ScopeTokensWrite, KindAll, "*"}, {ScopeSitesDeploy, KindSite, "shop"},
		}}
		_, _, err := tk.Create(ctx, creator, "x", []Grant{{ScopeSitesDeploy, KindSite, "blog"}}, nil)
		if !errors.Is(err, ErrGrantExceedsOwn) {
			t.Fatalf("want ErrGrantExceedsOwn, got %v", err)
		}
		exp := fixedNow.Add(time.Hour) // a token creator must set an expiry
		if _, _, err := tk.Create(ctx, creator, "x", []Grant{{ScopeSitesDeploy, KindSite, "shop"}}, &exp); err != nil {
			t.Fatal(err)
		}
		for _, g := range []Grant{{ScopeSitesDeploy, "bogus", "shop"}, {ScopeSitesDeploy, KindSite, ""}} {
			if _, _, err := tk.Create(ctx, creator, "x", []Grant{g}, nil); !errors.Is(err, ErrInvalidGrant) {
				t.Fatalf("grant %+v: want ErrInvalidGrant, got %v", g, err)
			}
		}
		if _, _, err := tk.Create(ctx, creator, "x", nil, nil); !errors.Is(err, ErrNoGrants) {
			t.Fatalf("want ErrNoGrants, got %v", err)
		}
		if _, _, err := tk.Create(ctx, creator, "x", []Grant{{"bogus:scope", KindAll, "*"}}, nil); !errors.Is(err, ErrUnknownScope) {
			t.Fatalf("want ErrUnknownScope, got %v", err)
		}
	})
}

func TestTokenExpiryRules(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		tk := NewTokens(s, func() time.Time { return fixedNow })
		parentExp := fixedNow.Add(time.Hour)
		parent := Principal{Kind: PrincipalToken, UserID: "u1", ExpiresAt: &parentExp,
			Grants: []Grant{{ScopeTokensWrite, KindAll, "*"}, {ScopeHostsRead, KindAll, "*"}}}
		later := fixedNow.Add(2 * time.Hour)
		past := fixedNow.Add(-time.Minute)
		grants := []Grant{{ScopeHostsRead, KindAll, "*"}}
		cases := []struct {
			name    string
			creator Principal
			exp     *time.Time
			want    error
		}{
			{"token creator without expiry", parent, nil, ErrExpiryRequired},
			{"child expiry after parent", parent, &later, ErrExpiryExceedsParent},
			{"expiry in the past", admin(), &past, ErrExpiryInPast},
		}
		for _, c := range cases {
			if _, _, err := tk.Create(ctx, c.creator, "x", grants, c.exp); !errors.Is(err, c.want) {
				t.Errorf("%s: want %v, got %v", c.name, c.want, err)
			}
		}
	})
}

func TestRevokedAndExpiredTokensRejected(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		now := fixedNow
		tk := NewTokens(s, func() time.Time { return now })
		grants := []Grant{{ScopeHostsRead, KindAll, "*"}}

		revoked, tokR, err := tk.Create(ctx, admin(), "r", grants, nil)
		if err != nil {
			t.Fatal(err)
		}
		exp := now.Add(time.Hour)
		expiring, _, err := tk.Create(ctx, admin(), "e", grants, &exp)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tk.Authenticate(ctx, expiring, ""); err != nil {
			t.Fatal(err)
		}
		if err := tk.Revoke(ctx, tokR.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := tk.Authenticate(ctx, revoked, ""); !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("revoked: %v", err)
		}
		now = now.Add(2 * time.Hour)
		if _, err := tk.Authenticate(ctx, expiring, ""); !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("expired: %v", err)
		}
		if _, err := tk.Authenticate(ctx, "garbage", ""); !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("garbage: %v", err)
		}
	})
}

func TestTokenActive(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		now := fixedNow
		tk := NewTokens(s, func() time.Time { return now })
		grants := []Grant{{ScopeHostsRead, KindAll, "*"}}

		_, tokR, err := tk.Create(ctx, admin(), "r", grants, nil)
		if err != nil {
			t.Fatal(err)
		}
		exp := now.Add(time.Hour)
		_, tokE, err := tk.Create(ctx, admin(), "e", grants, &exp)
		if err != nil {
			t.Fatal(err)
		}
		if err := tk.Active(ctx, tokR.ID); err != nil {
			t.Errorf("fresh: %v", err)
		}
		if err := tk.Revoke(ctx, tokR.ID); err != nil {
			t.Fatal(err)
		}
		if err := tk.Active(ctx, tokR.ID); !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("revoked: %v", err)
		}
		if err := tk.Active(ctx, tokE.ID); err != nil {
			t.Errorf("not yet expired: %v", err)
		}
		now = now.Add(2 * time.Hour)
		if err := tk.Active(ctx, tokE.ID); !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("expired: %v", err)
		}
		if err := tk.Active(ctx, "00000000000000000000000000000000"); !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("unknown: %v", err)
		}
	})
}

func TestAuthenticateRejections(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		tk := NewTokens(s, func() time.Time { return fixedNow })
		plain, tok, err := tk.Create(ctx, admin(), "t", []Grant{{ScopeHostsRead, KindAll, "*"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		exp := fixedNow
		atNow, _, err := tk.Create(ctx, admin(), "e", []Grant{{ScopeHostsRead, KindAll, "*"}}, &exp)
		if err != nil {
			t.Fatal(err)
		}
		secret := plain[len(plain)-43:]
		wrongSecret := secret[:42] + "A"
		if wrongSecret == secret {
			wrongSecret = secret[:42] + "B"
		}
		cases := map[string]string{
			"wrong secret":   "npme_" + tok.ID + "_" + wrongSecret,
			"unknown id":     "npme_" + strings.Repeat("0", 32) + "_" + secret,
			"uppercase id":   "npme_" + strings.ToUpper(tok.ID) + "_" + secret,
			"wrong prefix":   "npmx_" + tok.ID + "_" + secret,
			"too short":      plain[:len(plain)-1],
			"expires at now": atNow,
		}
		for name, in := range cases {
			if _, err := tk.Authenticate(ctx, in, ""); !errors.Is(err, ErrTokenInvalid) {
				t.Errorf("%s: want ErrTokenInvalid, got %v", name, err)
			}
		}
	})
}

func TestOAuthGrant(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		tk := NewTokens(s, func() time.Time { return fixedNow })
		grants := []Grant{{ScopeAnalyticsRead, KindAll, "*"}}
		exp := fixedNow.Add(time.Hour)
		tok, err := tk.CreateGrant(ctx, nil, admin(), "client-1", "MCP client", grants, exp)
		if err != nil {
			t.Fatal(err)
		}
		list, err := tk.List(ctx)
		if err != nil || len(list) != 1 || list[0].Kind != TokenKindOAuth || list[0].OAuthClientID != "client-1" {
			t.Fatalf("list: %+v %v", list, err)
		}
		if _, err := tk.Authenticate(ctx, "npme_"+tok.ID+"_"+strings.Repeat("a", 43), "192.0.2.1"); !errors.Is(err, ErrTokenInvalid) {
			t.Fatalf("authenticate: %v", err)
		}
		p, err := tk.PrincipalFor(ctx, tok.ID, "192.0.2.1")
		if err != nil || len(p.Grants) != 1 || !p.Can(ScopeAnalyticsRead, KindAll, "*") || p.ExpiresAt == nil {
			t.Fatalf("principal: %+v %v", p, err)
		}
		creator := Principal{Kind: PrincipalToken, UserID: "u1", Grants: []Grant{{ScopeSitesRead, KindAll, "*"}}, ExpiresAt: &exp}
		if _, err := tk.CreateGrant(ctx, nil, creator, "client-1", "x", grants, exp); !errors.Is(err, ErrGrantExceedsOwn) {
			t.Fatalf("want ErrGrantExceedsOwn, got %v", err)
		}
		if err := tk.Revoke(ctx, tok.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := tk.PrincipalFor(ctx, tok.ID, "192.0.2.1"); !errors.Is(err, ErrTokenInvalid) {
			t.Fatalf("revoked: %v", err)
		}
	})
}

// A token created by a token has the root of its creator; a token created by a session is its own root.
func TestTokenRoot(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		tk := NewTokens(s, func() time.Time { return fixedNow })
		exp := fixedNow.Add(time.Hour)
		grants := []Grant{{ScopeAnalyticsRead, KindAll, "*"}}
		plain, root, err := tk.Create(ctx, admin(), "root", grants, &exp)
		if err != nil {
			t.Fatal(err)
		}
		rp, err := tk.Authenticate(ctx, plain, "")
		if err != nil || rp.RootTokenID != root.ID {
			t.Fatalf("root principal %+v %v", rp, err)
		}
		plain2, child, err := tk.Create(ctx, rp, "child", grants, &exp)
		if err != nil {
			t.Fatal(err)
		}
		cp, err := tk.Authenticate(ctx, plain2, "")
		if err != nil || cp.TokenID != child.ID || cp.RootTokenID != root.ID {
			t.Fatalf("child principal %+v %v", cp, err)
		}
		_, grand, err := tk.Create(ctx, cp, "grandchild", grants, &exp)
		if err != nil {
			t.Fatal(err)
		}
		gp, err := tk.PrincipalFor(ctx, grand.ID, "")
		if err != nil || gp.RootTokenID != root.ID {
			t.Fatalf("grandchild principal %+v %v", gp, err)
		}
	})
}
