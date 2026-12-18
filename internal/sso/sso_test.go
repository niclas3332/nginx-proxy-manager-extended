package sso_test

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sso"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sso/ssotest"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

const redirectURI = "https://npme.example.test/api/v1/auth/oidc/callback"

func newService(t *testing.T, s *store.Store, idp *ssotest.IdP, now func() time.Time) *sso.Service {
	t.Helper()
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	o := sso.Options{Store: s, Box: box, Now: now}
	if idp != nil {
		o.Client = idp.Client()
	}
	return sso.New(o)
}

func newUser(t *testing.T, s *store.Store) string {
	t.Helper()
	u, err := auth.NewUsers(s).Create(context.Background(), "admin", "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func ptr(s string) *string { return &s }

func TestConfig(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		idp := ssotest.New(t)
		svc := newService(t, s, idp, time.Now)

		in := sso.ConfigInput{Enabled: true, Issuer: "http://auth.example.test", ClientID: "npme"}
		var verr *hosts.ValidationError
		if _, _, _, _, err := svc.SaveConfig(ctx, in, false); !errors.As(err, &verr) || verr.Field != "issuer" {
			t.Fatalf("http issuer: %v", err)
		}

		idp.SetIssuer("https://other.example.test")
		in.Issuer = idp.URL()
		if _, _, _, _, err := svc.SaveConfig(ctx, in, false); !errors.Is(err, sso.ErrDiscovery) || !strings.Contains(err.Error(), "issuer mismatch") {
			t.Fatalf("issuer mismatch: %v", err)
		}
		idp.SetIssuer(idp.URL())

		in.ClientSecret = ptr("fake-client-secret")
		_, after, changed, _, err := svc.SaveConfig(ctx, in, false)
		if err != nil || !changed || !after.SecretSet || after.DisplayName != sso.DefaultDisplayName {
			t.Fatalf("save: %v %v %+v", err, changed, after)
		}
		cfg, err := svc.Config(ctx)
		if err != nil || !cfg.SecretSet || cfg.Issuer != idp.URL() || !cfg.Enabled {
			t.Fatalf("read: %v %+v", err, cfg)
		}
		stored, _, err := s.KVGet(ctx, "auth.oidc_secret")
		if err != nil || stored == "" || strings.Contains(stored, "fake-client-secret") {
			t.Fatalf("stored secret %q %v", stored, err)
		}

		in.ClientSecret = nil
		if _, after, changed, _, err := svc.SaveConfig(ctx, in, false); err != nil || changed || !after.SecretSet {
			t.Fatalf("keep secret: %v %v %+v", err, changed, after)
		}
		in.ClientSecret = ptr("")
		if _, after, changed, _, err := svc.SaveConfig(ctx, in, false); err != nil || !changed || after.SecretSet {
			t.Fatalf("clear secret: %v %v %+v", err, changed, after)
		}
		if cfg, _ := svc.Config(ctx); cfg.SecretSet {
			t.Fatal("secret still set")
		}

		if _, _, err := svc.AddLink(ctx, newUser(t, s), sso.Result{Issuer: idp.URL(), Subject: "user-1"}); err != nil {
			t.Fatal(err)
		}
		moved := sso.ConfigInput{Issuer: "https://new.example.test", ClientID: "npme"}
		if _, _, _, n, err := svc.SaveConfig(ctx, moved, true); err != nil || n != 1 {
			t.Fatalf("dry run: %d %v", n, err)
		}
		if _, _, _, n, err := svc.SaveConfig(ctx, moved, false); err != nil || n != 1 {
			t.Fatalf("issuer change: %d %v", n, err)
		}
		if list, err := svc.Links(ctx); err != nil || len(list) != 0 {
			t.Fatalf("links after issuer change: %v %v", list, err)
		}
	})
}

func TestFlow(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		idp := ssotest.New(t)
		clock := time.Now()
		svc := newService(t, s, idp, func() time.Time { return clock })
		if _, _, _, _, err := svc.SaveConfig(ctx, sso.ConfigInput{Enabled: true, Issuer: idp.URL(), ClientID: "npme-test",
			ClientSecret: ptr("fake-client-secret")}, false); err != nil {
			t.Fatal(err)
		}
		begin := func() (string, string) {
			t.Helper()
			authURL, cookie, err := svc.Begin(ctx, sso.FlowLogin, redirectURI, "/hosts", "", "")
			if err != nil {
				t.Fatal(err)
			}
			return authURL, cookie
		}

		authURL, cookie := begin()
		u, _ := url.Parse(authURL)
		if q := u.Query(); q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("nonce") == "" {
			t.Fatalf("auth URL %s", authURL)
		}
		q := idp.Authorize(t, authURL, "user-1")
		res, err := svc.Finish(ctx, cookie, q, redirectURI)
		if err != nil || res.Issuer != idp.URL() || res.Subject != "user-1" || res.Kind != sso.FlowLogin ||
			res.Next != "/hosts" || res.Label != "octo" {
			t.Fatalf("finish: %v %+v", err, res)
		}
		if _, err := svc.Finish(ctx, cookie, q, redirectURI); !errors.Is(err, sso.ErrStateInvalid) {
			t.Fatalf("replayed state: %v", err)
		}

		authURL, cookie = begin()
		q = idp.Authorize(t, authURL, "user-1")
		if _, err := svc.Finish(ctx, "", q, redirectURI); !errors.Is(err, sso.ErrStateInvalid) {
			t.Fatalf("missing cookie: %v", err)
		}
		_, other := begin()
		if _, err := svc.Finish(ctx, other, q, redirectURI); !errors.Is(err, sso.ErrStateInvalid) {
			t.Fatalf("other flow's cookie: %v", err)
		}
		if _, err := svc.Finish(ctx, cookie, q, redirectURI); err != nil {
			t.Fatalf("own cookie after a foreign try: %v", err)
		}

		for name, tc := range map[string]struct {
			claims func(c map[string]any)
			query  func(q url.Values)
			want   error
			class  string // part of the error text: the provider cases must fail for the named reason
		}{
			"wrong nonce":    {claims: func(c map[string]any) { c["nonce"] = "other" }, want: sso.ErrStateInvalid},
			"other audience": {claims: func(c map[string]any) { c["aud"] = "other-client" }, want: sso.ErrProvider, class: "another audience"},
			"azp of another": {claims: func(c map[string]any) { c["aud"] = []string{"npme-test", "other"}; c["azp"] = "other" }, want: sso.ErrProvider, class: "another client"},
			"several aud":    {claims: func(c map[string]any) { c["aud"] = []string{"npme-test", "other"} }, want: sso.ErrProvider, class: "without azp"},
			"expired":        {claims: func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }, want: sso.ErrProvider, class: "expired"},
			"iss parameter":  {query: func(q url.Values) { q.Set("iss", "https://evil.example.test") }, want: sso.ErrStateInvalid},
			"access denied":  {query: func(q url.Values) { q.Del("code"); q.Set("error", "access_denied") }, want: sso.ErrProvider, class: "access_denied"},
			"no code":        {query: func(q url.Values) { q.Del("code") }, want: sso.ErrStateInvalid},
			"other redirect": {query: func(q url.Values) {}, want: sso.ErrStateInvalid},
			"empty subject":  {claims: func(c map[string]any) { c["sub"] = "" }, want: sso.ErrProvider, class: "subject"},
		} {
			idp.SetClaims(tc.claims)
			authURL, cookie := begin()
			q := idp.Authorize(t, authURL, "user-1")
			ru := redirectURI
			if tc.query != nil {
				tc.query(q)
			}
			if name == "other redirect" {
				ru = "https://other.example.test/api/v1/auth/oidc/callback"
			}
			if _, err := svc.Finish(ctx, cookie, q, ru); !errors.Is(err, tc.want) || !strings.Contains(fmt.Sprint(err), tc.class) {
				t.Errorf("%s: %v, want %v (%s)", name, err, tc.want, tc.class)
			}
		}
		idp.SetClaims(nil)

		authURL, cookie = begin()
		q = idp.Authorize(t, authURL, "user-1")
		clock = clock.Add(11 * time.Minute)
		if _, err := svc.Finish(ctx, cookie, q, redirectURI); !errors.Is(err, sso.ErrStateInvalid) {
			t.Fatalf("old flow: %v", err)
		}

		hold := svc.HoldTOTP("user-id", "link-id")
		for range 4 { // 4 wrong codes keep the pending login
			if id, link, ok := svc.TOTPUser(hold); !ok || id != "user-id" || link != "link-id" {
				t.Fatalf("pending login: %q %q %v", id, link, ok)
			}
			svc.TOTPResult(hold, false)
		}
		svc.TOTPResult(hold, false)
		if _, _, ok := svc.TOTPUser(hold); ok {
			t.Fatal("pending login after 5 wrong codes")
		}
		// Parallel requests: at most 5 codes are checked, also before the first result.
		hold = svc.HoldTOTP("user-id", "link-id")
		var wg sync.WaitGroup
		var got atomic.Int32
		for range 20 {
			wg.Go(func() {
				if _, _, ok := svc.TOTPUser(hold); ok {
					got.Add(1)
				}
			})
		}
		wg.Wait()
		if got.Load() != 5 {
			t.Fatalf("%d parallel code checks, want 5", got.Load())
		}
		for range 5 {
			svc.TOTPResult(hold, false)
		}
		if _, _, ok := svc.TOTPUser(hold); ok {
			t.Fatal("pending login after 5 parallel wrong codes")
		}
		hold = svc.HoldTOTP("user-id", "link-id")
		svc.TOTPResult(hold, true)
		if _, _, ok := svc.TOTPUser(hold); ok {
			t.Fatal("pending login used twice")
		}
		hold = svc.HoldTOTP("user-id", "link-id")
		clock = clock.Add(6 * time.Minute)
		if _, _, ok := svc.TOTPUser(hold); ok {
			t.Fatal("pending login after 6 minutes")
		}
	})
}

func TestLinks(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc := newService(t, s, nil, time.Now)
		user := newUser(t, s)
		r := sso.Result{Issuer: "https://auth.example.test", Subject: "user-1", Label: "octo"}
		l, created, err := svc.AddLink(ctx, user, r)
		if err != nil || !created || l.ID == "" {
			t.Fatalf("add: %v %v %+v", err, created, l)
		}
		again, created, err := svc.AddLink(ctx, user, r)
		if err != nil || created || again.ID != l.ID {
			t.Fatalf("add again: %v %v %+v", err, created, again)
		}
		found, err := svc.FindLink(ctx, r.Issuer, r.Subject)
		if err != nil || found.ID != l.ID || found.Label != "octo" || !found.LastLoginAt.IsZero() {
			t.Fatalf("find: %v %+v", err, found)
		}
		if err := svc.TouchLink(ctx, l.ID); err != nil {
			t.Fatal(err)
		}
		if list, err := svc.Links(ctx); err != nil || len(list) != 1 || list[0].LastLoginAt.IsZero() {
			t.Fatalf("list: %v %+v", err, list)
		}
		if _, err := svc.FindLink(ctx, r.Issuer, "user-2"); !errors.Is(err, sso.ErrNotLinked) {
			t.Fatalf("unknown subject: %v", err)
		}
		if del, err := svc.DeleteLink(ctx, l.ID); err != nil || del.Subject != "user-1" {
			t.Fatalf("delete: %v %+v", err, del)
		}
		if _, err := svc.DeleteLink(ctx, l.ID); !errors.Is(err, sso.ErrNotLinked) {
			t.Fatalf("delete again: %v", err)
		}
	})
}
