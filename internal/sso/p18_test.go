package sso_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sso"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sso/ssotest"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestRequiredGroups(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		idp := ssotest.New(t)
		svc := newService(t, s, idp, time.Now)
		if _, _, _, _, err := svc.SaveConfig(ctx, sso.ConfigInput{Enabled: true, Issuer: idp.URL(), ClientID: "npme-test",
			RequiredGroups: []string{"npme-admins", " npme-admins "}, GroupsClaim: "roles"}, false); err != nil {
			t.Fatal(err)
		}
		if cfg, _ := svc.Config(ctx); len(cfg.RequiredGroups) != 1 || cfg.GroupsClaim != "roles" {
			t.Fatalf("config %+v", cfg)
		}
		login := func(claim any) error {
			t.Helper()
			idp.SetClaims(func(c map[string]any) {
				if claim != nil {
					c["roles"] = claim
				}
			})
			authURL, cookie, err := svc.Begin(ctx, sso.FlowLogin, redirectURI, "/", "", "")
			if err != nil {
				t.Fatal(err)
			}
			_, err = svc.Finish(ctx, cookie, idp.Authorize(t, authURL, "user-1"), redirectURI)
			return err
		}
		for _, ok := range []any{"npme-admins", []any{"users", "npme-admins"}, map[string]any{"npme-admins": map[string]any{}}} {
			if err := login(ok); err != nil {
				t.Errorf("groups %v: %v", ok, err)
			}
		}
		for _, bad := range []any{nil, "users", []any{"users", 3}, "NPME-ADMINS"} {
			if err := login(bad); !errors.Is(err, sso.ErrGroupMissing) {
				t.Errorf("groups %v: %v, want ErrGroupMissing", bad, err)
			}
		}
	})
}

func TestOIDCOnly(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		idp := ssotest.New(t)
		svc := newService(t, s, idp, time.Now)
		in := sso.ConfigInput{Enabled: true, Issuer: idp.URL(), ClientID: "npme-test", OIDCOnly: true}
		if _, _, _, _, err := svc.SaveConfig(ctx, in, true); !errors.Is(err, sso.ErrOIDCOnlyNotLinked) {
			t.Fatalf("without a link: %v", err)
		}
		link, _, err := svc.AddLink(ctx, newUser(t, s), sso.Result{Issuer: idp.URL(), Subject: "user-1"})
		if err != nil {
			t.Fatal(err)
		}
		off := in
		off.Enabled = false
		if _, _, _, _, err := svc.SaveConfig(ctx, off, false); !errors.Is(err, sso.ErrOIDCOnlyNotLinked) {
			t.Fatalf("OIDC off: %v", err)
		}
		if _, _, _, _, err := svc.SaveConfig(ctx, in, false); err != nil {
			t.Fatal(err)
		}
		if !svc.OIDCOnly(ctx) {
			t.Fatal("OIDCOnly false after save")
		}
		if err := svc.CheckDeleteLink(ctx, link); !errors.Is(err, sso.ErrLastLink) {
			t.Fatalf("delete last link: %v", err)
		}
		if on, err := sso.DisableOIDCOnly(ctx, s); err != nil || !on {
			t.Fatalf("disable: %v %v", on, err)
		}
		cfg, err := svc.Config(ctx)
		if err != nil || cfg.OIDCOnly || !cfg.Enabled || cfg.Issuer != idp.URL() || svc.OIDCOnly(ctx) {
			t.Fatalf("after disable: %v %+v", err, cfg)
		}
		if on, err := sso.DisableOIDCOnly(ctx, s); err != nil || on {
			t.Fatalf("second disable: %v %v", on, err)
		}
	})
}
