package fleet

import (
	"context"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func fleetPrincipal(t *testing.T, s *store.Store, scopes []authz.Scope) authz.Principal {
	t.Helper()
	ctx := context.Background()
	tk := authz.NewTokens(s, time.Now)
	tok, err := tk.CreateFleet(ctx, "fleet", "u1", allGrants())
	if err != nil {
		t.Fatal(err)
	}
	p, err := EffectivePrincipal(ctx, tk, Membership{ControllerName: "ctl", TokenID: tok.ID}, "alice", scopes)
	if err != nil {
		t.Fatal(err)
	}
	if p.Kind != authz.PrincipalFleet || p.Label != "ctl (alice)" {
		t.Fatalf("unexpected principal %+v", p)
	}
	return p
}

func TestEffectivePrincipalIntersect(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		p := fleetPrincipal(t, s, []authz.Scope{authz.ScopeHostsRead, authz.ScopeSitesDeploy})
		if !p.Can(authz.ScopeHostsRead, authz.KindAll, "*") {
			t.Error("hosts:read must stay")
		}
		if p.Can(authz.ScopeHostsWrite, authz.KindAll, "*") || p.Can(authz.ScopeSettingsWrite, authz.KindAll, "*") {
			t.Error("scopes the caller lacks must be gone")
		}
	})
}

func TestEffectivePrincipalNoCallerScopes(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		if p := fleetPrincipal(t, s, nil); len(p.Grants) != 0 {
			t.Fatalf("grants = %v", p.Grants)
		}
	})
}

func TestFleetTokenHiddenFromTokenAPI(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		tk := authz.NewTokens(s, time.Now)
		tok, err := tk.CreateFleet(ctx, "fleet", "u1", allGrants())
		if err != nil {
			t.Fatal(err)
		}
		if l, _ := tk.List(ctx); len(l) != 0 {
			t.Fatalf("list = %v", l)
		}
		if err := tk.Revoke(ctx, tok.ID); err != authz.ErrTokenNotFound {
			t.Fatalf("Revoke = %v", err)
		}
		if err := tk.RevokeFleet(ctx, tok.ID); err != nil {
			t.Fatal(err)
		}
	})
}

func allGrants() []authz.Grant {
	var g []authz.Grant
	for _, sc := range authz.AllScopes {
		g = append(g, authz.Grant{Scope: sc, Kind: authz.KindAll, ID: "*"})
	}
	return g
}
