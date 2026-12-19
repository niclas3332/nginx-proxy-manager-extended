package authz

import (
	"context"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// Revoking a fleet token also revokes the tokens created through it (root_id), and only those.
func TestRevokeFleetCascades(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		tk := NewTokens(s, func() time.Time { return fixedNow })
		child := func(fleetID string) string {
			t.Helper()
			p, err := tk.PrincipalFor(ctx, fleetID, "local")
			if err != nil {
				t.Fatal(err)
			}
			exp := fixedNow.Add(time.Hour)
			_, tok, err := tk.Create(ctx, p, "child", []Grant{{ScopeHostsRead, KindAll, "*"}}, &exp)
			if err != nil {
				t.Fatal(err)
			}
			return tok.ID
		}
		f1, err := tk.CreateFleet(ctx, "Fleet controller a", "u1", fullAdminGrants())
		if err != nil {
			t.Fatal(err)
		}
		f2, err := tk.CreateFleet(ctx, "Fleet controller b", "u1", fullAdminGrants())
		if err != nil {
			t.Fatal(err)
		}
		c1, c2 := child(f1.ID), child(f2.ID)
		_, other, err := tk.Create(ctx, admin(), "own", []Grant{{ScopeHostsRead, KindAll, "*"}}, nil)
		if err != nil {
			t.Fatal(err)
		}

		if err := tk.RevokeFleet(ctx, f1.ID); err != nil {
			t.Fatal(err)
		}
		if tk.Active(ctx, c1) == nil {
			t.Error("child of the revoked fleet token is still active")
		}
		if err := tk.Active(ctx, c2); err != nil {
			t.Errorf("child of another fleet token: %v", err)
		}

		n, err := tk.RevokeAllFleet(ctx)
		if err != nil || n != 1 {
			t.Fatalf("RevokeAllFleet = %d, %v", n, err)
		}
		if tk.Active(ctx, c2) == nil {
			t.Error("child of a fleet token survived RevokeAllFleet")
		}
		if err := tk.Active(ctx, other.ID); err != nil {
			t.Errorf("a token of the admin was revoked: %v", err)
		}
	})
}
