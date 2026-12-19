package fleet_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

func fleetTables(t *testing.T, s *store.Store) []string {
	t.Helper()
	tables, err := fleetstore.FleetTables(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	return tables
}

// The fleet tables exist only while the role is not off: a controller creates them, going back to off drops them
// with the fleet.* keys (the identity stays).
func TestControllerRoleTables(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	repo := fleetstore.NewRepo(s, nil)
	svc := fleet.NewService(fleet.ServiceOptions{Repo: repo})
	actor := authz.Principal{Kind: authz.PrincipalSystem, Label: "test"}
	if err := s.KVSet(ctx, fleetstore.IdentityKey, "sealed"); err != nil {
		t.Fatal(err)
	}
	if ov, err := svc.Overview(ctx); err != nil || ov.Role != fleet.RoleOff {
		t.Fatalf("overview without tables: %+v %v", ov, err)
	}
	if err := svc.SetRole(ctx, actor, fleet.RoleController, false); err != nil {
		t.Fatal(err)
	}
	if got := fleetTables(t, s); len(got) != len(fleetstore.Tables) {
		t.Fatalf("tables as controller: %v", got)
	}
	name := "home"
	if _, err := svc.UpdateSettings(ctx, actor, &name, 5, false); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetRole(ctx, actor, fleet.RoleOff, false); err != nil {
		t.Fatal(err)
	}
	if got := fleetTables(t, s); len(got) != 0 {
		t.Fatalf("tables after role off: %v", got)
	}
	var n int
	if err := s.DB.QueryRow(`SELECT count(*) FROM kv WHERE key LIKE 'fleet.%' AND key <> 'fleet.identity'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("fleet keys left: %d %v", n, err)
	}
	if _, ok, _ := s.KVGet(ctx, fleetstore.IdentityKey); !ok {
		t.Fatal("identity deleted")
	}
}

// Pairing creates the tables; removing the controller drops them again.
func TestManagedRoleTables(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	repo := fleetstore.NewRepo(s, nil)
	tokens := authz.NewTokens(s, time.Now)
	host, ctrl := testKey(t), testKey(t)
	secret, _, err := fleet.NewPairing(ctx, repo, time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	if got := fleetTables(t, s); len(got) != 0 {
		t.Fatalf("tables before pairing: %v", got)
	}
	m := fleet.NewMember(fleet.MemberOptions{Repo: repo, Identity: host, Tokens: tokens})
	sock := fleet.NewSocket(fleet.SocketOptions{Repo: repo, Identity: host, Limiter: auth.NewLoginLimiter(time.Now), Pair: m.Pair, Member: m})
	srv := httptest.NewTLSServer(sock.Handler())
	defer srv.Close()
	body := `{"secret":"` + secret + `","controller_name":"ctl","controller_key":"` + authorizedKey(ctrl.PublicKey()) + `"}`
	res, err := srv.Client().Post(srv.URL+"/api/fleet/pair", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("pair: HTTP %d", res.StatusCode)
	}
	if got := fleetTables(t, s); len(got) != len(fleetstore.Tables) {
		t.Fatalf("tables when managed: %v", got)
	}
	if err := m.RemoveController(ctx, authz.Principal{Kind: authz.PrincipalSystem, Label: "test"}); err != nil {
		t.Fatal(err)
	}
	if got := fleetTables(t, s); len(got) != 0 {
		t.Fatalf("tables after leaving: %v", got)
	}
	if role, _ := repo.Role(ctx); role != fleet.RoleOff {
		t.Fatalf("role %q", role)
	}
}
