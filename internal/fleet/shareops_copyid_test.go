package fleet

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/transport"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// The share view names the copy's ID on an instance that reported it (the UI picks the copy right after sharing); an
// instance without the copy has none.
func TestShareViewCopyID(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := fleetstore.Migrate(ctx, s.DB, s.Dialect); err != nil {
		t.Fatal(err)
	}
	repo := fleetstore.NewRepo(s, nil)
	if err := repo.SetRoleIf(ctx, RoleOff, RoleController); err != nil {
		t.Fatal(err)
	}
	for _, i := range []fleetstore.Instance{
		{ID: "i1", Name: "one", URL: "https://one.example.com/api/fleet/connect", HostKey: "SHA256:a", Priority: 1},
		{ID: "i2", Name: "two", URL: "https://two.example.com/api/fleet/connect", HostKey: "SHA256:b", Priority: 2},
	} {
		if err := repo.CreateInstance(ctx, &i); err != nil {
			t.Fatal(err)
		}
	}
	ctrl := NewController(ControllerOptions{Repo: repo})
	ctrl.workers["i1"] = &worker{inst: fleetstore.Instance{ID: "i1", Name: "one"}, state: StateOnline, conn: &transport.Conn{},
		compatible: true, copiesKnown: true, copies: []CopyState{{Kind: KindDNSCredential, OriginID: "d1", Hash: "h", LocalID: "local-d1"}}}
	ctrl.workers["i2"] = &worker{inst: fleetstore.Instance{ID: "i2", Name: "two"}, state: StateOnline, conn: &transport.Conn{},
		compatible: true, copiesKnown: true}
	svc := NewService(ServiceOptions{Repo: repo, Controller: ctrl})
	if err := repo.PutShare(ctx, fleetstore.Share{Kind: KindDNSCredential, ObjectID: "d1", Mode: ShareAll}); err != nil {
		t.Fatal(err)
	}
	views, err := svc.Shares(ctx, []ShareObject{{Kind: KindDNSCredential, ID: "d1", Name: "dns", Shareable: true}})
	if err != nil || len(views) != 1 || len(views[0].Status) != 2 {
		t.Fatalf("views: %+v %v", views, err)
	}
	one, two := views[0].Status[0], views[0].Status[1]
	if one.Status != ShareCopied || one.CopyID != "local-d1" {
		t.Fatalf("instance with the copy: %+v", one)
	}
	if two.Status != SharePending || two.CopyID != "" {
		t.Fatalf("instance without the copy: %+v", two)
	}
}
