package fleet

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// An instance whose last reported state lists a host on the copy blocks narrowing and deleting; an instance without
// a known state does not; the fleet apply is never blocked.
func TestShareInUseGuard(t *testing.T) {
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
	// i1 is offline with a reported state (its last reconcile); i2 has never reported
	ctrl.workers["i1"] = &worker{inst: fleetstore.Instance{ID: "i1", Name: "one"}, state: StateOffline, copiesKnown: true,
		copies: []CopyState{{Kind: KindCertificate, OriginID: "c1", Hash: "h", UsedBy: []string{"a.example.com", "b.example.com"}}}}
	svc := NewService(ServiceOptions{Repo: repo, Controller: ctrl})
	if err := repo.PutShare(ctx, fleetstore.Share{Kind: KindCertificate, ObjectID: "c1", Mode: ShareAll}); err != nil {
		t.Fatal(err)
	}
	obj := ShareObject{Kind: KindCertificate, ID: "c1", Name: "web", Shareable: true}
	admin := authz.Principal{Kind: authz.PrincipalSession, UserID: "u"}

	_, err = svc.UpdateShare(ctx, admin, obj, ShareSelected, []string{"i2"}, false)
	var iu *ShareInUseError
	if !errors.As(err, &iu) || iu.Instance != "one" || iu.Host != "a.example.com" {
		t.Fatalf("narrowing away from i1: %v", err)
	}
	if got := err.Error(); got != `Used by host "a.example.com" on instance "one".` {
		t.Fatalf("detail %q", got)
	}
	if row, _, _ := repo.GetShare(ctx, KindCertificate, "c1"); row.Mode != ShareAll {
		t.Fatalf("share changed: %+v", row)
	}
	// dropping only i2 (unknown state) is fine
	v, err := svc.UpdateShare(ctx, admin, obj, ShareSelected, []string{"i1"}, false)
	if err != nil || v.Mode != ShareSelected || len(v.Status) != 2 || v.Status[0].Status != ShareOffline ||
		v.Status[0].UsedBy[0] != "a.example.com" || v.Status[1].Status != ShareNotShared {
		t.Fatalf("narrow to i1: %+v %v", v, err)
	}

	if err := svc.ShareDeleteGuard(ctx, KindCertificate, "c1"); !errors.As(err, &iu) {
		t.Fatalf("delete guard: %v", err)
	}
	if err := svc.ShareDeleteGuard(fleetapply.WithApply(ctx), KindCertificate, "c1"); err != nil {
		t.Fatalf("delete guard for the apply: %v", err)
	}
	if err := svc.ShareDeleteGuard(ctx, KindDNSCredential, "c1"); err != nil {
		t.Fatalf("delete guard for a DNS credential: %v", err)
	}
	// a dry run checks too
	if _, err := svc.UpdateShare(ctx, admin, obj, ShareSelected, []string{"i2"}, true); !errors.As(err, &iu) {
		t.Fatalf("dry run must check too: %v", err)
	}
}
