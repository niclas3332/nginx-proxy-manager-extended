package proxy

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestFleetManagedAccessList(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, _, _ := setup(t, s)
		list := func(name string) hosts.AccessList {
			return hosts.AccessList{Name: name, Satisfy: "all", Users: []hosts.BasicUser{{Username: "bob", Password: "secret-1"}}}
		}
		created, err := svc.CreateAccessList(ctx, actor, list("team"), false)
		if err != nil {
			t.Fatal(err)
		}
		id := created.Item.ID
		managed := true
		svc.SetManagedCheck(func(_ context.Context, kind, got string) bool {
			return managed && kind == fleetapply.KindAccessList && got == id
		})

		if _, err := svc.UpdateAccessList(ctx, actor, id, list("other"), false); !errors.Is(err, fleetapply.ErrManaged) {
			t.Fatalf("update: %v, want ErrManaged", err)
		}
		if _, err := svc.DeleteAccessList(ctx, actor, id, true); !errors.Is(err, fleetapply.ErrManaged) {
			t.Fatalf("delete dry run: %v, want ErrManaged", err)
		}
		upd := list("team")
		upd.ID = id
		if _, err := svc.ImportBatch(ctx, actor, Batch{Update: BatchUpdate{AccessLists: []hosts.AccessList{upd}}}, false); !errors.Is(err, fleetapply.ErrManaged) {
			t.Fatalf("import batch: %v, want ErrManaged", err)
		}

		// the commit function runs inside the write tx, after the write; its error rolls the write back
		var seen []string
		commit := func(fail bool) context.Context {
			return fleetapply.WithCommit(ctx, func(ctx context.Context, tx *sql.Tx, got string) error {
				var name string
				if err := tx.QueryRowContext(ctx, s.Rebind("SELECT name FROM access_lists WHERE id = ?"), got).Scan(&name); err != nil {
					return err
				}
				seen = append(seen, got+"="+name)
				if fail {
					return errors.New("copy row failed")
				}
				return nil
			})
		}
		if _, err := svc.UpdateAccessList(commit(true), actor, id, list("other"), false); err == nil || err.Error() != "copy row failed" {
			t.Fatalf("failing commit: %v", err)
		}
		if got, _ := svc.GetAccessList(ctx, id); got.Name != "team" {
			t.Fatalf("failed commit kept the write: %q", got.Name)
		}
		if _, err := svc.UpdateAccessList(commit(false), actor, id, list("other"), false); err != nil {
			t.Fatal(err)
		}
		if got, _ := svc.GetAccessList(ctx, id); got.Name != "other" {
			t.Fatalf("name = %q, want other", got.Name)
		}
		if len(seen) != 2 || seen[1] != id+"=other" {
			t.Fatalf("commit saw %v", seen)
		}

		// the delete guard runs before a delete of a local list, also on dry runs
		managed = false
		guardErr := errors.New("used on an instance")
		svc.SetDeleteGuard(func(_ context.Context, kind, got string) error {
			if kind == fleetapply.KindAccessList && got == id {
				return guardErr
			}
			return nil
		})
		if _, err := svc.DeleteAccessList(ctx, actor, id, true); !errors.Is(err, guardErr) {
			t.Fatalf("guarded delete: %v", err)
		}
		svc.SetDeleteGuard(nil)
		if _, err := svc.DeleteAccessList(fleetapply.WithApply(ctx), actor, id, false); err != nil {
			t.Fatalf("delete: %v", err)
		}
	})
}
