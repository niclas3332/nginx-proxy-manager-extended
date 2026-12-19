package fleetstore_test

import (
	"context"
	"testing"
	"time"

	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func fleetKeys(t *testing.T, s *store.Store) []string {
	t.Helper()
	rows, err := s.DB.Query(`SELECT key FROM kv WHERE key LIKE 'fleet.%' ORDER BY key`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		out = append(out, k)
	}
	return out
}

// After Reset the schema has no fleet_ table (an npme without the fleet backs up every other table and restores only
// tables it knows) and no fleet.* kv key is left but the identity, when kept. Reads treat the missing tables as empty.
func TestResetLeavesNoFleetSchema(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		r := fleetstore.NewRepo(s, time.Now)
		if err := r.EnsureTables(ctx); err != nil {
			t.Fatal(err)
		}
		if err := r.CreateInstance(ctx, &fleetstore.Instance{ID: "i1", Name: "one", URL: "https://one.test", HostKey: "SHA256:x", Priority: 1}); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"fleet.identity", "fleet.role", "fleet.settings", "fleet.membership", "fleet.peers", "fleet.pairing"} {
			if err := s.KVSet(ctx, k, "{}"); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.KVSet(ctx, "other.key", "1"); err != nil {
			t.Fatal(err)
		}
		if err := r.PutCache(ctx, fleetstore.CacheRow{InstanceID: "i1", Operation: "list-hosts", Body: "[]", ETag: `"e"`, FetchedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}

		if err := r.Reset(ctx, true); err != nil {
			t.Fatal(err)
		}
		if tables, err := fleetstore.FleetTables(ctx, s); err != nil || len(tables) != 0 {
			t.Fatalf("fleet tables after reset: %v %v", tables, err)
		}
		if k := fleetKeys(t, s); len(k) != 1 || k[0] != "fleet.identity" {
			t.Fatalf("fleet keys after reset (identity kept): %v", k)
		}
		if _, ok, _ := s.KVGet(ctx, "other.key"); !ok {
			t.Fatal("reset deleted a key outside fleet.*")
		}
		if role, err := r.Role(ctx); err != nil || role != "off" {
			t.Fatalf("role = %q, %v", role, err)
		}
		// missing tables read as empty
		if l, err := r.ListInstances(ctx); err != nil || len(l) != 0 {
			t.Fatalf("ListInstances = %v, %v", l, err)
		}
		if _, err := r.GetInstance(ctx, "i1"); err != fleetstore.ErrNotFound {
			t.Fatalf("GetInstance = %v", err)
		}
		if _, ok, err := r.CopyByLocal(ctx, "notify_channel", "x"); ok || err != nil {
			t.Fatalf("CopyByLocal = %v, %v", ok, err)
		}
		if err := r.DeleteAllCopies(ctx); err != nil {
			t.Fatal(err)
		}
		// a cache fetch that ends after the tables were dropped writes nothing and logs no error
		if l, err := r.ListCache(ctx); err != nil || len(l) != 0 {
			t.Fatalf("ListCache = %v, %v", l, err)
		}
		if err := r.PutCache(ctx, fleetstore.CacheRow{InstanceID: "i1", Operation: "list-hosts", Body: "[]", ETag: `"e"`, FetchedAt: time.Now()}); err != nil {
			t.Fatalf("PutCache without tables: %v", err)
		}
		if err := r.DeleteCache(ctx, "i1"); err != nil {
			t.Fatalf("DeleteCache without tables: %v", err)
		}

		if err := r.Reset(ctx, false); err != nil { // twice is fine; now without the identity
			t.Fatal(err)
		}
		if k := fleetKeys(t, s); len(k) != 0 {
			t.Fatalf("fleet keys after a full reset: %v", k)
		}
	})
}

// PrepareTables creates the tables for a fleet role and drops leftovers while the role is off.
func TestPrepareTables(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		r := fleetstore.NewRepo(s, time.Now)
		if dropped, err := r.PrepareTables(ctx); err != nil || dropped {
			t.Fatalf("fresh: %v %v", dropped, err)
		}
		if tables, _ := fleetstore.FleetTables(ctx, s); len(tables) != 0 {
			t.Fatalf("role off created tables: %v", tables)
		}
		// an older fleet build created the tables at every start
		if err := r.EnsureTables(ctx); err != nil {
			t.Fatal(err)
		}
		if dropped, err := r.PrepareTables(ctx); err != nil || !dropped {
			t.Fatalf("leftovers: %v %v", dropped, err)
		}
		if tables, _ := fleetstore.FleetTables(ctx, s); len(tables) != 0 {
			t.Fatalf("leftover tables: %v", tables)
		}
		if err := r.SetRole(ctx, "controller"); err != nil {
			t.Fatal(err)
		}
		if _, err := r.PrepareTables(ctx); err != nil {
			t.Fatal(err)
		}
		if tables, _ := fleetstore.FleetTables(ctx, s); len(tables) != len(fleetstore.Tables) {
			t.Fatalf("controller tables: %v", tables)
		}
	})
}
