package fleetstore_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

func open(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(context.Background(), config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestMigrateTwice(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	for i := 0; i < 2; i++ {
		if err := fleetstore.Migrate(ctx, s.DB, s.Dialect); err != nil {
			t.Fatalf("migrate %d: %v", i, err)
		}
	}
	for _, n := range []string{"fleet_instances", "fleet_copies", "fleet_cache", "fleet_shares", "fleet_goose_db_version"} {
		var c int
		if err := s.DB.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, n).Scan(&c); err != nil || c != 1 {
			t.Fatalf("table %s missing (n=%d err=%v)", n, c, err)
		}
	}
}

func TestInstanceCRUD(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if err := fleetstore.Migrate(ctx, s.DB, s.Dialect); err != nil {
		t.Fatal(err)
	}
	r := fleetstore.NewRepo(s, time.Now)
	i := &fleetstore.Instance{ID: "i1", Name: "one", URL: "https://one.test", HostKey: "ssh-ed25519 AAAA", Priority: 1}
	if err := r.CreateInstance(ctx, i); err != nil {
		t.Fatal(err)
	}
	err := r.CreateInstance(ctx, &fleetstore.Instance{ID: "i2", Name: "one", URL: "x", HostKey: "k"})
	if !store.IsUniqueViolation(err) {
		t.Fatalf("duplicate name: %v", err)
	}
	seen := time.UnixMilli(1_700_000_000_000).UTC()
	if err := r.TouchInstance(ctx, "i1", seen, "1.2.0"); err != nil {
		t.Fatal(err)
	}
	got, err := r.GetInstance(ctx, "i1")
	if err != nil || !got.LastSeenAt.Equal(seen) || got.Version != "1.2.0" || got.CreatedAt.IsZero() {
		t.Fatalf("get = %+v, %v", got, err)
	}
	if err := r.DeleteInstance(ctx, "i1"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.GetInstance(ctx, "i1"); !errors.Is(err, fleetstore.ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}

func TestCopiesAndKV(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if err := fleetstore.Migrate(ctx, s.DB, s.Dialect); err != nil {
		t.Fatal(err)
	}
	r := fleetstore.NewRepo(s, time.Now)
	if role, err := r.Role(ctx); err != nil || role != "off" {
		t.Fatalf("role = %q, %v", role, err)
	}
	if err := r.SetRole(ctx, "controller"); err != nil {
		t.Fatal(err)
	}
	if role, _ := r.Role(ctx); role != "controller" {
		t.Fatalf("role = %q", role)
	}
	c := fleetstore.Copy{Kind: "notify_channel", LocalID: "l1", OriginID: "o1", Hash: "h"}
	if err := r.PutCopy(ctx, s.DB, c); err != nil {
		t.Fatal(err)
	}
	c.Hash = "h2"
	if err := r.PutCopy(ctx, s.DB, c); err != nil {
		t.Fatal(err)
	}
	got, ok, err := r.CopyByLocal(ctx, "notify_channel", "l1")
	if err != nil || !ok || got.Hash != "h2" || got.OriginID != "o1" {
		t.Fatalf("copy = %+v %v %v", got, ok, err)
	}
	if l, _ := r.ListCopies(ctx, "notify_channel"); len(l) != 1 {
		t.Fatalf("list = %v", l)
	}
	if err := r.DeleteCopy(ctx, s.DB, "notify_channel", "o1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := r.CopyByLocal(ctx, "notify_channel", "l1"); ok {
		t.Fatal("copy still there")
	}
	type v struct{ A int }
	if err := r.PutJSON(ctx, "fleet.settings", v{3}); err != nil {
		t.Fatal(err)
	}
	var out v
	if ok, err := r.GetJSON(ctx, "fleet.settings", &out); err != nil || !ok || out.A != 3 {
		t.Fatalf("json = %+v %v %v", out, ok, err)
	}
	if err := r.DeleteKey(ctx, "fleet.settings"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := r.GetJSON(ctx, "fleet.settings", &out); ok {
		t.Fatal("key still there")
	}
}

func TestCacheRows(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if err := fleetstore.Migrate(ctx, s.DB, s.Dialect); err != nil {
		t.Fatal(err)
	}
	r := fleetstore.NewRepo(s, time.Now)
	at := time.UnixMilli(1_700_000_000_000).UTC()
	row := fleetstore.CacheRow{InstanceID: "i1", Operation: "list-builds", ParamsKey: "limit=200", Body: `{"a":1}`, ETag: `"e1"`, FetchedAt: at}
	if err := r.PutCache(ctx, row); err != nil {
		t.Fatal(err)
	}
	row.Body, row.ETag = `{"a":2}`, `"e2"`
	if err := r.PutCache(ctx, row); err != nil { // upsert
		t.Fatal(err)
	}
	if err := r.PutCache(ctx, fleetstore.CacheRow{InstanceID: "i2", Operation: "list-hosts", Body: "[]", ETag: `"x"`, FetchedAt: at}); err != nil {
		t.Fatal(err)
	}
	got, err := r.ListCache(ctx)
	if err != nil || len(got) != 2 || got[0] != row {
		t.Fatalf("list = %+v, %v", got, err)
	}
	if err := r.DeleteCache(ctx, "i1"); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.ListCache(ctx); len(got) != 1 || got[0].InstanceID != "i2" {
		t.Fatalf("after delete: %+v", got)
	}
}
