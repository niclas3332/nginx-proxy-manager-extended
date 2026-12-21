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
	for _, n := range []string{"fleet_instances", "fleet_copies", "fleet_cache", "fleet_shares", "fleet_status_entries", "fleet_goose_db_version"} {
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

// Status entries: a replace keeps the feeder's data of an entry that names the same monitor, and UpdateStatusFeed
// changes a row only while its identity is still the one the feeder read.
func TestStatusEntries(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if err := fleetstore.Migrate(ctx, s.DB, s.Dialect); err != nil {
		t.Fatal(err)
	}
	r := fleetstore.NewRepo(s, time.Now)
	replace := func(page string, list []fleetstore.StatusEntry) {
		t.Helper()
		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if err := r.ReplaceStatusEntries(ctx, tx, page, list); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	replace("p1", []fleetstore.StatusEntry{
		{Position: 0, InstanceName: "berlin", MonitorName: "Shop", Label: "Shop"},
		{Position: 2, InstanceID: "controller", MonitorID: "m-2", Label: "API"},
	})
	replace("p2", []fleetstore.StatusEntry{{Position: 1, InstanceName: "other", MonitorName: "X", Label: "X"}})
	got, err := r.StatusEntries(ctx, []string{"p1"})
	if err != nil || len(got) != 2 || got[0].PageID != "p1" || got[0].MonitorName != "Shop" || got[1].Position != 2 || got[1].MonitorID != "m-2" {
		t.Fatalf("entries of p1: %+v %v", got, err)
	}
	if all, err := r.StatusEntries(ctx, nil); err != nil || len(all) != 3 {
		t.Fatalf("all entries: %+v %v", all, err)
	}

	match := got[0]
	set := match
	set.InstanceID, set.MonitorID, set.Snapshot, set.FetchedAt = "i-1", "m-1", `{"state":"up"}`, 1000
	if ok, err := r.UpdateStatusFeed(ctx, match, set, true); err != nil || !ok {
		t.Fatalf("feed: %v %v", ok, err)
	}
	// the stored identity changed: a feed that read the old one changes nothing
	if ok, err := r.UpdateStatusFeed(ctx, match, set, true); err != nil || ok {
		t.Fatalf("feed with a stale identity: %v %v", ok, err)
	}
	fed := set
	set.Error = "instance_offline"
	if ok, err := r.UpdateStatusFeed(ctx, fed, set, false); err != nil || !ok {
		t.Fatalf("feed without snapshot: %v %v", ok, err)
	}
	got, _ = r.StatusEntries(ctx, []string{"p1"})
	if e := got[0]; e.InstanceID != "i-1" || e.Snapshot != `{"state":"up"}` || e.FetchedAt != 1000 || e.Error != "instance_offline" {
		t.Fatalf("fed entry: %+v", e)
	}

	// saved again by names only (moved to position 1): the feeder's data stays
	replace("p1", []fleetstore.StatusEntry{{Position: 1, InstanceName: "berlin", MonitorName: "Shop", Label: "Shop!"}})
	got, _ = r.StatusEntries(ctx, []string{"p1"})
	if len(got) != 1 || got[0].Position != 1 || got[0].InstanceID != "i-1" || got[0].MonitorID != "m-1" || got[0].FetchedAt != 1000 || got[0].Label != "Shop!" {
		t.Fatalf("after a replace: %+v", got)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.DeleteStatusEntries(ctx, tx, "p1"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.StatusEntries(ctx, []string{"p1", "p2"}); len(got) != 1 || got[0].PageID != "p2" {
		t.Fatalf("after delete: %+v", got)
	}
}

// TestFleetBlocks: insert, list, the unique target, expiry and delete of fleet blocks; without the tables the reads
// are empty.
func TestFleetBlocks(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	r := fleetstore.NewRepo(s, func() time.Time { return time.UnixMilli(1_000) })
	if l, err := r.FleetBlocks(ctx); err != nil || len(l) != 0 {
		t.Fatalf("without tables: %v %v", l, err)
	}
	if err := r.EnsureTables(ctx); err != nil {
		t.Fatal(err)
	}
	a := fleetstore.FleetBlock{ID: "b1", Target: "203.0.113.9", Rule: "manual", Note: "n", CreatedBy: "admin", ExpiresAt: 5_000}
	b := fleetstore.FleetBlock{ID: "b2", Target: "2001:db8::/48", Rule: "host_sweep", Patterns: []string{"rule:host_sweep"}, Source: "edge",
		CreatedBy: "fleet rules", CreatedAt: 2_000}
	for _, x := range []fleetstore.FleetBlock{a, b} {
		if err := r.InsertFleetBlock(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.InsertFleetBlock(ctx, fleetstore.FleetBlock{ID: "b3", Target: "203.0.113.9", Rule: "manual", CreatedBy: "x"}); !store.IsUniqueViolation(err) {
		t.Fatalf("second block of a target: %v", err)
	}
	l, err := r.FleetBlocks(ctx)
	if err != nil || len(l) != 2 || l[0].ID != "b1" || l[0].CreatedAt != 1_000 || len(l[0].Patterns) != 0 ||
		l[1].Source != "edge" || len(l[1].Patterns) != 1 || l[1].ExpiresAt != 0 {
		t.Fatalf("list %+v %v", l, err)
	}
	if ids, err := r.ExpireFleetBlocks(ctx, 4_999); err != nil || len(ids) != 0 {
		t.Fatalf("early expiry %v %v", ids, err)
	}
	if ids, err := r.ExpireFleetBlocks(ctx, 5_000); err != nil || len(ids) != 1 || ids[0] != "b1" {
		t.Fatalf("expiry %v %v", ids, err)
	}
	if ok, err := r.DeleteFleetBlock(ctx, "b2"); err != nil || !ok {
		t.Fatalf("delete %v %v", ok, err)
	}
	if ok, err := r.DeleteFleetBlock(ctx, "b2"); err != nil || ok {
		t.Fatalf("delete again %v %v", ok, err)
	}
	if err := r.Reset(ctx, true); err != nil {
		t.Fatal(err)
	}
	if tables, _ := fleetstore.FleetTables(ctx, s); len(tables) != 0 {
		t.Fatalf("tables after reset %v", tables)
	}
}
