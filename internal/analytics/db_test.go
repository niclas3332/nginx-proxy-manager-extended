package analytics_test

import (
	"context"
	"os"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestOpenMigratesBothDialects(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		ctx := context.Background()
		s, err := store.Open(ctx, driver, dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		d, err := analytics.Open(ctx, driver, dsn)
		if err != nil {
			t.Fatal(err)
		}
		var n int
		if err := d.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM an_requests").Scan(&n); err != nil || n != 0 {
			t.Fatalf("an_requests count = %d, err %v", n, err)
		}
		if err := d.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM an_goose_db_version").Scan(&n); err != nil || n == 0 {
			t.Fatalf("an_goose_db_version count = %d, err %v", n, err)
		}
		if _, err := d.SizeBytes(ctx); err != nil {
			t.Fatal(err)
		}
		if driver == config.DriverSQLite {
			if _, err := d.R.ExecContext(ctx, "INSERT INTO an_kv (key, value) VALUES ('a', 'b')"); err == nil {
				t.Fatal("insert on read-only pool succeeded")
			}
			if err := d.W.QueryRowContext(ctx, "PRAGMA secure_delete").Scan(&n); err != nil || n != 2 {
				t.Fatalf("writer secure_delete = %d, err %v, want 2 (FAST)", n, err)
			}
			if fi, err := os.Stat(store.SQLitePath(dsn)); err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("database file: %v %v, want mode 0600", fi, err)
			}
		}
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		d2, err := analytics.Open(ctx, driver, dsn)
		if err != nil {
			t.Fatalf("second open: %v", err)
		}
		_ = d2.Close()
	})
}
