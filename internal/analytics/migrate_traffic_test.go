package analytics

import (
	"context"
	"io/fs"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/database"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// Migration 6 keeps every rollup, visitors and top-list row with traffic, blocked and rule 0 and makes them part of
// the key; the rollup of raw rows with a block class and a rule lands in its own bucket row.
func TestTrafficMigration(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		ctx := context.Background()
		d, err := OpenAt(ctx, driver, dsn, 5)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.Close() })
		now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
		minute := now.Add(-10 * time.Minute).UnixMilli()
		day := alignDown(now.UnixMilli(), dayMS) - dayMS
		exec := func(q string, args ...any) {
			t.Helper()
			if _, err := d.W.ExecContext(ctx, d.Rebind(q), args...); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		for _, table := range []string{"an_rollup_minute", "an_rollup_hour", "an_rollup_day"} {
			exec(`INSERT INTO `+table+` (bucket, host_id, domain_id, country, status_class, bot, requests, bytes_out, bytes_in,
	time_sum_ms, upstream_errors, long_lived) VALUES (?, 'h1', 1, 'DE', 2, 0, 4, 40, 4, 100, 0, 0)`, alignDown(minute, rollupSize(table)))
		}
		exec(`INSERT INTO an_visitors_day (day, host_id, domain_id, visitors) VALUES (?, 'h1', 1, 3)`, day)
		exec(`INSERT INTO an_top_day (day, host_id, domain_id, kind, key, requests, visitors) VALUES (?, 'h1', 1, 'path', '/a', 4, 3)`, day)

		if err := d.MigrateUp(ctx); err != nil {
			t.Fatal(err)
		}
		sum := func(q string, args ...any) int64 {
			t.Helper()
			var n int64
			if err := d.R.QueryRowContext(ctx, d.Rebind(q), args...).Scan(&n); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
			return n
		}
		for _, table := range []string{"an_rollup_minute", "an_rollup_hour", "an_rollup_day"} {
			if n := sum(`SELECT COALESCE(SUM(requests), 0) FROM ` + table + ` WHERE traffic = 0 AND blocked = 0 AND rule = 0`); n != 4 {
				t.Fatalf("%s: %d requests with traffic, blocked and rule 0, want 4", table, n)
			}
			b := alignDown(minute, rollupSize(table))
			// the same bucket with another traffic class and another block class are their own rows
			exec(`INSERT INTO `+table+` (bucket, host_id, domain_id, country, status_class, bot, traffic, blocked, rule, requests, bytes_out,
	bytes_in, time_sum_ms, upstream_errors, long_lived) VALUES (?, 'h1', 1, 'DE', 2, 0, 2, 0, 0, 1, 0, 0, 0, 0, 0)`, b)
			exec(`INSERT INTO `+table+` (bucket, host_id, domain_id, country, status_class, bot, traffic, blocked, rule, requests, bytes_out,
	bytes_in, time_sum_ms, upstream_errors, long_lived) VALUES (?, 'h1', 1, 'DE', 2, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0)`, b)
			if n := sum(`SELECT COUNT(*) FROM `+table+` WHERE bucket = ?`, b); n != 3 {
				t.Fatalf("%s: %d rows in the bucket, want 3", table, n)
			}
		}
		if n := sum(`SELECT SUM(visitors) FROM an_visitors_day WHERE traffic = 0`); n != 3 {
			t.Fatalf("visitors = %d", n)
		}
		exec(`INSERT INTO an_visitors_day (day, host_id, domain_id, traffic, visitors) VALUES (?, 'h1', 1, 2, 1)`, day)
		if n := sum(`SELECT SUM(requests) FROM an_top_day WHERE traffic = 0 AND key = '/a'`); n != 4 {
			t.Fatalf("top requests = %d", n)
		}
		exec(`INSERT INTO an_top_day (day, host_id, domain_id, traffic, kind, key, requests, visitors) VALUES (?, 'h1', 1, 2, 'path', '/a', 1, 1)`, day)

		// the old rows answer the same totals; the query that hides own traffic leaves the new class 2 rows out
		q := NewQuery(d, func() time.Time { return now }, nil)
		s, err := q.Summary(ctx, Filter{From: now.Add(-time.Hour), To: now, Traffic: []int{TrafficRemote, TrafficHoneypot}}, false)
		if err != nil || s.Requests != 5 || s.AvgResponseMS != 20 {
			t.Fatalf("summary %+v %v, want 5 requests (4 old + 1 refused)", s.Totals, err)
		}

		// raw rows with block class rate and rule attack_paths roll up into their own row
		w := NewWriter(d, metrics.New(), nil)
		startWriter(t, w)
		r := Row{Request: Request{TS: minute + 1000, HostID: "h1", Domain: "example.com", Method: "GET", Path: "/.env", Status: 404,
			BlockClass: BlockRate, Rule: RuleAttackPaths}, IPState: 2}
		w.Enqueue(r)
		w.Enqueue(r)
		syncWriter(t, w)
		if err := NewJobs(d, w, func() time.Time { return now }, nil, nil).Rollup(ctx); err != nil {
			t.Fatal(err)
		}
		for _, table := range []string{"an_rollup_minute", "an_rollup_hour", "an_rollup_day"} {
			if n := sum(`SELECT COALESCE(SUM(requests), 0) FROM ` + table + ` WHERE blocked = 4 AND rule = 1 AND status_class = 4`); n != 2 {
				t.Fatalf("%s: %d requests with blocked 4 and rule 1, want 2", table, n)
			}
		}
	})
}

// rollupSize returns the bucket size of a rollup table.
func rollupSize(table string) int64 {
	for _, r := range rollupTables {
		if r.table == table {
			return r.size
		}
	}
	return 0
}

// A database that ran migrations 7 and 8 before 6 existed (the development branch) gets 6 on its next start.
func TestTrafficMigrationOutOfOrder(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		ctx := context.Background()
		// a build without migration 6 (the development branch before it) migrates the database up to 8
		d, err := OpenAt(ctx, driver, dsn, 5)
		if err != nil {
			t.Fatal(err)
		}
		sub, err := fs.Sub(migrationsFS, "migrations")
		if err != nil {
			t.Fatal(err)
		}
		gd := database.DialectSQLite3
		if driver == config.DriverPostgres {
			gd = database.DialectPostgres
		}
		st, err := database.NewStore(gd, gooseTable)
		if err != nil {
			t.Fatal(err)
		}
		old, err := goose.NewProvider(goose.DialectCustom, d.W, sub, goose.WithStore(st),
			goose.WithGoMigrations(rowidMigration(driver), errorsMigration(driver), longLivedMigration(), forwardedMigration(),
				csHistoryMigration(driver), systemSamplesMigration()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := old.Up(ctx); err != nil {
			t.Fatal(err)
		}
		if v, err := old.GetDBVersion(ctx); err != nil || v != 8 {
			t.Fatalf("version %d %v, want 8", v, err)
		}
		_ = d.Close()

		d, err = Open(ctx, driver, dsn)
		if err != nil {
			t.Fatalf("open after 7 and 8: %v", err)
		}
		t.Cleanup(func() { _ = d.Close() })
		var n int
		if err := d.R.QueryRowContext(ctx, "SELECT COUNT(*) FROM an_requests WHERE traffic = 0 AND blocked = 0 AND rule = 0").Scan(&n); err != nil {
			t.Fatalf("migration 6 not applied: %v", err)
		}
		if err := d.R.QueryRowContext(ctx, d.Rebind("SELECT COUNT(*) FROM "+gooseTable+" WHERE version_id = ?"), 6).Scan(&n); err != nil || n != 1 {
			t.Fatalf("version 6 rows = %d, %v", n, err)
		}
	})
}
