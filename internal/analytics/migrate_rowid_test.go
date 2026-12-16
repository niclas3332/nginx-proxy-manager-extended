package analytics

import (
	"context"
	"database/sql"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/database"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
)

// TestRowidMigration upgrades a version 1 (P4) SQLite analytics database and
// checks that the rebuilt tables keep rows, values, indexes and UNIQUE.
func TestRowidMigration(t *testing.T) {
	ctx := context.Background()
	dsn := "file:" + filepath.Join(t.TempDir(), "analytics.db")

	old, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	st, err := database.NewStore(database.DialectSQLite3, gooseTable)
	if err != nil {
		t.Fatal(err)
	}
	p, err := goose.NewProvider(goose.DialectCustom, old, sub, goose.WithStore(st))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO an_domains (id, name) VALUES (3, 'a.example.test')`,
		`INSERT INTO an_paths (id, hash, path) VALUES (7, 77, '/x')`,
		`INSERT INTO an_agents (id, hash, ua, browser, os, device, bot) VALUES (5, 55, 'ua', 'Firefox', 'Linux', 'desktop', 0)`,
		`INSERT INTO an_referrers (id, hash, url, domain) VALUES (9, 99, 'https://example.com/', 'example.com')`,
		`INSERT INTO an_asns (asn, org) VALUES (64496, 'Example')`,
		`INSERT INTO an_requests VALUES (42, 1000, 'h1', 3, 'GET', 7, '', 200, 'HTTP/1.1', 10, 1, 2, 1, '192.0.2.10:80', 200, 0,
			'192.0.2.1', 0, 0, 'DE', '', '', 64496, 5, 9, 'TLSv1.3', '', 'r1', '', 123, 0)`,
	} {
		if _, err := old.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}

	d, err := Open(ctx, config.DriverSQLite, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	for _, name := range []string{"an_requests", "an_domains", "an_asns"} {
		var ddl string
		if err := d.R.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE name = ?`, name).Scan(&ddl); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(ddl, "INTEGER PRIMARY KEY") {
			t.Fatalf("%s DDL = %q, want INTEGER PRIMARY KEY", name, ddl)
		}
	}
	var n int
	if err := d.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'sqlite_autoindex_an_requests%'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("an_requests autoindexes = %d, err %v, want 0", n, err)
	}
	if err := d.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND tbl_name = 'an_requests'
		AND name IN ('an_requests_ts', 'an_requests_host_ts', 'an_requests_ip_anon')`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("an_requests indexes = %d, err %v, want 3", n, err)
	}
	var id, pathID int64
	var ip string
	if err := d.R.QueryRowContext(ctx, `SELECT id, path_id, ip FROM an_requests`).Scan(&id, &pathID, &ip); err != nil {
		t.Fatal(err)
	}
	if id != 42 || pathID != 7 || ip != "192.0.2.1" {
		t.Fatalf("request = id %d path_id %d ip %q, want 42 7 192.0.2.1", id, pathID, ip)
	}
	for _, name := range []string{"an_domains", "an_paths", "an_agents", "an_referrers", "an_asns"} {
		if err := d.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+name).Scan(&n); err != nil || n != 1 {
			t.Fatalf("%s rows = %d, err %v, want 1", name, n, err)
		}
	}
	if _, err := d.W.ExecContext(ctx, `INSERT INTO an_domains (id, name) VALUES (4, 'a.example.test')`); err == nil {
		t.Fatal("duplicate an_domains name inserted, want UNIQUE violation")
	}
}
