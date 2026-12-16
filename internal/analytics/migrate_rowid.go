package analytics

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/pressly/goose/v3"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
)

// rowidTables lists the tables migration 1 created with a BIGINT primary key,
// with their DDL copied from 00001_analytics.sql (same column order, so
// INSERT ... SELECT * maps every column), only the key type changed to
// INTEGER PRIMARY KEY. In SQLite only INTEGER PRIMARY KEY is an alias for the
// rowid; BIGINT PRIMARY KEY creates a second b-tree (sqlite_autoindex_*).
var rowidTables = []struct{ name, columns string }{
	{"an_domains", `id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE`},
	{"an_paths", `id INTEGER PRIMARY KEY, hash BIGINT NOT NULL UNIQUE, path TEXT NOT NULL`},
	{"an_agents", `id INTEGER PRIMARY KEY, hash BIGINT NOT NULL UNIQUE, ua TEXT NOT NULL, browser TEXT NOT NULL, os TEXT NOT NULL, device TEXT NOT NULL, bot SMALLINT NOT NULL`},
	{"an_referrers", `id INTEGER PRIMARY KEY, hash BIGINT NOT NULL UNIQUE, url TEXT NOT NULL, domain TEXT NOT NULL`},
	{"an_asns", `asn INTEGER PRIMARY KEY, org TEXT NOT NULL`},
	{"an_requests", `
    id INTEGER PRIMARY KEY,
    ts BIGINT NOT NULL, host_id TEXT NOT NULL, domain_id BIGINT NOT NULL, method TEXT NOT NULL, path_id BIGINT NOT NULL, query TEXT NOT NULL,
    status INTEGER NOT NULL, proto TEXT NOT NULL, bytes_out BIGINT NOT NULL, bytes_in BIGINT NOT NULL, request_ms BIGINT NOT NULL, upstream_ms BIGINT NOT NULL,
    upstream_addr TEXT NOT NULL, upstream_status INTEGER NOT NULL, upstream_error SMALLINT NOT NULL, ip TEXT NOT NULL, ip_state SMALLINT NOT NULL, ip_anon_at BIGINT NOT NULL,
    country TEXT NOT NULL, region TEXT NOT NULL, city TEXT NOT NULL, asn BIGINT NOT NULL, agent_id BIGINT NOT NULL, referrer_id BIGINT NOT NULL, tls TEXT NOT NULL,
    cache TEXT NOT NULL, request_id TEXT NOT NULL, cf_ray TEXT NOT NULL, visitor BIGINT NOT NULL, bot SMALLINT NOT NULL
`},
}

// rowidIndexes are the an_requests indexes of migration 1; DROP TABLE removes
// them, so they are created again with the same names and columns.
var rowidIndexes = []string{
	`CREATE INDEX an_requests_ts ON an_requests (ts)`,
	`CREATE INDEX an_requests_host_ts ON an_requests (host_id, ts)`,
	`CREATE INDEX an_requests_ip_anon ON an_requests (ip_state, ip_anon_at)`,
}

// rowidMigration is analytics migration 2. On SQLite it rebuilds an_domains, an_paths, an_agents, an_referrers,
// an_asns and an_requests with INTEGER PRIMARY KEY (same column order, rows, UNIQUE constraints and the three
// an_requests indexes); on Postgres it does nothing. No down migration.
//
// goose runs it in one transaction on the writer connection together with the
// version insert, so a failure leaves the database at version 1. Every table
// is copied with one INSERT ... SELECT statement. The analytics tables have no
// foreign keys, triggers or views.
//
// The writer runs with secure_delete(FAST), which leaves the pages of a
// dropped table unzeroed on the freelist: full IPs that are anonymized later
// would stay readable in the file. The migration therefore switches the
// connection to secure_delete=ON while it drops the old tables and back to
// FAST afterwards, also on error.
func rowidMigration(driver config.DBDriver) *goose.Migration {
	return goose.NewGoMigration(2, &goose.GoFunc{RunTx: func(ctx context.Context, tx *sql.Tx) (err error) {
		if driver != config.DriverSQLite {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `PRAGMA secure_delete = ON`); err != nil {
			return fmt.Errorf("enable secure_delete: %w", err)
		}
		defer func() {
			if _, e := tx.ExecContext(ctx, `PRAGMA secure_delete = FAST`); e != nil && err == nil {
				err = fmt.Errorf("restore secure_delete: %w", e)
			}
		}()
		for _, t := range rowidTables {
			for _, q := range []string{
				`CREATE TABLE ` + t.name + `_new (` + t.columns + `)`,
				`INSERT INTO ` + t.name + `_new SELECT * FROM ` + t.name,
				`DROP TABLE ` + t.name,
				`ALTER TABLE ` + t.name + `_new RENAME TO ` + t.name,
			} {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return fmt.Errorf("rebuild %s: %w", t.name, err)
				}
			}
		}
		for _, q := range rowidIndexes {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return fmt.Errorf("recreate an_requests index: %w", err)
			}
		}
		return nil
	}}, nil)
}
