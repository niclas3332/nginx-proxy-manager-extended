package analytics

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/pressly/goose/v3"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
)

// errorsMigration is analytics migration 3: the table an_errors with one row
// per request, stream or system error. The id is INTEGER PRIMARY KEY on
// SQLite (rowid alias, see migration 2) and BIGINT PRIMARY KEY on Postgres;
// the writer assigns it.
func errorsMigration(driver config.DBDriver) *goose.Migration {
	pk := "BIGINT PRIMARY KEY"
	if driver == config.DriverSQLite {
		pk = "INTEGER PRIMARY KEY"
	}
	up := []string{
		`CREATE TABLE an_errors (
    id ` + pk + `, ts BIGINT NOT NULL, host_id TEXT NOT NULL, source TEXT NOT NULL, domain TEXT NOT NULL, method TEXT NOT NULL,
    path TEXT NOT NULL, status INTEGER NOT NULL, upstream_status INTEGER NOT NULL, upstream_addr TEXT NOT NULL,
    cause TEXT NOT NULL, message TEXT NOT NULL, request_id TEXT NOT NULL, request_ms BIGINT NOT NULL
)`,
		`CREATE INDEX an_errors_ts ON an_errors (ts)`,
		`CREATE INDEX an_errors_host_ts ON an_errors (host_id, ts)`,
	}
	run := func(stmts []string) *goose.GoFunc {
		return &goose.GoFunc{RunTx: func(ctx context.Context, tx *sql.Tx) error {
			for _, q := range stmts {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return fmt.Errorf("an_errors: %w", err)
				}
			}
			return nil
		}}
	}
	return goose.NewGoMigration(3, run(up), run([]string{`DROP TABLE an_errors`}))
}
