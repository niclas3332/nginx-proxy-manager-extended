package analytics

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/pressly/goose/v3"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
)

// csHistoryMigration is analytics migration 7: the CrowdSec decision history an_cs_decisions (one row per episode of
// a decision: the same scope, value, type, origin class and scenario of one LAPI) and the hourly counters an_cs_counts
// (requests refused by CrowdSec markers per host, AppSec blocks, captcha outcomes). The id is INTEGER PRIMARY KEY on
// SQLite (rowid alias, see migration 2) and BIGINT PRIMARY KEY on Postgres; CSHistory assigns it.
func csHistoryMigration(driver config.DBDriver) *goose.Migration {
	pk := "BIGINT PRIMARY KEY"
	if driver == config.DriverSQLite {
		pk = "INTEGER PRIMARY KEY"
	}
	up := []string{
		`CREATE TABLE an_cs_decisions (
    id ` + pk + `, lapi_key TEXT NOT NULL, lapi TEXT NOT NULL, decision_id BIGINT NOT NULL,
    origin TEXT NOT NULL, origin_class TEXT NOT NULL, scenario TEXT NOT NULL, scope TEXT NOT NULL, value TEXT NOT NULL,
    type TEXT NOT NULL, country TEXT NOT NULL, asn BIGINT NOT NULL, first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
    until_ms BIGINT NOT NULL, ended_at BIGINT NOT NULL DEFAULT 0, end_reason TEXT NOT NULL DEFAULT '',
    applied SMALLINT NOT NULL, skip_reason TEXT NOT NULL DEFAULT ''
)`,
		`CREATE INDEX an_cs_decisions_first ON an_cs_decisions (first_seen)`,
		`CREATE INDEX an_cs_decisions_open ON an_cs_decisions (lapi_key, ended_at)`,
		`CREATE TABLE an_cs_counts (hour BIGINT NOT NULL, host_id TEXT NOT NULL, kind TEXT NOT NULL, count BIGINT NOT NULL,
    PRIMARY KEY (hour, host_id, kind))`,
	}
	run := func(stmts []string) *goose.GoFunc {
		return &goose.GoFunc{RunTx: func(ctx context.Context, tx *sql.Tx) error {
			for _, q := range stmts {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return fmt.Errorf("crowdsec history: %w", err)
				}
			}
			return nil
		}}
	}
	return goose.NewGoMigration(7, run(up), run([]string{`DROP TABLE an_cs_counts`, `DROP TABLE an_cs_decisions`}))
}
