package analytics

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/pressly/goose/v3"
)

// systemSamplesMigration is analytics migration 8: one JSON row per minute with the resource samples of the System
// page (sysstats), kept 7 days. The same SQL runs on SQLite and Postgres.
func systemSamplesMigration() *goose.Migration {
	up := []string{`CREATE TABLE an_system_samples (ts BIGINT PRIMARY KEY, data TEXT NOT NULL)`}
	down := []string{`DROP TABLE an_system_samples`}
	run := func(stmts []string) *goose.GoFunc {
		return &goose.GoFunc{RunTx: func(ctx context.Context, tx *sql.Tx) error {
			for _, q := range stmts {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return fmt.Errorf("system samples: %w", err)
				}
			}
			return nil
		}}
	}
	return goose.NewGoMigration(8, run(up), run(down))
}
