package analytics

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/pressly/goose/v3"
)

// longLivedMigration is analytics migration 4: long-lived requests (WebSocket upgrades and server-sent events) count
// as requests but never in response times. an_requests.long_lived flags them (0/1); the rollups count them in
// long_lived and leave their request_ms out of time_sum_ms, so an average is time_sum_ms / (requests - long_lived).
// Rows stored before have 0 there: every old request counts as timed. The same SQL runs on SQLite and Postgres.
func longLivedMigration() *goose.Migration {
	tables := []string{"an_rollup_minute", "an_rollup_hour", "an_rollup_day"}
	up := []string{`ALTER TABLE an_requests ADD COLUMN long_lived SMALLINT NOT NULL DEFAULT 0`}
	down := []string{`ALTER TABLE an_requests DROP COLUMN long_lived`}
	for _, t := range tables {
		up = append(up, `ALTER TABLE `+t+` ADD COLUMN long_lived BIGINT NOT NULL DEFAULT 0`)
		down = append(down, `ALTER TABLE `+t+` DROP COLUMN long_lived`)
	}
	run := func(stmts []string) *goose.GoFunc {
		return &goose.GoFunc{RunTx: func(ctx context.Context, tx *sql.Tx) error {
			for _, q := range stmts {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return fmt.Errorf("long_lived: %w", err)
				}
			}
			return nil
		}}
	}
	return goose.NewGoMigration(4, run(up), run(down))
}
