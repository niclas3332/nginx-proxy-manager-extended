package analytics

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/pressly/goose/v3"
)

// forwardedMigration is analytics migration 5: a request from a proxy no enabled proxy profile trusts keeps the client
// address the proxy named (an_requests.fwd_ip, with the privacy treatment of ip) and the header it came in
// (fwd_kind: cf or xff), so Jobs.FixForwarded can correct the row once a profile trusts the proxy. The partial index
// holds only those rows. Rows stored before keep an empty fwd_ip and cannot be corrected. The same SQL runs on SQLite and
// Postgres.
func forwardedMigration() *goose.Migration {
	up := []string{
		`ALTER TABLE an_requests ADD COLUMN fwd_ip TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE an_requests ADD COLUMN fwd_kind TEXT NOT NULL DEFAULT ''`,
		`CREATE INDEX an_requests_fwd ON an_requests (host_id, ip, fwd_kind) WHERE fwd_ip <> ''`,
	}
	down := []string{
		`DROP INDEX an_requests_fwd`,
		`ALTER TABLE an_requests DROP COLUMN fwd_kind`,
		`ALTER TABLE an_requests DROP COLUMN fwd_ip`,
	}
	run := func(stmts []string) *goose.GoFunc {
		return &goose.GoFunc{RunTx: func(ctx context.Context, tx *sql.Tx) error {
			for _, q := range stmts {
				if _, err := tx.ExecContext(ctx, q); err != nil {
					return fmt.Errorf("fwd_ip: %w", err)
				}
			}
			return nil
		}}
	}
	return goose.NewGoMigration(5, run(up), run(down))
}
