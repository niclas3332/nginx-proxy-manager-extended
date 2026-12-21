package analytics

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/pressly/goose/v3"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
)

// trafficKeyed are the tables migration 6 gives new key columns: the columns in the order of the table at migration 5,
// the new key columns and the new primary key. The minute, hour and day rollups get traffic, blocked and rule; the
// daily visitors and top lists get traffic only.
var trafficKeyed = []struct {
	name, columns, added, key string
}{
	{"an_rollup_minute", rollupColumns, "traffic, blocked, rule", "bucket, host_id, domain_id, country, status_class, bot, traffic, blocked, rule"},
	{"an_rollup_hour", rollupColumns, "traffic, blocked, rule", "bucket, host_id, domain_id, country, status_class, bot, traffic, blocked, rule"},
	{"an_rollup_day", rollupColumns, "traffic, blocked, rule", "bucket, host_id, domain_id, country, status_class, bot, traffic, blocked, rule"},
	{"an_visitors_day", "day, host_id, domain_id, visitors", "traffic", "day, host_id, domain_id, traffic"},
	{"an_top_day", "day, host_id, domain_id, kind, key, requests, visitors", "traffic", "day, host_id, domain_id, kind, key, traffic"},
}

// rollupColumns are the columns of a rollup table at migration 5 (long_lived came with migration 4).
const rollupColumns = "bucket, host_id, domain_id, country, status_class, bot, requests, bytes_out, bytes_in, time_sum_ms, upstream_errors, long_lived"

// trafficColumnTypes are the column definitions of a table at migration 5 (SQLite rebuild).
var trafficColumnTypes = map[string]string{
	"bucket": "BIGINT NOT NULL", "day": "BIGINT NOT NULL", "host_id": "TEXT NOT NULL", "domain_id": "BIGINT NOT NULL",
	"country": "TEXT NOT NULL", "status_class": "SMALLINT NOT NULL", "bot": "SMALLINT NOT NULL", "requests": "BIGINT NOT NULL",
	"bytes_out": "BIGINT NOT NULL", "bytes_in": "BIGINT NOT NULL", "time_sum_ms": "BIGINT NOT NULL",
	"upstream_errors": "BIGINT NOT NULL", "long_lived": "BIGINT NOT NULL DEFAULT 0", "visitors": "BIGINT NOT NULL",
	"kind": "TEXT NOT NULL", "key": "TEXT NOT NULL",
}

// trafficMigration is analytics migration 6: every raw row gets its traffic class (traffic: TrafficRemote …
// TrafficHoneypot), the class of the check that refused it (blocked: BlockNone … BlockHoneypot) and the scanner rule
// it hit (rule: RuleNone … RuleHoneypot), all SMALLINT NOT NULL DEFAULT 0. The minute, hour and day rollups get the
// three columns, the daily visitors and top lists traffic, each as part of the primary key, so "hide own traffic"
// also works on daily data. Rows stored before are 0 everywhere: remote traffic, not refused, no rule (Ruling R6).
//
// SQLite cannot change a primary key: every keyed table is created again as <t>_new with the new key, filled with
// INSERT … SELECT …, 0, dropped, renamed and its indexes are created again. Postgres adds the columns and replaces the
// <t>_pkey constraint. No down migration. goose runs it in one transaction with the version insert.
func trafficMigration(driver config.DBDriver) *goose.Migration {
	return goose.NewGoMigration(6, &goose.GoFunc{RunTx: func(ctx context.Context, tx *sql.Tx) error {
		for _, c := range []string{"traffic", "blocked", "rule"} {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE an_requests ADD COLUMN `+c+` SMALLINT NOT NULL DEFAULT 0`); err != nil {
				return fmt.Errorf("traffic: an_requests.%s: %w", c, err)
			}
		}
		for _, t := range trafficKeyed {
			var err error
			if driver == config.DriverSQLite {
				err = rebuildTrafficSQLite(ctx, tx, t.name, t.columns, t.added, t.key)
			} else {
				err = rekeyTrafficPostgres(ctx, tx, t.name, t.added, t.key)
			}
			if err != nil {
				return fmt.Errorf("traffic: %s: %w", t.name, err)
			}
		}
		return nil
	}}, nil)
}

// rebuildTrafficSQLite creates table again with the added SMALLINT columns in its primary key and copies every row
// with 0 in them; the indexes of the table (none today) are created again.
func rebuildTrafficSQLite(ctx context.Context, tx *sql.Tx, table, columns, added, key string) error {
	var indexes []string
	rs, err := tx.QueryContext(ctx, `SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = ? AND sql IS NOT NULL`, table)
	if err != nil {
		return err
	}
	for rs.Next() {
		var q string
		if err := rs.Scan(&q); err != nil {
			_ = rs.Close()
			return err
		}
		indexes = append(indexes, q)
	}
	if err := rs.Close(); err != nil {
		return err
	}
	var defs []string
	for _, c := range strings.Split(columns, ", ") {
		defs = append(defs, c+" "+trafficColumnTypes[c])
	}
	zeros := []string{}
	for _, c := range strings.Split(added, ", ") {
		defs = append(defs, c+" SMALLINT NOT NULL DEFAULT 0")
		zeros = append(zeros, "0")
	}
	defs = append(defs, "PRIMARY KEY ("+key+")")
	for _, q := range []string{
		`CREATE TABLE ` + table + `_new (` + strings.Join(defs, ", ") + `)`,
		`INSERT INTO ` + table + `_new (` + columns + `, ` + added + `) SELECT ` + columns + `, ` + strings.Join(zeros, ", ") + ` FROM ` + table,
		`DROP TABLE ` + table,
		`ALTER TABLE ` + table + `_new RENAME TO ` + table,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	for _, q := range indexes {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("recreate index: %w", err)
		}
	}
	return nil
}

// rekeyTrafficPostgres adds the SMALLINT columns and replaces the primary key of table.
func rekeyTrafficPostgres(ctx context.Context, tx *sql.Tx, table, added, key string) error {
	var stmts []string
	for _, c := range strings.Split(added, ", ") {
		stmts = append(stmts, `ALTER TABLE `+table+` ADD COLUMN `+c+` SMALLINT NOT NULL DEFAULT 0`)
	}
	stmts = append(stmts, `ALTER TABLE `+table+` DROP CONSTRAINT `+table+`_pkey`, `ALTER TABLE `+table+` ADD PRIMARY KEY (`+key+`)`)
	for _, q := range stmts {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}
