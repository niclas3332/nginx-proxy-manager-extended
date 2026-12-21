// Package analytics stores request logs and rollups in tables prefixed an_.
package analytics

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/database"
	_ "modernc.org/sqlite"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

const gooseTable = "an_goose_db_version"

// DB holds the analytics connections. W is the single writer, R serves
// queries. On PostgreSQL both point to the same pool.
type DB struct {
	W, R    *sql.DB
	Dialect config.DBDriver

	sqlitePath string
	provider   *goose.Provider
}

// Open connects, applies the analytics migrations on W and opens the reader.
func Open(ctx context.Context, driver config.DBDriver, dsn string) (*DB, error) {
	return OpenAt(ctx, driver, dsn, 0)
}

// OpenAt is [Open] that migrates only up to version (0 = all). [DB.MigrateUp] applies the rest.
func OpenAt(ctx context.Context, driver config.DBDriver, dsn string, version int64) (*DB, error) {
	d := &DB{Dialect: driver}
	var gd database.Dialect
	switch driver {
	case config.DriverSQLite:
		d.sqlitePath = store.SQLitePath(dsn)
		store.PrepareSQLiteFile(dsn)
		gd = database.DialectSQLite3
		// secure_delete(FAST) overwrites deleted content (truncated IPs, expired rows) in the database pages
		w, err := sql.Open("sqlite", withQuery(dsn,
			"_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=secure_delete(FAST)"))
		if err != nil {
			return nil, fmt.Errorf("open analytics writer: %w", err)
		}
		w.SetMaxOpenConns(1)
		d.W = w
	case config.DriverPostgres:
		gd = database.DialectPostgres
		w, err := sql.Open("pgx", dsn)
		if err != nil {
			return nil, fmt.Errorf("open analytics database: %w", err)
		}
		w.SetMaxOpenConns(8)
		d.W, d.R = w, w
	default:
		return nil, fmt.Errorf("unsupported database driver %q", driver)
	}
	if err := d.W.PingContext(ctx); err != nil {
		_ = d.W.Close()
		return nil, fmt.Errorf("ping analytics database: %w", err)
	}

	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		_ = d.W.Close()
		return nil, err
	}
	st, err := database.NewStore(gd, gooseTable)
	if err != nil {
		_ = d.W.Close()
		return nil, err
	}
	// Out of order is allowed for this set: migration 6 (traffic classes) came after 7 and 8 on the development
	// branch, so a database that ran 7 and 8 gets 6 on its next start. Every analytics migration changes only its own
	// columns and tables, so the order between them does not matter.
	provider, err := goose.NewProvider(goose.DialectCustom, d.W, sub, goose.WithStore(st), goose.WithAllowOutofOrder(true),
		goose.WithGoMigrations(rowidMigration(driver), errorsMigration(driver), longLivedMigration(), forwardedMigration(),
			trafficMigration(driver), csHistoryMigration(driver), systemSamplesMigration()))
	if err != nil {
		_ = d.W.Close()
		return nil, fmt.Errorf("create analytics migration provider: %w", err)
	}
	if driver == config.DriverSQLite {
		// Migration 2 copies every stored row once. Only a database at version 1 has rows to copy; a failed
		// version check just skips this note.
		if v, err := provider.GetDBVersion(ctx); err == nil && v == 1 {
			slog.Info("one-time rebuild of the analytics tables, can take minutes; nginx starts afterwards")
		}
	}
	var results []*goose.MigrationResult
	if version > 0 {
		results, err = provider.UpTo(ctx, version)
	} else {
		results, err = provider.Up(ctx)
	}
	if err != nil {
		_ = d.W.Close()
		return nil, fmt.Errorf("run analytics migrations: %w", err)
	}
	if driver == config.DriverSQLite {
		for _, r := range results {
			if r.Source.Version == 2 {
				// the rowid rebuild wrote every copied row into the WAL; the writer connection stays open for the
				// whole process, so shrink the WAL file now instead of keeping that disk space until shutdown
				// the migration is already committed, so a failed checkpoint only costs disk space
				if _, err := d.W.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
					slog.Warn("checkpoint the analytics database after the rowid migration", "error", err)
				}
			}
		}
	}

	if driver == config.DriverSQLite {
		r, err := sql.Open("sqlite", withQuery(dsn, "_pragma=busy_timeout(5000)&_pragma=query_only(1)"))
		if err != nil {
			_ = d.W.Close()
			return nil, fmt.Errorf("open analytics reader: %w", err)
		}
		r.SetMaxOpenConns(4)
		d.R = r
	}
	d.provider = provider
	return d, nil
}

// MigrateUp applies all pending migrations on the writer.
func (d *DB) MigrateUp(ctx context.Context) error {
	if _, err := d.provider.Up(ctx); err != nil {
		return fmt.Errorf("run analytics migrations: %w", err)
	}
	return nil
}

// Rebind converts `?` placeholders for the database dialect.
func (d *DB) Rebind(q string) string { return store.Rebind(d.Dialect, q) }

// SizeBytes returns the analytics storage size: SQLite database file plus its
// WAL, or the sum of pg_total_relation_size over the an_ tables.
func (d *DB) SizeBytes(ctx context.Context) (int64, error) {
	if d.Dialect == config.DriverPostgres {
		var n int64
		err := d.R.QueryRowContext(ctx, `SELECT COALESCE(SUM(pg_total_relation_size(c.oid)), 0)::bigint
FROM pg_class c WHERE c.relkind = 'r' AND c.relname LIKE 'an\_%' AND c.relnamespace = current_schema()::regnamespace`).Scan(&n)
		return n, err
	}
	var total int64
	for _, p := range []string{d.sqlitePath, d.sqlitePath + "-wal"} {
		fi, err := os.Stat(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return 0, err
		}
		total += fi.Size()
	}
	return total, nil
}

// Close closes both pools.
func (d *DB) Close() error {
	err := d.W.Close()
	if d.R != nil && d.R != d.W {
		if e := d.R.Close(); err == nil {
			err = e
		}
	}
	return err
}

func withQuery(dsn, extra string) string {
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + extra
}
