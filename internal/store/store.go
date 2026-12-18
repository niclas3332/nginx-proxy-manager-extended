// Package store opens the database and runs the embedded migrations.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

type Store struct {
	DB      *sql.DB
	Dialect config.DBDriver

	provider *goose.Provider
}

// Open connects to the database, pings it and applies all pending migrations.
func Open(ctx context.Context, driver config.DBDriver, dsn string) (*Store, error) {
	return OpenAt(ctx, driver, dsn, 0)
}

// OpenAt is [Open] that migrates only up to version (0 = all). [Store.MigrateUp] applies the rest.
func OpenAt(ctx context.Context, driver config.DBDriver, dsn string, version int64) (*Store, error) {
	var (
		db      *sql.DB
		err     error
		dialect goose.Dialect
	)
	switch driver {
	case config.DriverSQLite:
		PrepareSQLiteFile(dsn)
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		dsn += sep + "_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
		db, err = sql.Open("sqlite", dsn)
		if err == nil {
			db.SetMaxOpenConns(1)
		}
		dialect = goose.DialectSQLite3
	case config.DriverPostgres:
		db, err = sql.Open("pgx", dsn)
		dialect = goose.DialectPostgres
	default:
		return nil, fmt.Errorf("unsupported database driver %q", driver)
	}
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}

	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	provider, err := goose.NewProvider(dialect, db, sub)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("create migration provider: %w", err)
	}
	if version > 0 {
		_, err = provider.UpTo(ctx, version)
	} else {
		_, err = provider.Up(ctx)
	}
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("run migrations: %w", err)
	}
	return &Store{DB: db, Dialect: driver, provider: provider}, nil
}

// MigrateUp applies all pending migrations.
func (s *Store) MigrateUp(ctx context.Context) error {
	if _, err := s.provider.Up(ctx); err != nil {
		return fmt.Errorf("run migrations: %w", err)
	}
	return nil
}

var (
	createTableRe = regexp.MustCompile(`(?i)\bCREATE TABLE (?:IF NOT EXISTS )?([a-z][a-z0-9_]*)`)
	dropTableRe   = regexp.MustCompile(`(?i)\bDROP TABLE (?:IF EXISTS )?([a-z][a-z0-9_]*)`)
)

// MigrationTables returns the names of the tables the config migrations create (Up parts, minus tables an Up part
// drops). A backup on Postgres dumps and replaces only these, never other tables of a shared schema.
func MigrationTables() (map[string]bool, error) {
	ents, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, e := range ents { // ReadDir sorts by name: migrations in order
		b, err := fs.ReadFile(migrationsFS, "migrations/"+e.Name())
		if err != nil {
			return nil, err
		}
		up, _, _ := strings.Cut(string(b), "-- +goose Down")
		for _, m := range createTableRe.FindAllStringSubmatch(up, -1) {
			out[strings.ToLower(m[1])] = true
		}
		for _, m := range dropTableRe.FindAllStringSubmatch(up, -1) {
			delete(out, strings.ToLower(m[1]))
		}
	}
	return out, nil
}

var versionTable = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// SchemaVersion returns the highest applied migration version in the goose table (0 = none).
func SchemaVersion(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, table string) (int64, error) {
	if !versionTable.MatchString(table) {
		return 0, fmt.Errorf("invalid table name %q", table)
	}
	var v int64
	err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(version_id), 0) FROM "`+table+`" WHERE is_applied`).Scan(&v)
	if err != nil {
		return 0, fmt.Errorf("read schema version: %w", err)
	}
	return v, nil
}

func (s *Store) Close() error { return s.DB.Close() }

// SQLitePath returns the file path of a SQLite DSN ("file:<path>?<params>" or "<path>").
func SQLitePath(dsn string) string {
	p := strings.TrimPrefix(dsn, "file:")
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	return p
}

// PrepareSQLiteFile makes the SQLite database file of dsn readable only by the npme user: a missing file is created
// with mode 0600 (SQLite gives new -wal and -shm files the mode of the database file), an existing file and its
// existing -wal and -shm files are set to 0600. Failures are logged, not returned: opening the database reports real
// problems. In-memory databases are skipped.
func PrepareSQLiteFile(dsn string) {
	path := SQLitePath(dsn)
	if path == "" || path == ":memory:" || strings.Contains(dsn, "mode=memory") {
		return
	}
	f, err := os.OpenFile(path, os.O_RDONLY|os.O_CREATE, 0o600)
	if err != nil {
		slog.Warn("create the database file with mode 0600", "path", path, "error", err)
		return
	}
	_ = f.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		slog.Warn("set the mode of the database file to 0600", "path", path, "error", err)
	}
	for _, p := range []string{path + "-wal", path + "-shm"} {
		if err := os.Chmod(p, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("set the mode of the database file to 0600", "path", p, "error", err)
		}
	}
}

// Rebind converts `?` placeholders to `$1..$n` for PostgreSQL. Question marks
// inside single-quoted literals are kept. SQLite queries are returned as is.
func (s *Store) Rebind(query string) string { return Rebind(s.Dialect, query) }

// Rebind is the package-level form of [Store.Rebind].
func Rebind(d config.DBDriver, query string) string {
	if d != config.DriverPostgres {
		return query
	}
	var b strings.Builder
	n := 0
	inQuote := false
	for i := 0; i < len(query); i++ {
		c := query[i]
		switch {
		case c == '\'':
			inQuote = !inQuote
			b.WriteByte(c)
		case c == '?' && !inQuote:
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// IsUniqueViolation reports whether err is a unique constraint violation on
// SQLite or PostgreSQL (SQLSTATE 23505).
func IsUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "23505"
	}
	return strings.Contains(err.Error(), "UNIQUE constraint failed")
}
