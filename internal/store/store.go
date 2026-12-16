// Package store opens the database and runs the embedded migrations.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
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
}

// Open connects to the database, pings it and applies all pending migrations.
func Open(ctx context.Context, driver config.DBDriver, dsn string) (*Store, error) {
	var (
		db      *sql.DB
		err     error
		dialect goose.Dialect
	)
	switch driver {
	case config.DriverSQLite:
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
	if _, err := provider.Up(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("run migrations: %w", err)
	}
	return &Store{DB: db, Dialect: driver}, nil
}

func (s *Store) Close() error { return s.DB.Close() }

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
