// Package storetest runs store tests against every configured database.
package storetest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// ForEachDSN runs fn on a fresh SQLite file ("file:<tmp>/npme.db") and, when
// NPME_TEST_POSTGRES_DSN is set, on a fresh PostgreSQL schema.
func ForEachDSN(t *testing.T, fn func(t *testing.T, driver config.DBDriver, dsn string)) {
	t.Helper()
	ctx := context.Background()

	t.Run("sqlite", func(t *testing.T) {
		fn(t, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
	})

	pgDSN := os.Getenv("NPME_TEST_POSTGRES_DSN")
	if pgDSN == "" {
		t.Log("postgres skipped: NPME_TEST_POSTGRES_DSN not set")
		return
	}
	t.Run("postgres", func(t *testing.T) {
		buf := make([]byte, 8)
		if _, err := rand.Read(buf); err != nil {
			t.Fatal(err)
		}
		schema := "t_" + hex.EncodeToString(buf)

		admin, err := sql.Open("pgx", pgDSN)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = admin.Close() })
		if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = admin.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		})

		u, err := url.Parse(pgDSN)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		fn(t, config.DriverPostgres, u.String())
	})
}

// ForEachDialect opens a store on every database from [ForEachDSN].
func ForEachDialect(t *testing.T, fn func(t *testing.T, s *store.Store)) {
	t.Helper()
	ForEachDSN(t, func(t *testing.T, driver config.DBDriver, dsn string) {
		s, err := store.Open(context.Background(), driver, dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		fn(t, s)
	})
}
