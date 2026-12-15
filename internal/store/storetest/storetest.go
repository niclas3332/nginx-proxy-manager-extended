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

// ForEachDialect runs fn on a fresh SQLite file and, when
// NPME_TEST_POSTGRES_DSN is set, on a fresh PostgreSQL schema.
func ForEachDialect(t *testing.T, fn func(t *testing.T, s *store.Store)) {
	t.Helper()
	ctx := context.Background()

	t.Run("sqlite", func(t *testing.T) {
		s, err := store.Open(ctx, config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		fn(t, s)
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

		s, err := store.Open(ctx, config.DriverPostgres, u.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		fn(t, s)
	})
}
