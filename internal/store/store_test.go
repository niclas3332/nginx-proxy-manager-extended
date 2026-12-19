package store_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func TestMigrationsCreateTables(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		stmts := []struct {
			query string
			args  []any
		}{
			{"INSERT INTO kv (key, value) VALUES (?, ?)", []any{"k", "v"}},
			{"INSERT INTO users (id, username, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?)", []any{"u1", "alice", "hash", 1, 1}},
			{"INSERT INTO sessions (id, token_hash, user_id, ip, user_agent, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", []any{"s1", "th", "u1", "127.0.0.1", "ua", 1, 1, 2}},
			{"INSERT INTO api_tokens (id, name, secret_hash, created_by, created_at) VALUES (?, ?, ?, ?, ?)", []any{"t1", "tok", "sh", "u1", 1}},
			{"INSERT INTO token_grants (token_id, scope, resource_kind, resource_id) VALUES (?, ?, ?, ?)", []any{"t1", "scope", "kind", "*"}},
			{"INSERT INTO audit_log (id, ts, actor_kind, actor_id, actor_label, ip, action, target_kind, target_id, details_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", []any{"a1", 1, "user", "u1", "alice", "127.0.0.1", "x", "y", "z", "{}"}},
		}
		for _, st := range stmts {
			if _, err := s.DB.ExecContext(ctx, s.Rebind(st.query), st.args...); err != nil {
				t.Fatalf("%s: %v", st.query, err)
			}
		}
	})
}

func TestSQLiteFileMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.db")
	if err := os.WriteFile(path, nil, 0o644); err != nil { // existing file from an older version
		t.Fatal(err)
	}
	s, err := store.Open(context.Background(), config.DriverSQLite, "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, p := range []string{path, path + "-wal"} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v, want mode 0600", filepath.Base(p), fi, err)
		}
	}
}

func TestRebind(t *testing.T) {
	pg := &store.Store{Dialect: config.DriverPostgres}
	lite := &store.Store{Dialect: config.DriverSQLite}
	if got := pg.Rebind("a=? AND b=?"); got != "a=$1 AND b=$2" {
		t.Errorf("postgres: got %q", got)
	}
	if got := lite.Rebind("a=? AND b=?"); got != "a=? AND b=?" {
		t.Errorf("sqlite: got %q", got)
	}
	if got := pg.Rebind("a='x?y' AND b=?"); got != "a='x?y' AND b=$1" {
		t.Errorf("literal: got %q", got)
	}
}

func TestKVUpsert(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		if err := s.KVSet(ctx, "k", "1"); err != nil {
			t.Fatal(err)
		}
		if err := s.KVSet(ctx, "k", "2"); err != nil {
			t.Fatal(err)
		}
		v, ok, err := s.KVGet(ctx, "k")
		if err != nil || !ok || v != "2" {
			t.Fatalf("got %q %v %v", v, ok, err)
		}
		v, ok, err = s.KVGet(ctx, "missing")
		if err != nil || ok || v != "" {
			t.Fatalf("missing: got %q %v %v", v, ok, err)
		}
	})
}

func TestIsUniqueViolation(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		q := s.Rebind("INSERT INTO users (id, username, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?)")
		if _, err := s.DB.ExecContext(ctx, q, "u1", "alice", "h", 1, 1); err != nil {
			t.Fatal(err)
		}
		_, err := s.DB.ExecContext(ctx, q, "u2", "alice", "h", 1, 1)
		if err == nil || !store.IsUniqueViolation(err) {
			t.Fatalf("expected unique violation, got %v", err)
		}
		if store.IsUniqueViolation(sql.ErrNoRows) {
			t.Fatal("ErrNoRows must not be a unique violation")
		}
	})
}

func TestOpenTwiceIsIdempotent(t *testing.T) {
	ctx := context.Background()
	dsn := filepath.Join(t.TempDir(), "npme.db")
	for i := 0; i < 2; i++ {
		s, err := store.Open(ctx, config.DriverSQLite, dsn)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// MigrationTables lists exactly the tables the config migrations leave in the database: a Postgres backup dumps and
// restores only these, so a table the parser misses would be lost.
func TestMigrationTablesComplete(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := fleetstore.Migrate(ctx, s.DB, s.Dialect); err != nil {
		t.Fatal(err)
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name != 'goose_db_version' AND name NOT LIKE 'fleet_%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	inDB := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		inDB[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	listed, err := store.MigrationTables()
	if err != nil {
		t.Fatal(err)
	}
	for name := range inDB {
		if !listed[name] {
			t.Errorf("table %s is not in MigrationTables", name)
		}
	}
	for name := range listed {
		if !inDB[name] {
			t.Errorf("MigrationTables lists %s, which the migrations do not leave", name)
		}
	}
	if len(inDB) < 20 {
		t.Fatalf("only %d tables: %v", len(inDB), inDB)
	}
}
