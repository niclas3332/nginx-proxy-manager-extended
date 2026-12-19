package backup

import (
	"bytes"
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

func mustExec(t *testing.T, s *store.Store, q string, args ...any) {
	t.Helper()
	if _, err := s.DB.ExecContext(context.Background(), s.Rebind(q), args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func seed(t *testing.T, s *store.Store) {
	mustExec(t, s, `INSERT INTO users (id, username, password_hash, totp_secret_enc, totp_enabled, totp_last_step, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		"u1", "admin", "hash", nil, 0, 0, 1000, 1000)
	mustExec(t, s, `INSERT INTO sessions (id, token_hash, user_id, ip, user_agent, created_at, last_seen_at, expires_at) VALUES ('s1', 'th', 'u1', '192.0.2.1', 'ua', 1, 1, 2)`)
	mustExec(t, s, `INSERT INTO passkeys (id, user_id, rp_id, credential_id, name, credential_json, created_at, last_used_at) VALUES ('p1', 'u1', 'npm.example.com', 'cred', 'key', '{"a":"ü \"q\" <b>"}', 5, NULL)`)
	mustExec(t, s, `INSERT INTO api_tokens (id, name, secret_hash, created_by, created_at, expires_at, last_used_at, last_used_ip, revoked_at) VALUES ('t1', 'one', 'sh', 'user:u1', 10, NULL, NULL, NULL, NULL), ('t2', 'two', 'sh2', 'token:t1', 11, 99, 12, '198.51.100.7', NULL)`)
	mustExec(t, s, `INSERT INTO token_grants (token_id, scope, resource_kind, resource_id) VALUES ('t1', 'hosts:read', '', ''), ('t2', 'hosts:read', 'host', 'h1')`)
	mustExec(t, s, `INSERT INTO hosts (id, kind, name, enabled, config_json, snippet, access_list_id, network_json, proxy_profiles_json, created_at, updated_at) VALUES ('h1', 'proxy', 'web', 1, '{"x":1}', 'line1
line2', '', '{}', 'null', 20, 21)`)
	mustExec(t, s, `INSERT INTO host_domains (domain, host_id) VALUES ('example.test', 'h1')`)
	mustExec(t, s, `INSERT INTO access_lists (id, name, config_json, created_at, updated_at) VALUES ('a1', 'office', '{}', 1, 2)`)
	mustExec(t, s, `INSERT INTO notify_channels (id, name, type, enabled, config_json, secrets_sealed, last_success_at, last_error, last_error_at, created_at, updated_at) VALUES ('c1', 'chat', 'webhook', 1, '{}', 'v1:AbC+/=', 0, '', 0, 1, 1)`)
	mustExec(t, s, `INSERT INTO notify_rules (id, name, enabled, event_types_json, host_ids_json, repeat_minutes, quiet_start, quiet_end, created_at, updated_at) VALUES ('r1', 'all', 1, '[]', '[]', 0, '', '', 1, 1)`)
	mustExec(t, s, `INSERT INTO notify_rule_channels (rule_id, channel_id) VALUES ('r1', 'c1')`)
	mustExec(t, s, `INSERT INTO notify_events (id, ts, type, severity, event_key, title, message, host_ids_json, fields_json, path) VALUES ('e1', 1, 'notify.test', 'info', 'k', 't', 'm', '[]', '{}', '')`)
	mustExec(t, s, `INSERT INTO uptime_monitors (id, name, type, enabled, host_id, managed, interval_s, timeout_s, failure_threshold, severity, config_json, state, state_since, failures, last_check_at, last_ms, last_error, cert_not_after, created_at, updated_at) VALUES ('m1', 'mon', 'http', 1, '', '', 60, 10, 3, 'warning', '{}', 'up', 0, 0, 0, 0, '', 0, 1, 1)`)
	mustExec(t, s, `INSERT INTO status_pages (id, name, host_id, title, description, history_days, created_at, updated_at) VALUES ('sp1', 'public', '', 'Status', '', 30, 1, 1)`)
	mustExec(t, s, `INSERT INTO status_page_monitors (page_id, monitor_id, label, position) VALUES ('sp1', 'm1', 'Web', 0)`)
	mustExec(t, s, `INSERT INTO audit_log (id, ts, actor_kind, actor_id, actor_label, ip, action, target_kind, target_id, details_json) VALUES ('au1', 1, 'user', 'u1', 'admin', '', 'x', '', '', '{}')`)
	mustExec(t, s, `INSERT INTO kv (key, value) VALUES ('secretbox.check', 'sealed'), ('empty', '')`)
}

func dumpAll(t *testing.T, d config.DBDriver, dsn string) (map[string][]byte, []Table) {
	t.Helper()
	ctx := context.Background()
	snap, err := OpenSnapshot(ctx, d, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	tables, err := Tables(ctx, snap.Tx, d, ConfigSet)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, tb := range tables {
		var buf bytes.Buffer
		if _, err := DumpTable(ctx, snap.Tx, d, tb, &buf, DumpFilter(tb)); err != nil {
			t.Fatal(err)
		}
		out[tb.Name] = buf.Bytes()
	}
	return out, tables
}

func count(t *testing.T, s *store.Store, table string) int {
	t.Helper()
	var n int
	if err := s.DB.QueryRow(`SELECT count(*) FROM "` + table + `"`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDumpRoundTrip(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, d config.DBDriver, dsn string) {
		ctx := context.Background()
		s, err := store.Open(ctx, d, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		seed(t, s)
		dumped, tables := dumpAll(t, d, dsn)
		if _, ok := dumped["sessions"]; ok {
			t.Fatal("sessions must not be dumped")
		}
		if !bytes.Contains(dumped["notify_channels"], []byte(`"v1:AbC+/="`)) {
			t.Fatalf("sealed text missing: %s", dumped["notify_channels"])
		}

		ver, err := store.SchemaVersion(ctx, s.DB, "goose_db_version")
		if err != nil {
			t.Fatal(err)
		}
		stage, err := store.OpenAt(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "stage.db"), ver)
		if err != nil {
			t.Fatal(err)
		}
		defer stage.Close()
		stx, err := stage.DB.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tb := range tables {
			if _, err := LoadTable(ctx, stx, config.DriverSQLite, tb, bytes.NewReader(dumped[tb.Name])); err != nil {
				t.Fatal(err)
			}
		}
		if err := stx.Commit(); err != nil {
			t.Fatal(err)
		}

		// change the target: other rows, a session, an audit row written after the backup
		mustExec(t, s, `UPDATE users SET username = 'changed'`)
		mustExec(t, s, `INSERT INTO kv (key, value) VALUES ('extra', '1')`)
		mustExec(t, s, `INSERT INTO sessions (id, token_hash, user_id, ip, user_agent, created_at, last_seen_at, expires_at) VALUES ('s2', 'th2', 'u1', '', '', 1, 1, 2)`)
		mustExec(t, s, `INSERT INTO audit_log (id, ts, actor_kind, actor_id, actor_label, ip, action, target_kind, target_id, details_json) VALUES ('au2', 2, 'user', 'u1', 'admin', '', 'y', '', '', '{}')`)

		all, err := AllTables(ctx, s.DB, d, ConfigSet)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := ReplaceTables(ctx, stage.DB, tx, d, all); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}

		after, _ := dumpAll(t, d, dsn)
		for name, want := range dumped {
			if name == "audit_log" {
				continue
			}
			if !bytes.Equal(after[name], want) {
				t.Errorf("table %s differs:\nwant %s\ngot  %s", name, want, after[name])
			}
		}
		if n := count(t, s, "audit_log"); n != 2 {
			t.Errorf("audit_log has %d rows, want the backup row and the newer one", n)
		}
		for name := range SkipTables {
			if n := count(t, s, name); n != 0 {
				t.Errorf("skipped table %s has %d rows", name, n)
			}
		}
	})
}

func TestDumpCoversSchema(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, d config.DBDriver, dsn string) {
		ctx := context.Background()
		s, err := store.Open(ctx, d, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		q := `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`
		if d == config.DriverPostgres {
			q = `SELECT tablename FROM pg_tables WHERE schemaname = current_schema()`
		}
		rows, err := s.DB.QueryContext(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		var want []string
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != "goose_db_version" && !hasAnPrefix(n) {
				want = append(want, n)
			}
		}
		rows.Close()
		tables, err := Tables(ctx, s.DB, d, ConfigSet)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, tb := range tables {
			got = append(got, tb.Name)
			for _, p := range tb.Parents {
				if _, skipped := SkipTables[p]; skipped {
					t.Errorf("%s has the skipped parent %s", tb.Name, p)
				}
			}
		}
		for n := range SkipTables {
			got = append(got, n)
		}
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(want, got) {
			t.Fatalf("tables differ:\nschema %v\ndump   %v", want, got)
		}
		for _, n := range []string{"uptime_monitors", "error_incidents", "scanner_blocks", "sites", "site_versions", "apps", "app_versions", "git_sources", "builds", "sec_findings"} {
			if !slices.Contains(got, n) {
				t.Errorf("table %s missing", n)
			}
		}
	})
}

func hasAnPrefix(n string) bool { return len(n) > 3 && n[:3] == "an_" }

func TestLoadOlderSchema(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	full, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(dir, "full.db"))
	if err != nil {
		t.Fatal(err)
	}
	cur, err := store.SchemaVersion(ctx, full.DB, "goose_db_version")
	_ = full.Close()
	if err != nil || cur < 2 {
		t.Fatalf("version %d: %v", cur, err)
	}

	srcDSN := "file:" + filepath.Join(dir, "old.db")
	old, err := store.OpenAt(ctx, config.DriverSQLite, srcDSN, cur-1)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	mustExec(t, old, `INSERT INTO kv (key, value) VALUES ('k', 'v')`)
	dumped, tables := dumpAll(t, config.DriverSQLite, srcDSN)

	stage, err := store.OpenAt(ctx, config.DriverSQLite, "file:"+filepath.Join(dir, "stage.db"), cur-1)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	tx, err := stage.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tb := range tables {
		if _, err := LoadTable(ctx, tx, config.DriverSQLite, tb, bytes.NewReader(dumped[tb.Name])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := stage.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	var v string
	if err := stage.DB.QueryRow(`SELECT value FROM kv WHERE key = 'k'`).Scan(&v); err != nil || v != "v" {
		t.Fatalf("row lost: %q %v", v, err)
	}
	if got, err := store.SchemaVersion(ctx, stage.DB, "goose_db_version"); err != nil || got != cur {
		t.Fatalf("version %d, want %d (%v)", got, cur, err)
	}
}

func TestCopyTablesChunked(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, d config.DBDriver, dsn string) {
		ctx := context.Background()
		src, err := analytics.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "src.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer src.Close()
		dst, err := analytics.Open(ctx, d, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer dst.Close()
		for i := 0; i < 5200; i++ {
			if _, err := src.W.ExecContext(ctx, "INSERT INTO an_domains (id, name) VALUES (?, ?)", i+1, "d"+strconv.Itoa(i)+".example.test"); err != nil {
				t.Fatal(err)
			}
		}
		for _, q := range []string{"INSERT INTO an_kv (key, value) VALUES ('a', '1')"} {
			if _, err := src.W.ExecContext(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		for _, q := range []string{"INSERT INTO an_domains (id, name) VALUES (9999, 'old.example.test')", "INSERT INTO an_kv (key, value) VALUES ('salt:2026-12-17', 'x'), ('b', '2')"} {
			if _, err := dst.W.ExecContext(ctx, dst.Rebind(q)); err != nil {
				t.Fatal(err)
			}
		}
		tables, err := Tables(ctx, src.R, config.DriverSQLite, AnalyticsSet)
		if err != nil {
			t.Fatal(err)
		}
		exec := func(ctx context.Context, fn func(context.Context, *sql.Tx) error) error {
			tx, err := dst.W.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			if err := fn(ctx, tx); err != nil {
				_ = tx.Rollback()
				return err
			}
			return tx.Commit()
		}
		if err := CopyTablesChunked(ctx, src.R, exec, d, tables); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := dst.R.QueryRowContext(ctx, "SELECT count(*) FROM an_domains").Scan(&n); err != nil || n != 5200 {
			t.Fatalf("an_domains has %d rows (%v)", n, err)
		}
		if err := dst.R.QueryRowContext(ctx, "SELECT count(*) FROM an_kv").Scan(&n); err != nil || n != 2 {
			t.Fatalf("an_kv has %d rows, want a and the salt (%v)", n, err)
		}
	})
}

// Fleet state (tables fleet_*, kv keys fleet.*) belongs to the instance and is never dumped.
func TestDumpSkipsFleet(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, d config.DBDriver, dsn string) {
		ctx := context.Background()
		s, err := store.Open(ctx, d, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := fleetstore.Migrate(ctx, s.DB, d); err != nil {
			t.Fatal(err)
		}
		mustExec(t, s, `INSERT INTO kv (key, value) VALUES ('fleet.identity', 'secret'), ('keep', '1')`)
		out, tables := dumpAll(t, d, dsn)
		for _, tb := range tables {
			if tb.Name == "fleet_instances" || tb.Name == "fleet_copies" || tb.Name == "fleet_goose_db_version" {
				t.Errorf("table %s is in the config set", tb.Name)
			}
		}
		if bytes.Contains(out["kv"], []byte("fleet.identity")) || !bytes.Contains(out["kv"], []byte("keep")) {
			t.Fatalf("kv dump = %s", out["kv"])
		}
	})
}
