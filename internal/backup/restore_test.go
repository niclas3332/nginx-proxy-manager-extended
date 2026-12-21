package backup

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

type restoreEnv struct {
	e      *Engine
	st     *store.Store
	adb    *analytics.DB
	box    *secretbox.Box
	audits int
}

func (r *restoreEnv) audit(_ context.Context, _ *store.Store, _ Pending, _ Result) { r.audits++ }

func (r *restoreEnv) sitePath() string {
	return filepath.Join(r.e.Paths.DataDir, "sites", engSite, "versions", engVer, "index.html")
}

// newRestoreEnv builds an instance with a host, access list, token, sealed channel, status page, monitor and a site.
func newRestoreEnv(t *testing.T, d config.DBDriver, dsn string) *restoreEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, d, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	k, _ := secretbox.KeyFromSecret(engKey)
	box, _ := secretbox.New(k)
	if err := secretbox.VerifyOrInit(ctx, st, box); err != nil {
		t.Fatal(err)
	}
	sealed, err := box.Seal([]byte(secret), "notify_channel:c1")
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, st, `INSERT INTO users (id, username, password_hash, totp_secret_enc, totp_enabled, totp_last_step, created_at, updated_at) VALUES ('u1', 'admin', 'hash', NULL, 0, 0, 1, 1)`)
	mustExec(t, st, `INSERT INTO api_tokens (id, name, secret_hash, created_by, created_at, expires_at, last_used_at, last_used_ip, revoked_at) VALUES ('t1', 'one', 'sh', 'user:u1', 10, NULL, NULL, NULL, NULL)`)
	mustExec(t, st, `INSERT INTO access_lists (id, name, config_json, created_at, updated_at) VALUES ('a1', 'office', '{}', 1, 2)`)
	mustExec(t, st, `INSERT INTO hosts (id, kind, name, enabled, config_json, snippet, access_list_id, network_json, proxy_profiles_json, created_at, updated_at) VALUES ('h1', 'proxy', 'web', 1, '{}', '', 'a1', '{}', 'null', 1, 1)`)
	mustExec(t, st, `INSERT INTO host_domains (domain, host_id) VALUES ('one.example.test', 'h1')`)
	mustExec(t, st, `INSERT INTO notify_channels (id, name, type, enabled, config_json, secrets_sealed, last_success_at, last_error, last_error_at, created_at, updated_at) VALUES ('c1', 'chat', 'webhook', 1, '{}', ?, 0, '', 0, 1, 1)`, sealed)
	mustExec(t, st, `INSERT INTO uptime_monitors (id, name, type, enabled, host_id, managed, interval_s, timeout_s, failure_threshold, severity, config_json, state, state_since, failures, last_check_at, last_ms, last_error, cert_not_after, created_at, updated_at) VALUES ('m1', 'mon', 'http', 1, '', '', 60, 10, 3, 'warning', '{}', 'up', 0, 0, 0, 0, '', 0, 1, 1)`)
	mustExec(t, st, `INSERT INTO status_pages (id, name, host_id, title, description, history_days, created_at, updated_at) VALUES ('sp1', 'public', '', 'Status', '', 30, 1, 1)`)
	mustExec(t, st, `INSERT INTO status_page_monitors (page_id, monitor_id, label, position) VALUES ('sp1', 'm1', 'Web', 0)`)
	mustExec(t, st, `INSERT INTO sites (id, name, keep_versions, active_version_id, previous_version_id, next_number, created_at, updated_at) VALUES (?, 'blog', 10, ?, '', 2, 1, 1)`, engSite, engVer)
	mustExec(t, st, `INSERT INTO kv (key, value) VALUES ('backup.state', '{"last_name":"x"}'), ('admin.port_access', 'loopback')`)

	data := t.TempDir()
	adsn := dsn
	if d == config.DriverSQLite {
		adsn = "file:" + filepath.Join(data, "analytics.db")
	}
	adb, err := analytics.Open(ctx, d, adsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adb.Close() })
	if _, err := adb.W.ExecContext(ctx, `INSERT INTO an_domains (id, name) VALUES (1, 'one.example.test')`); err != nil {
		t.Fatal(err)
	}
	r := &restoreEnv{st: st, adb: adb, box: box}
	r.e = &Engine{Paths: Paths{DataDir: data, BackupDir: filepath.Join(data, "backups")},
		DB: DBConfig{Driver: d, DSN: dsn, AnalyticsDSN: adsn, AnalyticsEnabled: true}, MasterKey: engKey, Log: slog.New(slog.DiscardHandler),
		Now: func() time.Time { return time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC) }}
	if err := os.MkdirAll(filepath.Dir(r.sitePath()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.sitePath(), []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("versions/"+engVer, filepath.Join(data, "sites", engSite, "current")); err != nil {
		t.Fatal(err)
	}
	return r
}

// backupAndChange makes a backup, changes the instance, prepares the restore and confirms it.
func (r *restoreEnv) backupAndChange(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	info, err := r.e.Create(ctx, CreateOptions{Kind: "manual", IncludeAnalytics: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.adb.W.ExecContext(ctx, `INSERT INTO an_domains (id, name) VALUES (2, 'two.example.test')`); err != nil {
		t.Fatal(err)
	}
	mustExec(t, r.st, `DELETE FROM host_domains WHERE host_id = 'h1'`)
	mustExec(t, r.st, `DELETE FROM hosts WHERE id = 'h1'`)
	mustExec(t, r.st, `INSERT INTO hosts (id, kind, name, enabled, config_json, snippet, access_list_id, network_json, proxy_profiles_json, created_at, updated_at) VALUES ('h2', 'proxy', 'new', 1, '{}', '', '', '{}', 'null', 2, 2)`)
	mustExec(t, r.st, `INSERT INTO sessions (id, token_hash, user_id, ip, user_agent, created_at, last_seen_at, expires_at) VALUES ('s1', 'th', 'u1', '192.0.2.1', 'ua', 1, 1, 2)`)
	mustExec(t, r.st, `UPDATE kv SET value = '{"last_name":"y"}' WHERE key = 'backup.state'`)
	if err := os.WriteFile(r.sitePath(), []byte("v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	stage, err := r.e.Prepare(ctx, info.Name)
	if err != nil {
		t.Fatal(err)
	}
	if stage.Summary.Counts["hosts"] != 1 || !stage.Summary.HasAnalytics {
		t.Fatalf("summary: %+v", stage.Summary)
	}
	if err := r.e.WritePending(Pending{StageID: stage.ID, Backup: info.Name, IncludeAnalytics: true, ActorKind: "user", ActorID: "u1",
		ActorLabel: "admin", IP: "192.0.2.1", RequestedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
}

func (r *restoreEnv) kv(t *testing.T, key string) string {
	t.Helper()
	v, _, err := r.st.KVGet(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// checkRestored asserts the state after a completed restore.
func (r *restoreEnv) checkRestored(t *testing.T) {
	t.Helper()
	if n := count(t, r.st, "hosts"); n != 1 {
		t.Fatalf("hosts: %d", n)
	}
	var name, sealed string
	if err := r.st.DB.QueryRow(`SELECT name FROM hosts WHERE id = 'h1'`).Scan(&name); err != nil {
		t.Fatalf("h1: %v", err)
	}
	if err := r.st.DB.QueryRow(`SELECT secrets_sealed FROM notify_channels WHERE id = 'c1'`).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if plain, err := r.box.Open(sealed, "notify_channel:c1"); err != nil || string(plain) != secret {
		t.Fatalf("channel secret: %v", err)
	}
	if n := count(t, r.st, "sessions"); n != 0 {
		t.Fatalf("sessions: %d", n)
	}
	if v := r.kv(t, "backup.state"); v != `{"last_name":"y"}` {
		t.Fatalf("backup.state = %s", v)
	}
	if v := r.kv(t, "admin.port_access"); v != "network" {
		t.Fatalf("admin.port_access = %s", v)
	}
	if b, err := os.ReadFile(r.sitePath()); err != nil || string(b) != "v1" {
		t.Fatalf("site file: %q %v", b, err)
	}
	ents, err := os.ReadDir(r.e.restoreDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range ents {
		if d.IsDir() || d.Name() == pendingFile {
			t.Fatalf("restore folder holds %s", d.Name())
		}
	}
	var res Result
	if err := json.Unmarshal([]byte(r.kv(t, "backup.last_restore")), &res); err != nil || res.Status != "ok" {
		t.Fatalf("last_restore: %+v %v", res, err)
	}
	var domains int
	if err := r.adb.R.QueryRow(`SELECT count(*) FROM an_domains`).Scan(&domains); err != nil || domains != 1 {
		t.Fatalf("an_domains: %d %v", domains, err)
	}
	if r.audits != 1 {
		t.Fatalf("audit called %d times", r.audits)
	}
}

func TestRestoreRoundTrip(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, d config.DBDriver, dsn string) {
		r := newRestoreEnv(t, d, dsn)
		r.backupAndChange(t)
		applied, err := r.e.ApplyPending(context.Background(), r.audit)
		if err != nil || !applied {
			t.Fatalf("apply: %v %v", applied, err)
		}
		r.checkRestored(t)
		// nothing pending: a second call only cleans up
		if applied, err := r.e.ApplyPending(context.Background(), r.audit); err != nil || applied {
			t.Fatalf("second apply: %v %v", applied, err)
		}
	})
}

func TestRestoreKeyMismatch(t *testing.T) {
	ctx := context.Background()
	r := newRestoreEnv(t, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
	other := *r.e
	other.MasterKey = "npme-test-other-key-0123456789abcdef"
	info, err := other.Create(ctx, CreateOptions{Kind: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.e.Prepare(ctx, info.Name); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("err = %v", err)
	}
	emptyRestoreDir(t, r.e)

	cur, err := store.SchemaVersion(ctx, r.st.DB, "goose_db_version")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "newer.npmebak")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewWriter(f, engKey, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(Manifest{Kind: "manual", CreatedAt: time.Now(), ConfigSchema: cur + 1, Tables: map[string]int64{}}); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := r.e.Prepare(ctx, p); !errors.Is(err, ErrVersionUnsupported) {
		t.Fatalf("err = %v", err)
	}
	emptyRestoreDir(t, r.e)
}

func emptyRestoreDir(t *testing.T, e *Engine) {
	t.Helper()
	if ents, _ := os.ReadDir(e.restoreDir()); len(ents) != 0 {
		t.Fatalf("restore folder not empty: %v", ents)
	}
}

func TestApplyResumes(t *testing.T) {
	// first run stops (crash hook or cancelled ctx), the retry (with its own hook) completes
	for _, c := range [][2]string{
		{"after_sites_swap", ""},
		{"after_commit", ""},
		{"after_commit", "fail_before_commit"}, // a retry after the commit never redoes or undoes the commit
		{"cancel_before_commit", ""},
	} {
		t.Run(c[0]+"/"+c[1], func(t *testing.T) {
			r := newRestoreEnv(t, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
			r.backupAndChange(t)
			r.e.applyFail = c[0]
			_, err := r.e.ApplyPending(context.Background(), r.audit)
			if err == nil {
				t.Fatal("no error from the interruption")
			}
			if c[0] == "cancel_before_commit" && !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v", err)
			}
			if _, err := os.Stat(r.e.pendingPath()); err != nil {
				t.Fatalf("pending.json gone after an interruption: %v", err)
			}
			r.e.applyFail = c[1]
			applied, err := r.e.ApplyPending(context.Background(), r.audit)
			if err != nil || !applied {
				t.Fatalf("apply: %v %v", applied, err)
			}
			r.checkRestored(t)
			if v, found, _ := r.st.KVGet(context.Background(), commitKey); found {
				t.Fatalf("commit marker left: %s", v)
			}
		})
	}

	// a failure before the commit changes nothing and records the failure
	t.Run("fail_before_commit", func(t *testing.T) {
		r := newRestoreEnv(t, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
		r.backupAndChange(t)
		r.e.applyFail = "fail_before_commit"
		if applied, err := r.e.ApplyPending(context.Background(), r.audit); err == nil || applied {
			t.Fatalf("apply: %v %v", applied, err)
		}
		var id string
		if err := r.st.DB.QueryRow(`SELECT id FROM hosts`).Scan(&id); err != nil || id != "h2" {
			t.Fatalf("hosts changed: %q %v", id, err)
		}
		if b, err := os.ReadFile(r.sitePath()); err != nil || string(b) != "v2" {
			t.Fatalf("site file: %q %v", b, err)
		}
		ents, _ := os.ReadDir(r.e.restoreDir())
		if len(ents) != 1 || ents[0].IsDir() || !strings.HasPrefix(ents[0].Name(), "failed-") {
			t.Fatalf("restore folder: %v", ents)
		}
		var res Result
		if err := json.Unmarshal([]byte(r.kv(t, "backup.last_restore")), &res); err != nil || res.Status != "failed" {
			t.Fatalf("last_restore: %+v %v", res, err)
		}
		if r.audits != 1 {
			t.Fatalf("audit called %d times", r.audits)
		}
	})
}

func TestRestoreFixesApps(t *testing.T) {
	ctx := context.Background()
	r := newRestoreEnv(t, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
	mustExec(t, r.st, `INSERT INTO apps (id, name, uid, runtime_kind, runtime_version, config_json, env_sealed, port, desired_state, stop_reason, active_version_id, previous_version_id, next_number, disk_bytes, created_at, updated_at) VALUES ('ap1', 'shop', 200001, 'node', '24', '{}', '', 20000, 'running', '', 'vA', '', 4, 0, 1, 1)`)
	for _, v := range [][3]string{{"vA", "1", ""}, {"vB", "2", ""}, {"vP", "3", "pr-1"}} {
		mustExec(t, r.st, `INSERT INTO app_versions (id, app_id, number, source, source_ref, label, status, stage, error, files, size_bytes, archive_sha256, build_started_at, build_finished_at, created_by, created_at, activated_at, preview_slug) VALUES (?, 'ap1', ?, 'upload', '', '', 'ready', '', '', 1, 1, '', 0, 0, '', 1, 0, ?)`, v[0], v[1], v[2])
	}
	mustExec(t, r.st, `INSERT INTO app_previews (app_id, slug, branch, version_id, uid, port, updated_at) VALUES ('ap1', 'pr-1', 'main', 'vP', 205001, 20001, 1)`)
	mustExec(t, r.st, `INSERT INTO runtimes (kind, version, arch, status, error, size_bytes, sha256, source_url, installed_at) VALUES ('node', '24', 'amd64', 'installed', '', 0, '', '', 1), ('php', '8.4', 'amd64', 'installed', '', 0, '', '', 1)`)
	data := r.e.Paths.DataDir
	for _, d := range []string{"apps/ap1/versions/vB/app", "apps/ap1/previews/pr-1/versions/vP/app", "runtimes/node/24"} {
		if err := os.MkdirAll(filepath.Join(data, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r.backupAndChange(t)
	if _, err := r.e.ApplyPending(ctx, r.audit); err != nil {
		t.Fatal(err)
	}

	status := func(id string) (string, string) {
		var s, e string
		if err := r.st.DB.QueryRow(`SELECT status, error FROM app_versions WHERE id = ?`, id).Scan(&s, &e); err != nil {
			t.Fatal(err)
		}
		return s, e
	}
	if s, e := status("vA"); s != "failed" || e != appFilesMissing {
		t.Fatalf("vA: %s %q", s, e)
	}
	for _, id := range []string{"vB", "vP"} {
		if s, _ := status(id); s != "ready" {
			t.Fatalf("%s: %s", id, s)
		}
	}
	var desired, reason string
	if err := r.st.DB.QueryRow(`SELECT desired_state, stop_reason FROM apps WHERE id = 'ap1'`).Scan(&desired, &reason); err != nil {
		t.Fatal(err)
	}
	if desired != "stopped" || reason != appRestoredReason {
		t.Fatalf("app: %s %q", desired, reason)
	}
	if n := count(t, r.st, "app_previews"); n != 1 {
		t.Fatalf("app_previews: %d", n)
	}
	var kinds []string
	rows, err := r.st.DB.Query(`SELECT kind FROM runtimes ORDER BY kind`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k string
		_ = rows.Scan(&k)
		kinds = append(kinds, k)
	}
	rows.Close()
	if len(kinds) != 1 || kinds[0] != "node" {
		t.Fatalf("runtimes: %v", kinds)
	}
}

func TestLock(t *testing.T) {
	dir := t.TempDir()
	l1, err := Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(dir); !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v", err)
	}
	if err := l1.Release(); err != nil {
		t.Fatal(err)
	}
	l2, err := Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = l2.Release()
	if fi, err := os.Stat(filepath.Join(dir, "npme.lock")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("lock file: %v", err)
	}
}

// An app created after the backup keeps its folder: the restore moves it aside and lists it (Ruling C-1); a failed
// restore moves it back.
func TestRestoreMovesAppsNotInBackup(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "applied", true: "failed"}[fail], func(t *testing.T) {
			ctx := context.Background()
			r := newRestoreEnv(t, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
			info, err := r.e.Create(ctx, CreateOptions{Kind: "manual"})
			if err != nil {
				t.Fatal(err)
			}
			mustExec(t, r.st, `INSERT INTO apps (id, name, uid, runtime_kind, runtime_version, config_json, env_sealed, port, desired_state, stop_reason, active_version_id, previous_version_id, next_number, disk_bytes, created_at, updated_at) VALUES ('ap9', 'shop', 200009, 'node', '24', '{}', '', 20000, 'running', '', '', '', 1, 0, 1, 1)`)
			appDir := filepath.Join(r.e.Paths.DataDir, "apps", "ap9")
			if err := os.MkdirAll(filepath.Join(appDir, "data"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(appDir, "data", "shop.db"), []byte("orders"), 0o600); err != nil {
				t.Fatal(err)
			}
			stage, err := r.e.Prepare(ctx, info.Name)
			if err != nil {
				t.Fatal(err)
			}
			apps, err := r.e.AppsNotInBackup(ctx, r.st, stage)
			if err != nil || len(apps) != 1 || apps[0].ID != "ap9" || apps[0].Name != "shop" {
				t.Fatalf("apps not in backup: %+v %v", apps, err)
			}
			requested := time.Date(2026, 12, 2, 4, 5, 6, 0, time.UTC)
			if err := r.e.WritePending(Pending{StageID: stage.ID, Backup: info.Name, RequestedAt: requested}); err != nil {
				t.Fatal(err)
			}
			moved := filepath.Join(r.e.restoreDir(), "orphaned-apps-20261202T040506Z", "ap9")
			if fail {
				r.e.applyFail = "fail_before_commit"
				if _, err := r.e.ApplyPending(ctx, r.audit); err == nil {
					t.Fatal("no error")
				}
				if b, err := os.ReadFile(filepath.Join(appDir, "data", "shop.db")); err != nil || string(b) != "orders" {
					t.Fatalf("app data after a failed restore: %q %v", b, err)
				}
				if _, err := os.Stat(filepath.Dir(moved)); !os.IsNotExist(err) {
					t.Fatalf("orphaned-apps folder left: %v", err)
				}
				return
			}
			if _, err := r.e.ApplyPending(ctx, r.audit); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(appDir); !os.IsNotExist(err) {
				t.Fatalf("app folder still in apps: %v", err)
			}
			if b, err := os.ReadFile(filepath.Join(moved, "data", "shop.db")); err != nil || string(b) != "orders" {
				t.Fatalf("moved app data: %q %v", b, err)
			}
			var res Result
			if err := json.Unmarshal([]byte(r.kv(t, LastRestoreKey)), &res); err != nil {
				t.Fatal(err)
			}
			if len(res.AppsMovedAside) != 1 || res.AppsMovedAside[0].Name != "shop" || res.AppsMovedAside[0].Path != moved {
				t.Fatalf("result: %+v", res.AppsMovedAside)
			}
			// the next start keeps the moved folder
			if _, err := r.e.ApplyPending(ctx, r.audit); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(moved); err != nil {
				t.Fatalf("moved folder removed: %v", err)
			}
		})
	}
}

// TestRestoreKeepsFleetTokens: the fleet tokens (the link to the controller) are the live ones after a restore: a
// fleet token made after the backup stays with its grants, and one the backup holds that was revoked since stays
// revoked.
func TestRestoreKeepsFleetTokens(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, d config.DBDriver, dsn string) {
		ctx := context.Background()
		r := newRestoreEnv(t, d, dsn)
		mustExec(t, r.st, `INSERT INTO api_tokens (id, name, secret_hash, created_by, created_at, kind, root_id) VALUES ('f-old', 'Fleet controller A', 'x', 'u1', 5, 'fleet', 'f-old')`)
		r.backupAndChange(t)
		mustExec(t, r.st, `UPDATE api_tokens SET revoked_at = 20 WHERE id = 'f-old'`)
		mustExec(t, r.st, `INSERT INTO api_tokens (id, name, secret_hash, created_by, created_at, kind, root_id) VALUES ('f-new', 'Fleet controller B', 'y', 'u1', 30, 'fleet', 'f-new')`)
		mustExec(t, r.st, `INSERT INTO token_grants (token_id, scope, resource_kind, resource_id) VALUES ('f-new', 'hosts:read', '*', '*')`)
		if applied, err := r.e.ApplyPending(ctx, r.audit); err != nil || !applied {
			t.Fatalf("apply: %v %v", applied, err)
		}
		var revoked any
		if err := r.st.DB.QueryRow(`SELECT revoked_at FROM api_tokens WHERE id = 'f-old'`).Scan(&revoked); err != nil || revoked == nil {
			t.Fatalf("f-old revoked_at = %v, %v", revoked, err)
		}
		var name string
		if err := r.st.DB.QueryRow(`SELECT name FROM api_tokens WHERE id = 'f-new' AND kind = 'fleet' AND revoked_at IS NULL`).Scan(&name); err != nil {
			t.Fatalf("f-new gone: %v", err)
		}
		var grants int
		if err := r.st.DB.QueryRow(`SELECT count(*) FROM token_grants WHERE token_id = 'f-new'`).Scan(&grants); err != nil || grants != 1 {
			t.Fatalf("f-new grants: %d %v", grants, err)
		}
		// the other tokens come from the backup
		if err := r.st.DB.QueryRow(`SELECT name FROM api_tokens WHERE id = 't1'`).Scan(&name); err != nil || name != "one" {
			t.Fatalf("t1: %q %v", name, err)
		}
	})
}

// TestRestoreKeepsInstallationID: the installation ID is never in a backup and a restore keeps the live one, so a
// backup restored on another installation never takes over its DNS record markers.
func TestRestoreKeepsInstallationID(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, d config.DBDriver, dsn string) {
		ctx := context.Background()
		r := newRestoreEnv(t, d, dsn)
		if _, err := r.st.InstallationID(ctx); err != nil {
			t.Fatal(err)
		}
		if keep := DumpFilter(Table{Name: "kv", Columns: []string{"key", "value"}}); keep([]any{store.InstallationIDKey, "x"}) || !keep([]any{"other", "x"}) {
			t.Fatal("the dump keeps the installation ID")
		}
		r.backupAndChange(t)
		// the restoring installation has its own ID
		if err := r.st.KVSet(ctx, store.InstallationIDKey, "00000000000000aa"); err != nil {
			t.Fatal(err)
		}
		if applied, err := r.e.ApplyPending(ctx, r.audit); err != nil || !applied {
			t.Fatalf("apply: %v %v", applied, err)
		}
		if id, err := r.st.InstallationID(ctx); err != nil || id != "00000000000000aa" {
			t.Fatalf("installation ID after restore = %q, %v", id, err)
		}
	})
}

// TestRestoreAddsPreviousInstallationID: a backup names its installation ID in the manifest; a restore on another
// installation keeps the live ID and adds the backup's ID to the previous IDs (disaster recovery: the DNS records of
// the old installation are taken over for its hosts).
func TestRestoreAddsPreviousInstallationID(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, d config.DBDriver, dsn string) {
		ctx := context.Background()
		r := newRestoreEnv(t, d, dsn)
		old, err := r.st.InstallationID(ctx)
		if err != nil {
			t.Fatal(err)
		}
		r.backupAndChange(t)
		if err := r.st.KVSet(ctx, store.InstallationIDKey, "00000000000000aa"); err != nil {
			t.Fatal(err)
		}
		if applied, err := r.e.ApplyPending(ctx, r.audit); err != nil || !applied {
			t.Fatalf("apply: %v %v", applied, err)
		}
		prev, err := r.st.PreviousInstallationIDs(ctx)
		if err != nil || len(prev) != 1 || prev[0] != old {
			t.Fatalf("previous IDs = %v, %v (backup %s)", prev, err, old)
		}
		if id, _ := r.st.InstallationID(ctx); id != "00000000000000aa" {
			t.Fatalf("installation ID = %s", id)
		}
	})
}

// TestRestoreKeepsLANAddresses: the LAN addresses belong to the machine; a backup never carries them and a restore
// keeps the live value, never the backup's.
func TestRestoreKeepsLANAddresses(t *testing.T) {
	storetest.ForEachDSN(t, func(t *testing.T, d config.DBDriver, dsn string) {
		ctx := context.Background()
		r := newRestoreEnv(t, d, dsn)
		if keep := DumpFilter(Table{Name: "kv", Columns: []string{"key", "value"}}); keep([]any{store.LANAddressesKey, "x"}) {
			t.Fatal("the dump keeps the LAN addresses")
		}
		if err := r.st.KVSet(ctx, store.LANAddressesKey, `{"lan_addresses":["192.168.1.9"]}`); err != nil {
			t.Fatal(err)
		}
		r.backupAndChange(t)
		// the restoring machine has its own LAN address
		const live = `{"lan_addresses":["192.168.1.20"]}`
		if err := r.st.KVSet(ctx, store.LANAddressesKey, live); err != nil {
			t.Fatal(err)
		}
		if applied, err := r.e.ApplyPending(ctx, r.audit); err != nil || !applied {
			t.Fatalf("apply: %v %v", applied, err)
		}
		if v, ok, err := r.st.KVGet(ctx, store.LANAddressesKey); err != nil || !ok || v != live {
			t.Fatalf("LAN addresses after restore = %q %v %v", v, ok, err)
		}
	})
}
