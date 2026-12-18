package main

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/adminnet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

func TestGenkeyOutput(t *testing.T) {
	re := regexp.MustCompile(`^[A-Za-z0-9]{48}\n$`)
	var a, b bytes.Buffer
	if err := genkey(&a); err != nil {
		t.Fatal(err)
	}
	if err := genkey(&b); err != nil {
		t.Fatal(err)
	}
	if !re.MatchString(a.String()) {
		t.Errorf("unexpected output %q", a.String())
	}
	if a.String() == b.String() {
		t.Error("two keys are identical")
	}
}

const testMasterKey = "fake-master-key-for-tests-0123456789abcdef"

func testEnv(dir, key string) func(string) string {
	env := map[string]string{"NPME_DATA_DIR": dir, "NPME_MASTER_KEY": key, "NPME_NGINX": "off"}
	return func(k string) string { return env[k] }
}

// openTestStore opens the config database of dir the way npme does.
func openTestStore(t *testing.T, dir string) *store.Store {
	t.Helper()
	ctx := context.Background()
	cfg, err := config.Load(testEnv(dir, testMasterKey))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, cfg.DBDriver, cfg.DBDSN)
	if err != nil {
		t.Fatal(err)
	}
	key, err := secretbox.LoadMasterKey(cfg)
	if err != nil {
		t.Fatal(err)
	}
	box, err := secretbox.New(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := secretbox.VerifyOrInit(ctx, st, box); err != nil {
		t.Fatal(err)
	}
	return st
}

// newLockedOutDB creates a database with port access loopback and, with user, an admin with TOTP, a session and a
// passkey.
func newLockedOutDB(t *testing.T, withUser bool) string {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st := openTestStore(t, dir)
	defer st.Close()
	if err := adminnet.SaveAccess(ctx, st, adminnet.AccessLoopback); err != nil {
		t.Fatal(err)
	}
	if !withUser {
		return dir
	}
	u, err := auth.NewUsers(st).Create(ctx, "admin", "old password 123")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"INSERT INTO oidc_links (id, user_id, issuer, subject, created_at) VALUES ('ol-1', ?, 'https://idp.example.com', 'sub-1', 0)",
		"UPDATE users SET totp_enabled = 1, totp_secret_enc = 'v1.sealed', totp_last_step = 7 WHERE id = ?",
		"INSERT INTO passkeys (id, user_id, rp_id, credential_id, name, credential_json, created_at) VALUES ('pk-1', ?, 'npme.example.com', 'cred-1', 'Laptop', '{}', 0)",
		"INSERT INTO api_tokens (id, name, secret_hash, created_by, created_at, kind, oauth_client_id) VALUES ('grant-1', 'OAuth: client', 'h1', ?, 0, 'oauth', 'client-1')",
		"INSERT INTO oauth_tokens (id, grant_id, kind, secret_hash, resource, created_at, expires_at) VALUES ('rt-1', 'grant-1', 'refresh', 'h2', 'https://npme.example.com/mcp', 0, 9999999999999)",
		"INSERT INTO api_tokens (id, name, secret_hash, created_by, created_at) VALUES ('api-1', 'deploy', 'h3', ?, 0)",
		"INSERT INTO api_tokens (id, name, secret_hash, created_by, created_at) VALUES ('api-2', 'ci', 'h4', ?, 0)",
	} {
		args := []any{}
		if strings.Contains(q, "?") {
			args = append(args, u.ID)
		}
		if _, err := st.DB.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := auth.NewSessions(st, time.Now).Create(ctx, u.ID, "192.0.2.1", "ua"); err != nil {
		t.Fatal(err)
	}
	return dir
}

func count(t *testing.T, st *store.Store, query string) int {
	t.Helper()
	var n int
	if err := st.DB.QueryRowContext(context.Background(), query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func access(t *testing.T, st *store.Store) adminnet.Access {
	t.Helper()
	a, err := adminnet.LoadAccess(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestResetAdmin(t *testing.T) {
	ctx := context.Background()

	t.Run("full", func(t *testing.T) {
		dir := newLockedOutDB(t, true)
		var buf bytes.Buffer
		if err := resetAdmin(ctx, testEnv(dir, testMasterKey), nil, &buf); err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(`new password (\S+)\n`).FindStringSubmatch(buf.String())
		if m == nil || len(m[1]) != 20 {
			t.Fatalf("output %q", buf.String())
		}
		st := openTestStore(t, dir)
		defer st.Close()
		_, hash, err := auth.NewUsers(st).GetByUsername(ctx, "admin")
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := auth.VerifyPassword(ctx, m[1], hash); err != nil || !ok {
			t.Fatalf("printed password does not verify: %v %v", ok, err)
		}
		if n := count(t, st, "SELECT COUNT(*) FROM users WHERE totp_enabled = 0 AND totp_secret_enc IS NULL AND totp_last_step = 0"); n != 1 {
			t.Error("TOTP is still on")
		}
		if count(t, st, "SELECT COUNT(*) FROM sessions") != 0 || count(t, st, "SELECT COUNT(*) FROM passkeys") != 0 || count(t, st, "SELECT COUNT(*) FROM oidc_links") != 0 {
			t.Error("sessions, passkeys or OIDC links left")
		}
		if count(t, st, "SELECT COUNT(*) FROM api_tokens WHERE kind = 'oauth' AND revoked_at IS NULL") != 0 || count(t, st, "SELECT COUNT(*) FROM oauth_tokens") != 0 {
			t.Error("an OAuth grant or its tokens are left")
		}
		if count(t, st, "SELECT COUNT(*) FROM api_tokens WHERE kind = 'api' AND revoked_at IS NULL") != 2 {
			t.Error("an API token was revoked")
		}
		if a := access(t, st); a != adminnet.AccessNetwork {
			t.Errorf("access %q", a)
		}
		var kind, label, details string
		if err := st.DB.QueryRowContext(ctx, "SELECT actor_kind, actor_label, details_json FROM audit_log WHERE action = 'auth.admin_reset'").
			Scan(&kind, &label, &details); err != nil {
			t.Fatal(err)
		}
		if kind != "system" || label != "npme reset-admin" || strings.Contains(details, m[1]) {
			t.Errorf("audit entry %s %s %s", kind, label, details)
		}
	})

	t.Run("admin port only", func(t *testing.T) {
		dir := newLockedOutDB(t, false)
		var buf bytes.Buffer
		if err := resetAdmin(ctx, testEnv(dir, testMasterKey), []string{"--admin-port-only"}, &buf); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "new password") {
			t.Fatalf("output %q", buf.String())
		}
		st := openTestStore(t, dir)
		defer st.Close()
		if a := access(t, st); a != adminnet.AccessNetwork {
			t.Errorf("access %q", a)
		}
		if count(t, st, "SELECT COUNT(*) FROM users") != 0 {
			t.Error("a user was created")
		}
	})

	t.Run("revoke tokens", func(t *testing.T) {
		for _, portOnly := range []bool{false, true} {
			dir := newLockedOutDB(t, true)
			args := []string{"--revoke-tokens"}
			if portOnly {
				args = append(args, "--admin-port-only")
			}
			if err := resetAdmin(ctx, testEnv(dir, testMasterKey), args, &bytes.Buffer{}); err != nil {
				t.Fatal(err)
			}
			st := openTestStore(t, dir)
			if n := count(t, st, "SELECT COUNT(*) FROM api_tokens WHERE kind = 'api' AND revoked_at IS NULL"); n != 0 {
				t.Errorf("portOnly=%v: %d API tokens left", portOnly, n)
			}
			var details string
			if err := st.DB.QueryRowContext(ctx, "SELECT details_json FROM audit_log WHERE action = 'auth.admin_reset'").Scan(&details); err != nil || !strings.Contains(details, `"revoked_tokens":2`) {
				t.Errorf("portOnly=%v: audit %s %v", portOnly, details, err)
			}
			if portOnly && count(t, st, "SELECT COUNT(*) FROM sessions") != 1 {
				t.Error("admin port only ended the sessions")
			}
			st.Close()
		}
	})

	t.Run("wrong master key", func(t *testing.T) {
		dir := newLockedOutDB(t, true)
		var buf bytes.Buffer
		if err := resetAdmin(ctx, testEnv(dir, "another-fake-master-key-0123456789abcdef"), nil, &buf); err == nil {
			t.Fatal("no error")
		}
		st := openTestStore(t, dir)
		defer st.Close()
		if a := access(t, st); a != adminnet.AccessLoopback || buf.Len() != 0 ||
			count(t, st, "SELECT COUNT(*) FROM users WHERE totp_enabled = 1") != 1 || count(t, st, "SELECT COUNT(*) FROM sessions") != 1 {
			t.Errorf("something changed: access %q, output %q", a, buf.String())
		}
	})

	t.Run("unclaimed", func(t *testing.T) {
		dir := newLockedOutDB(t, false)
		err := resetAdmin(ctx, testEnv(dir, testMasterKey), nil, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "setup code") {
			t.Fatalf("err = %v", err)
		}
	})
}

// In apps mode the healthcheck runs as root without CAP_DAC_OVERRIDE: it must not read the _FILE secrets (0400, owned
// by npme), only NPME_ADMIN_LISTEN.
func TestHealthcheckURL(t *testing.T) {
	env := map[string]string{"NPME_ADMIN_LISTEN": ":9443", "NPME_DB_DSN_FILE": "/nonexistent/db_dsn", "NPME_MASTER_KEY_FILE": "/nonexistent/key"}
	u, err := healthcheckURL(func(k string) string { return env[k] })
	if err != nil || u != "https://127.0.0.1:9443/healthz" {
		t.Fatalf("got %q %v", u, err)
	}
	if u, err := healthcheckURL(func(string) string { return "" }); err != nil || u != "https://127.0.0.1:8081/healthz" {
		t.Fatalf("default: %q %v", u, err)
	}
}
