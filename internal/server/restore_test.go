package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/backup"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// The first nginx apply after a restore that nginx rejects is stored as a warning of the restore (Ruling I-1); a
// later successful apply does not clear it.
func TestRestoreNginxWarning(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.KVSet(ctx, backup.LastRestoreKey, `{"status":"ok","backup":"b.npmebak","at":"2026-12-01T00:00:00Z","nginx_pending":true}`); err != nil {
		t.Fatal(err)
	}
	read := func() backup.Result {
		t.Helper()
		v, _, err := st.KVGet(ctx, backup.LastRestoreKey)
		var r backup.Result
		if err == nil {
			err = json.Unmarshal([]byte(v), &r)
		}
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	w, d := nginxWarning(fmt.Errorf("apply: %w", &nginx.TestError{Output: `unknown directive "foo"`}))
	if err := backup.NoteNginxOutcome(ctx, st, w, d); err != nil {
		t.Fatal(err)
	}
	if r := read(); r.Status != "ok" || !r.NginxChecked || r.Warning != "nginx_config_invalid" || r.WarningDetail != `unknown directive "foo"` {
		t.Fatalf("after the failed apply: %+v", r)
	}
	if err := backup.NoteNginxOutcome(ctx, st, "", ""); err != nil {
		t.Fatal(err)
	}
	if r := read(); r.Warning != "nginx_config_invalid" {
		t.Fatalf("a later apply changed the result: %+v", r)
	}

	// a result stored before the nginx_pending marker (an older restore) never gets the outcome of this start
	if err := st.KVSet(ctx, backup.LastRestoreKey, `{"status":"ok","backup":"b.npmebak","at":"2026-12-01T00:00:00Z"}`); err != nil {
		t.Fatal(err)
	}
	if err := backup.NoteNginxOutcome(ctx, st, w, d); err != nil {
		t.Fatal(err)
	}
	if r := read(); r.NginxChecked || r.Warning != "" {
		t.Fatalf("an old result got the outcome: %+v", r)
	}
}

// prepareBackupDir sets 0700 only on a backup folder it creates and on .tmp; an existing folder keeps its mode.
func TestPrepareBackupDirMode(t *testing.T) {
	parent := t.TempDir()
	mode := func(p string) os.FileMode {
		t.Helper()
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode().Perm()
	}
	created := filepath.Join(parent, "new")
	if err := prepareBackupDir(&backup.Engine{Paths: backup.Paths{BackupDir: created}}); err != nil {
		t.Fatal(err)
	}
	if m, mt := mode(created), mode(filepath.Join(created, ".tmp")); m != 0o700 || mt != 0o700 {
		t.Errorf("created folder %o, .tmp %o; want 700", m, mt)
	}
	existing := filepath.Join(parent, "share")
	if err := os.Mkdir(existing, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(existing, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := prepareBackupDir(&backup.Engine{Paths: backup.Paths{BackupDir: existing}}); err != nil {
		t.Fatal(err)
	}
	if m, mt := mode(existing), mode(filepath.Join(existing, ".tmp")); m != 0o750 || mt != 0o700 {
		t.Errorf("existing folder %o (want 750), .tmp %o (want 700)", m, mt)
	}
}
