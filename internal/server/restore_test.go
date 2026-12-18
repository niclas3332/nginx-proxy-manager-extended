package server

import (
	"context"
	"encoding/json"
	"fmt"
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
