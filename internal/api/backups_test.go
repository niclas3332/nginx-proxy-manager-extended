package api

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

func TestBackupEndpoints(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	csrf := map[string]string{"X-NPME-Request": "1"}
	bearer := func(s authz.Scope) map[string]string {
		return map[string]string{"Authorization": "Bearer " + f.token(t, s)}
	}
	export, secrets, writer := bearer(authz.ScopeConfigExport), bearer(authz.ScopeConfigExportSecrets), bearer(authz.ScopeSettingsWrite)
	poll := func(what string, ok func() bool) {
		t.Helper()
		for i := 0; i < 600; i++ {
			if ok() {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("%s: not reached", what)
	}

	// Create with config:export, poll until the entry is valid.
	rec := f.do("POST", "/api/v1/backups?dry_run=true", `{"include_analytics":false}`, export, "")
	if rec.Code != 200 || decode(t, rec)["dry_run"] != true {
		t.Fatalf("dry run: %d %s", rec.Code, rec.Body)
	}
	wantProblem(t, "analytics off", f.do("POST", "/api/v1/backups", `{"include_analytics":true}`, export, ""), 503, "analytics_unavailable")
	rec = f.do("POST", "/api/v1/backups", `{"include_analytics":false}`, export, "")
	m := decode(t, rec)
	name, _ := m["name"].(string)
	if rec.Code != 202 || m["status"] != "running" || name == "" {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	poll("valid entry", func() bool {
		list, _ := decode(t, f.do("GET", "/api/v1/backups", "", export, ""))["backups"].([]any)
		return len(list) == 1 && list[0].(map[string]any)["valid"] == true
	})
	if rec := f.do("GET", "/api/v1/backups/"+name, "", export, ""); rec.Code != 200 || decode(t, rec)["kind"] != "manual" {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	wantProblem(t, "unknown", f.do("GET", "/api/v1/backups/npme-20200101T000000Z-manual.npmebak", "", export, ""), 404, "backup_not_found")

	// Download needs config:export-secrets; delete needs settings:write.
	wantProblem(t, "download", f.do("GET", "/api/v1/backups/"+name+"/download", "", export, ""), 403, "missing_scope")
	rec = f.do("GET", "/api/v1/backups/"+name+"/download", "", secrets, "")
	if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "age-encryption.org/v1") ||
		rec.Header().Get("Content-Disposition") != `attachment; filename="`+name+`"` || rec.Header().Get("X-Accel-Buffering") != "no" {
		t.Fatalf("download: %d %.300s", rec.Code, rec.Body.String())
	}
	wantProblem(t, "delete", f.do("DELETE", "/api/v1/backups/"+name, "", export, ""), 403, "missing_scope")

	// Upload: random bytes are not a backup; the length is required.
	junk := make([]byte, 1024)
	_, _ = rand.Read(junk)
	wantProblem(t, "upload junk", sendRaw(f.handler, "POST", BackupUploadPath, junk, writer, ""), 422, "backup_invalid")
	wantProblem(t, "upload empty", sendRaw(f.handler, "POST", BackupUploadPath, nil, writer, ""), 422, "invalid_input")

	// Settings: a dry run changes nothing, keep 0 is refused.
	rec = f.do("PUT", "/api/v1/settings/backups?dry_run=true",
		`{"settings":{"schedule":"weekly","time":"04:00","weekday":2,"keep":3,"include_analytics":false}}`, writer, "")
	if rec.Code != 200 || decode(t, rec)["settings"].(map[string]any)["keep"] != 3.0 || decode(t, rec)["dry_run"] != true {
		t.Fatalf("dry run settings: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("GET", "/api/v1/settings/backups", "", export, ""); rec.Code != 200 || decode(t, rec)["settings"].(map[string]any)["keep"] != 7.0 {
		t.Fatalf("settings after dry run: %d %s", rec.Code, rec.Body)
	}
	wantProblem(t, "keep 0", f.do("PUT", "/api/v1/settings/backups",
		`{"settings":{"schedule":"daily","time":"03:30","weekday":0,"keep":0,"include_analytics":false}}`, writer, ""), 422, "invalid_input")

	// Restore is for sessions only.
	wantProblem(t, "token prepare", f.do("POST", "/api/v1/backups/"+name+"/restore-preparation", "", writer, ""), 403, "session_required")
	wantProblem(t, "not prepared", f.do("POST", "/api/v1/backups/restore/confirm", `{"name":"`+name+`","include_analytics":false}`, csrf, cookie), 409, "restore_not_prepared")
	if rec := f.do("POST", "/api/v1/backups/"+name+"/restore-preparation", "", csrf, cookie); rec.Code != 202 {
		t.Fatalf("prepare: %d %s", rec.Code, rec.Body)
	}
	poll("ready", func() bool {
		m := decode(t, f.do("GET", "/api/v1/backups/restore", "", nil, cookie))
		if m["state"] == "failed" {
			t.Fatalf("prepare failed: %v", m)
		}
		return m["state"] == "ready"
	})
	rec = f.do("POST", "/api/v1/backups/restore/confirm?dry_run=true", `{"name":"`+name+`","include_analytics":false}`, csrf, cookie)
	if rec.Code != 200 || decode(t, rec)["summary"].(map[string]any)["backup"] != name {
		t.Fatalf("dry run confirm: %d %s", rec.Code, rec.Body)
	}
	time.Sleep(1200 * time.Millisecond) // longer than the service's restart delay
	if f.restarts.Load() != 0 {
		t.Fatal("a dry run restarted")
	}
	rec = f.do("POST", "/api/v1/backups/restore/confirm", `{"name":"`+name+`","include_analytics":false}`, csrf, cookie)
	if rec.Code != 202 || decode(t, rec)["state"] != "restarting" {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body)
	}
	poll("restarting", func() bool {
		return decode(t, f.do("GET", "/api/v1/backups/restore", "", nil, cookie))["state"] == "restarting"
	})
	poll("restart call", func() bool { return f.restarts.Load() == 1 })
	if _, err := os.Stat(filepath.Join(filepath.Dir(f.backupDir), "restore", "pending.json")); err != nil {
		t.Fatalf("pending.json: %v", err)
	}
}
