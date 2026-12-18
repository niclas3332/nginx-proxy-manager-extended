package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	engKey  = "npme-test-master-key-0123456789abcdef"
	engSite = "0190a000-0000-7000-8000-0000000000a1"
	engVer  = "0190a000-0000-7000-8000-0000000000b1"
	engOrph = "0190a000-0000-7000-8000-0000000000d1"
	secret  = "fake-secret-value-123"
)

func newEngine(t *testing.T) (*Engine, *time.Time) {
	t.Helper()
	ctx := context.Background()
	data := t.TempDir()
	dsn := "file:" + filepath.Join(data, "config.db")
	st, err := store.Open(ctx, config.DriverSQLite, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	k, _ := secretbox.KeyFromSecret(engKey)
	box, _ := secretbox.New(k)
	sealed, err := box.Seal([]byte(secret), "notify_channel:c1")
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, st, `INSERT INTO notify_channels (id, name, type, enabled, config_json, secrets_sealed, last_success_at, last_error, last_error_at, created_at, updated_at) VALUES ('c1', 'chat', 'webhook', 1, '{}', ?, 0, '', 0, 1, 1)`, sealed)
	mustExec(t, st, `INSERT INTO users (id, username, password_hash, totp_secret_enc, totp_enabled, totp_last_step, created_at, updated_at) VALUES ('u1', 'admin', 'hash', NULL, 0, 0, 1, 1)`)
	mustExec(t, st, `INSERT INTO sessions (id, token_hash, user_id, ip, user_agent, created_at, last_seen_at, expires_at) VALUES ('s1', 'th', 'u1', '192.0.2.1', 'ua', 1, 1, 2)`)
	mustExec(t, st, `INSERT INTO sites (id, name, keep_versions, active_version_id, previous_version_id, next_number, created_at, updated_at) VALUES (?, 'blog', 10, ?, '', 2, 1, 1)`, engSite, engVer)
	sd := filepath.Join(data, "sites", engSite)
	for p, body := range map[string]string{
		"versions/" + engVer + "/index.html": "<h1>site</h1>",
		".tmp/junk":                          "junk",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(sd, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sd, p), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("versions/"+engVer, filepath.Join(sd, "current")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(data, "sites", engOrph), 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	e := &Engine{Paths: Paths{DataDir: data, BackupDir: filepath.Join(data, "backups")},
		DB: DBConfig{Driver: config.DriverSQLite, DSN: dsn}, MasterKey: engKey}
	e.Now = func() time.Time { return now }
	return e, &now
}

func TestCreateBackup(t *testing.T) {
	ctx := context.Background()
	e, now := newEngine(t)

	// leftovers of a crashed run hold plaintext and are removed
	if err := os.MkdirAll(e.tmpDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"stream-123", "npme-x.npmebak.part"} {
		if err := os.WriteFile(filepath.Join(e.tmpDir(), n), []byte("plain"), 0o600); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-7 * time.Hour) // P17a: CleanTmp removes only leftovers older than 6 h
		if err := os.Chtimes(filepath.Join(e.tmpDir(), n), old, old); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.CleanTmp(); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(e.tmpDir()); len(ents) != 0 {
		t.Fatalf("leftovers: %v", ents)
	}

	info, err := e.Create(ctx, CreateOptions{Kind: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := e.Path(info.Name)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 || fi.Size() != info.SizeBytes {
		t.Fatalf("file: %v %d", fi.Mode(), info.SizeBytes)
	}
	got, err := e.Get(info.Name)
	if err != nil || !got.Valid || got.SHA256 != info.SHA256 || got.Sites.Sites != 1 {
		t.Fatalf("get: %+v %v", got, err)
	}
	raw, _ := os.ReadFile(p)
	side, _ := os.ReadFile(e.sidecarPath(info.Name))
	for _, b := range [][]byte{raw, side} {
		if strings.Contains(string(b), secret) || strings.Contains(string(b), "v1.") {
			t.Fatal("secret in backup or sidecar")
		}
	}

	f, _ := os.Open(p)
	defer f.Close()
	dst := t.TempDir()
	m, err := Extract(f, engKey, dst, bigFree)
	if err != nil {
		t.Fatal(err)
	}
	if m.Tables["config/notify_channels"] != 1 {
		t.Fatalf("tables: %v", m.Tables)
	}
	if _, ok := m.Tables["config/sessions"]; ok {
		t.Fatal("sessions dumped")
	}
	if _, err := os.Stat(filepath.Join(dst, "config", "sessions.jsonl")); err == nil {
		t.Fatal("sessions.jsonl exists")
	}
	site := filepath.Join(dst, "files", "sites", engSite)
	if tgt, err := os.Readlink(filepath.Join(site, "current")); err != nil || tgt != "versions/"+engVer {
		t.Fatalf("current: %q %v", tgt, err)
	}
	if _, err := os.Stat(filepath.Join(site, ".tmp")); err == nil {
		t.Fatal(".tmp archived")
	}
	if _, err := os.Stat(filepath.Join(dst, "files", "sites", engOrph)); err == nil {
		t.Fatal("site without a row archived")
	}

	// retention: only the oldest scheduled backup goes
	for i := 0; i < 3; i++ {
		*now = now.Add(time.Hour)
		if _, err := e.Create(ctx, CreateOptions{Kind: "scheduled"}); err != nil {
			t.Fatal(err)
		}
	}
	*now = now.Add(time.Hour)
	if _, err := e.Create(ctx, CreateOptions{Kind: "manual"}); err != nil {
		t.Fatal(err)
	}
	gone, err := e.Prune(2, "")
	if err != nil || len(gone) != 1 || !strings.Contains(gone[0], "T040000Z-scheduled") {
		t.Fatalf("prune: %v %v", gone, err)
	}
	if all, _ := e.List(); len(all) != 4 || all[0].Kind != "manual" {
		t.Fatalf("list: %+v", all)
	}

	// adopt installs an uploaded file with a free name
	up := filepath.Join(e.tmpDir(), "upload.part")
	if err := os.WriteFile(up, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	ad, err := e.Adopt(up, m)
	if err != nil || ad.Kind != "uploaded" || !ad.Valid {
		t.Fatalf("adopt: %+v %v", ad, err)
	}

	// same second: the second name gets a suffix, nothing is replaced, the newer one sorts first
	c1, err := e.Create(ctx, CreateOptions{Kind: "scheduled"})
	if err != nil {
		t.Fatal(err)
	}
	c2, err := e.Create(ctx, CreateOptions{Kind: "scheduled"})
	if err != nil || c2.Name == c1.Name || !strings.HasSuffix(c2.Name, "-2.npmebak") {
		t.Fatalf("same second: %v %v", c2.Name, err)
	}
	if all, _ := e.List(); all[0].Name != c2.Name {
		t.Fatalf("order: %v", all[0].Name)
	}
	// keep < 1 keeps one scheduled backup
	if _, err := e.Prune(0, ""); err != nil {
		t.Fatal(err)
	}
	if all, _ := e.List(); len(all) != 4 || all[0].Name != c2.Name && all[1].Name != c2.Name {
		t.Fatalf("prune(0): %+v", all)
	}

	// storage full leaves nothing behind
	e.Free = func(string) (int64, error) { return 1 << 20, nil }
	if _, err := e.Create(ctx, CreateOptions{Kind: "manual"}); !errors.Is(err, ErrStorageFull) {
		t.Fatalf("err = %v", err)
	}
	if ents, _ := os.ReadDir(e.tmpDir()); len(ents) != 0 {
		t.Fatalf("part left: %v", ents)
	}

	if _, err := e.Path("../x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

// TestBackupSymlinkParity: the writer refuses the links the reader refuses (a link to the site folder, a chain that
// leaves the site) and fails the backup; an allowed inner link restores.
func TestBackupSymlinkParity(t *testing.T) {
	ctx := context.Background()
	ver := func(e *Engine) string { return filepath.Join(e.Paths.DataDir, "sites", engSite, "versions", engVer) }
	for name, links := range map[string][][2]string{
		"link to the site folder": {{"x/l", ".."}},
		"chain":                   {{"p/q/r/b", "../.."}, {"p/q/r/a", "b/../../x"}},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := newEngine(t)
			site := filepath.Join(e.Paths.DataDir, "sites", engSite)
			for _, l := range links {
				if err := os.MkdirAll(filepath.Join(site, filepath.Dir(l[0])), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(l[1], filepath.Join(site, l[0])); err != nil {
					t.Fatal(err)
				}
			}
			_, err := e.Create(ctx, CreateOptions{Kind: "manual"})
			if err == nil || err.Error() != "site "+engSite+": link leaves the site" {
				t.Fatalf("err = %v", err)
			}
		})
	}
	t.Run("inner link", func(t *testing.T) {
		e, _ := newEngine(t)
		if err := os.Symlink("index.html", filepath.Join(ver(e), "home.html")); err != nil {
			t.Fatal(err)
		}
		info, err := e.Create(ctx, CreateOptions{Kind: "manual"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.Prepare(ctx, info.Name); err != nil {
			t.Fatal(err)
		}
	})
}

// TestPruneKeepsNewest: after the clock jumped back the backup just written has the oldest name; Prune keeps it.
func TestPruneKeepsNewest(t *testing.T) {
	ctx := context.Background()
	e, now := newEngine(t)
	start := *now
	for i := 1; i <= 2; i++ {
		*now = start.Add(time.Duration(i) * time.Hour)
		if _, err := e.Create(ctx, CreateOptions{Kind: "scheduled"}); err != nil {
			t.Fatal(err)
		}
	}
	*now = start
	written, err := e.Create(ctx, CreateOptions{Kind: "scheduled"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Prune(1, written.Name); err != nil {
		t.Fatal(err)
	}
	if all, _ := e.List(); len(all) != 1 || all[0].Name != written.Name {
		t.Fatalf("left: %+v", all)
	}
}

// TestCleanTmpKeepsFreshPart: a .part of a running `npme backup` survives the start of serve.
func TestCleanTmpKeepsFreshPart(t *testing.T) {
	e, _ := newEngine(t)
	if err := os.MkdirAll(e.tmpDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	fresh, stale := filepath.Join(e.tmpDir(), "a.npmebak.part"), filepath.Join(e.tmpDir(), "b.npmebak.part")
	for _, p := range []string{fresh, stale} {
		if err := os.WriteFile(p, []byte("plain"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-7 * time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	if err := e.CleanTmp(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("fresh part removed: %v", err)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale part kept: %v", err)
	}
}

// TestStartNameMatchesFile: the name Start returns is the file's name although Create runs a second later.
func TestStartNameMatchesFile(t *testing.T) {
	ctx := context.Background()
	e, now := newEngine(t)
	st, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(e.Paths.DataDir, "svc.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var mu sync.Mutex
	clock := func() time.Time { // every reading is one second later
		mu.Lock()
		defer mu.Unlock()
		*now = now.Add(time.Second)
		return *now
	}
	e.Now = clock
	s := NewService(Options{Engine: e, Store: st, Events: &fakePub{}, Now: clock})
	info, err := s.Start(ctx, Actor{IP: "192.0.2.1"}, CreateOptions{Kind: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	waitIdle(t, s)
	if _, err := e.Get(info.Name); err != nil {
		t.Fatalf("returned name %s: %v", info.Name, err)
	}
}
