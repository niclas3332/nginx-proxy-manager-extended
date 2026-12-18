package backup

import (
	"archive/tar"
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	engApp    = "0190a000-0000-7000-8000-0000000000e1"
	engAppVer = "0190a000-0000-7000-8000-0000000000e2"
)

// dirPacker is AppFiles in process: a tar of target with names relative to it (no uid switch).
type dirPacker struct{ calls []string }

func (p *dirPacker) Pack(_ context.Context, _ string, _ int, _, target string, w, _ io.Writer) error {
	p.calls = append(p.calls, target)
	tw := tar.NewWriter(w)
	err := filepath.WalkDir(target, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == target {
			return err
		}
		rel, _ := filepath.Rel(target, path)
		fi, err := d.Info()
		if err != nil {
			return err
		}
		h, err := tar.FileInfoHeader(fi, "")
		if err != nil {
			return err
		}
		h.Name = filepath.ToSlash(rel)
		if d.IsDir() {
			h.Name += "/"
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if d.Type().IsRegular() {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = io.Copy(tw, f)
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	return tw.Close()
}

func tarNames(t *testing.T, p string) map[string]int64 {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]int64{}
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out[h.Name] = h.Mode
	}
}

// TestAppFilesRoundTrip: a backup with app files has the data folder and the active version; Prepare spools them into
// one tar per folder in the stage, and the apply hands them over in <data>/restore/apps-pending.
func TestAppFilesRoundTrip(t *testing.T) {
	ctx := context.Background()
	e, now := newEngine(t)
	st, err := store.Open(ctx, config.DriverSQLite, e.DB.DSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	mustExec(t, st, `INSERT INTO apps (id, name, uid, runtime_kind, runtime_version, config_json, env_sealed, port, desired_state, stop_reason, active_version_id, previous_version_id, next_number, disk_bytes, created_at, updated_at) VALUES (?, 'api', 200001, 'node', '22.12.0', '{}', '', 20000, 'running', '', ?, '', 2, 0, 1, 1)`, engApp, engAppVer)
	mustExec(t, st, `INSERT INTO app_versions (id, app_id, number, source, source_ref, label, status, stage, error, files, size_bytes, archive_sha256, build_started_at, build_finished_at, created_by, created_at, activated_at) VALUES (?, ?, 1, 'upload', '', '', 'ready', 'done', '', 1, 10, '', 0, 0, 'admin', 1, 1)`, engAppVer, engApp)
	appDir := filepath.Join(e.Paths.DataDir, "apps", engApp)
	for p, mode := range map[string]os.FileMode{
		"data/db/app.sqlite":                       0o600,
		"versions/" + engAppVer + "/app/server.js": 0o755,
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(appDir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(appDir, p), []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
	}

	// apps mode off: no app files, a note
	info, err := e.Create(ctx, CreateOptions{Kind: "manual", IncludeApps: true})
	if err != nil {
		t.Fatal(err)
	}
	if info.IncludesApps || len(info.Notes) == 0 || !strings.Contains(info.Notes[len(info.Notes)-1], "apps mode is off") {
		t.Fatalf("apps off: %+v", info)
	}

	p := &dirPacker{}
	e.Apps = p
	*now = now.Add(time.Second)
	info, err = e.Create(ctx, CreateOptions{Kind: "manual", IncludeApps: true})
	if err != nil {
		t.Fatal(err)
	}
	if !info.IncludesApps || info.Apps.Apps != 1 || info.Apps.Versions != 1 || info.Apps.Data != 1 || info.Apps.Files != 2 {
		t.Fatalf("apps: %+v (packed %v)", info.Apps, p.calls)
	}

	stage, err := e.Prepare(ctx, info.Name)
	if err != nil {
		t.Fatal(err)
	}
	data := tarNames(t, filepath.Join(stage.Dir, "apps", engApp, "data.tar"))
	if _, ok := data["db/app.sqlite"]; !ok {
		t.Fatalf("data tar: %v", data)
	}
	ver := tarNames(t, filepath.Join(stage.Dir, "apps", engApp, "versions", engAppVer+".tar"))
	if ver["server.js"] != 0o755 {
		t.Fatalf("version tar: %v", ver)
	}
	if stage.Summary.Apps.Apps != 1 {
		t.Fatalf("summary: %+v", stage.Summary.Apps)
	}

	if err := e.moveAppFiles(stage.Dir); err != nil {
		t.Fatal(err)
	}
	if !e.hasPendingVersion(engApp, engAppVer) {
		t.Fatal("version not handed over")
	}
	if err := e.unmoveAppFiles(stage.Dir); err != nil {
		t.Fatal(err)
	}
	if e.hasPendingVersion(engApp, engAppVer) || !stageHasAppFiles(stage.Dir) {
		t.Fatal("unmove")
	}
}

// TestAppEntryNames: the reader accepts only the app layout of a backup.
func TestAppEntryNames(t *testing.T) {
	ok := []string{"files/apps", "files/apps/" + engApp, "files/apps/" + engApp + "/data", "files/apps/" + engApp + "/data/x/y",
		"files/apps/" + engApp + "/versions", "files/apps/" + engApp + "/versions/" + engAppVer,
		"files/apps/" + engApp + "/versions/" + engAppVer + "/app", "files/apps/" + engApp + "/versions/" + engAppVer + "/app/a.js"}
	for _, n := range ok {
		parts := strings.Split(n, "/")
		if _, good := appBase(parts); !good {
			t.Errorf("refused %s", n)
		}
	}
	bad := []string{"files/apps/x/data", "files/apps/" + engApp + "/logs/a", "files/apps/" + engApp + "/versions/" + engAppVer + "/home/a",
		"files/apps/" + engApp + "/versions/nope/app"}
	for _, n := range bad {
		if _, good := appBase(strings.Split(n, "/")); good {
			t.Errorf("accepted %s", n)
		}
	}
	if k, rel := spoolOf("files/apps/" + engApp + "/versions/" + engAppVer + "/app/lib/a.js"); k != "apps/"+engApp+"/versions/"+engAppVer+".tar" || rel != "lib/a.js" {
		t.Fatalf("spool: %s %s", k, rel)
	}
	for _, n := range []string{"files/apps", "files/apps/" + engApp, "files/apps/" + engApp + "/versions/" + engAppVer} {
		if k, _ := spoolOf(n); k != "" {
			t.Fatalf("%s has the spool %s", n, k)
		}
	}
}
