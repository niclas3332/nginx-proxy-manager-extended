package lockfile

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
)

func invNpmLock(pkgs map[string]bool) string {
	var sb strings.Builder
	sb.WriteString(`{"lockfileVersion":3,"packages":{"":{"name":"x"}`)
	for k, dev := range pkgs {
		fmt.Fprintf(&sb, `,"node_modules/%s":{"version":"1.0.0","dev":%v}`, k, dev)
	}
	sb.WriteString("}}")
	return sb.String()
}

func write(t *testing.T, p, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func paths(files []File) []string {
	var out []string
	for _, f := range files {
		out = append(out, f.Path)
	}
	return out
}

func TestFindDir(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.lock")
	write(t, outside, "x")
	write(t, filepath.Join(root, "package-lock.json"), "{}")
	write(t, filepath.Join(root, ".npme/composer.lock"), "{}")
	if err := os.Symlink(outside, filepath.Join(root, "yarn.lock")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "real.txt"), "x")
	if err := os.Symlink("real.txt", filepath.Join(root, "bun.lock")); err != nil {
		t.Fatal(err)
	}
	files, infos, err := FindDir(root, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(paths(files), ","); got != "package-lock.json,.npme/composer.lock" {
		t.Fatalf("files = %s", got)
	}
	if len(infos) != 2 {
		t.Fatalf("infos = %+v", infos)
	}
	for _, i := range infos {
		if i.Error != "not a regular file" {
			t.Fatalf("info = %+v", i)
		}
	}

	if runtime.GOOS == "linux" {
		hl := t.TempDir()
		write(t, filepath.Join(hl, "package-lock.json"), "{}")
		if err := os.Link(filepath.Join(hl, "package-lock.json"), filepath.Join(hl, "keep")); err != nil {
			t.Fatal(err)
		}
		files, infos, _ = FindDir(hl, false)
		if len(files) != 0 || len(infos) != 1 || infos[0].Error != "has several hard links" {
			t.Fatalf("hardlink: %+v %+v", files, infos)
		}
	}

	big := t.TempDir()
	f, err := os.Create(filepath.Join(big, "pnpm-lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(33 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	files, infos, _ = FindDir(big, false)
	if len(files) != 0 || len(infos) != 1 || infos[0].Error != "lockfile is larger than 32 MiB" {
		t.Fatalf("big: %+v %+v", files, infos)
	}

	appRoot := t.TempDir()
	write(t, filepath.Join(appRoot, "node_modules/.package-lock.json"), "{}")
	files, _, _ = FindDir(appRoot, true)
	if got := paths(files); len(got) != 1 || got[0] != "node_modules/.package-lock.json" {
		t.Fatalf("app: %v", got)
	}
	files, _, _ = FindDir(appRoot, false)
	if len(files) != 0 {
		t.Fatalf("app=false read %v", paths(files))
	}
	write(t, filepath.Join(appRoot, "package-lock.json"), "{}")
	files, _, _ = FindDir(appRoot, true)
	if got := paths(files); len(got) != 1 || got[0] != "package-lock.json" {
		t.Fatalf("with root lock: %v", got)
	}
	link := filepath.Join(t.TempDir(), "app")
	if err := os.Symlink(appRoot, link); err != nil {
		t.Fatal(err)
	}
	files, infos, err = FindDir(link, true)
	if err != nil || len(files) != 0 || len(infos) != 1 || infos[0].Error == "" {
		t.Fatalf("symlinked root: %v %v %v", files, infos, err)
	}
	if _, _, err := FindDir(filepath.Join(appRoot, "missing"), false); err == nil {
		t.Fatal("missing root: want error")
	}
}

func TestFindFS(t *testing.T) {
	fsys := fstest.MapFS{
		"package-lock.json":     {Data: []byte("{}")},
		"apps/web/package.json": {Data: []byte("{}")},
	}
	files, infos, err := FindFS(fsys, "apps/web", "")
	if err != nil || len(infos) != 0 || len(files) != 1 || files[0].Path != "package-lock.json" {
		t.Fatalf("got %v %v %v", files, infos, err)
	}
	files, _, _ = FindFS(fsys, "x")
	if files == nil || len(files) != 0 {
		t.Fatalf("want empty non-nil, got %#v", files)
	}
	fsys["yarn.lock"] = &fstest.MapFile{Data: []byte("target"), Mode: fs.ModeSymlink}
	files, infos, _ = FindFS(fsys, "")
	if len(files) != 1 || len(infos) != 1 || infos[0].Path != "yarn.lock" || infos[0].Error != "not a regular file" {
		t.Fatalf("symlink: %v %v", files, infos)
	}
}

func TestBuildInventory(t *testing.T) {
	a := File{Path: "package-lock.json", Data: []byte(`{"lockfileVersion":3,"packages":{"":{},"node_modules/react":{"version":"18.2.0","dev":true}}}`)}
	b := File{Path: ".npme/package-lock.json", Data: []byte(`{"lockfileVersion":3,"packages":{"":{},"node_modules/react":{"version":"18.2.0"}}}`)}
	inv := BuildInventory([]File{a, b}, nil, false)
	if len(inv.Packages) != 1 || inv.Packages[0].Dev || fmt.Sprint(inv.Packages[0].Lockfiles) != "[0 1]" {
		t.Fatalf("%+v", inv.Packages)
	}
	inv = BuildInventory([]File{a}, nil, true)
	if !strings.Contains(inv.Lockfiles[0].Note, ".npme/") {
		t.Fatalf("note = %q", inv.Lockfiles[0].Note)
	}
	inv = BuildInventory([]File{b}, nil, true)
	if inv.Lockfiles[0].Note != "" {
		t.Fatalf("note = %q", inv.Lockfiles[0].Note)
	}

	bad := File{Path: "composer.lock", Data: []byte("{not json")}
	inv = BuildInventory([]File{bad, a}, nil, false)
	if inv.Lockfiles[0].Error == "" || inv.Lockfiles[1].Error != "" || len(inv.Packages) != 1 {
		t.Fatalf("%+v %+v", inv.Lockfiles, inv.Packages)
	}

	mk := func(prefix string, n int) File {
		m := map[string]bool{}
		for i := 0; i < n; i++ {
			m[fmt.Sprintf("%s%d", prefix, i)] = false
		}
		return File{Path: "package-lock.json", Data: []byte(invNpmLock(m))}
	}
	inv = BuildInventory([]File{mk("a", 25000), mk("b", 25001)}, nil, false)
	if !inv.Truncated || len(inv.Packages) != MaxPackages {
		t.Fatalf("truncated=%v n=%d", inv.Truncated, len(inv.Packages))
	}
}

func TestFindDirManifest(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, ".npme", "yarn.lock"), "# yarn lockfile v1\n")
	write(t, filepath.Join(root, ".npme", "package.json"), `{"name":"x"}`)
	files, _, err := FindDir(root, false)
	if err != nil || len(files) != 1 || string(files[0].Manifest) != `{"name":"x"}` {
		t.Fatalf("%v %+v", err, files)
	}
	write(t, filepath.Join(root, ".npme", "package.json"), strings.Repeat("x", 2<<20))
	files, _, _ = FindDir(root, false)
	if len(files) != 1 || files[0].Manifest != nil {
		t.Fatalf("2 MiB manifest read: %+v", files)
	}
}
