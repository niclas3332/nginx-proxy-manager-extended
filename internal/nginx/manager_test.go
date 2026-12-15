package nginx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeTester struct{ err error }

func (f *fakeTester) Test(ctx context.Context, confPath string) error {
	if _, err := os.Stat(confPath); err != nil {
		return err
	}
	return f.err
}

func renderFiles(conf, htpasswd string) func(string) (Files, error) {
	return func(genDir string) (Files, error) {
		f := Files{"nginx.conf": []byte(conf), "http/a.conf": []byte("server {\n}\n")}
		if htpasswd != "" {
			f["htpasswd/acl1"] = []byte(htpasswd)
		}
		return f, nil
	}
}

func genNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, "gens"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestPrepareFailureKeepsCurrent(t *testing.T) {
	dir := t.TempDir()
	ft := &fakeTester{}
	m := NewManager(dir, ft)
	g, err := m.Prepare(context.Background(), renderFiles("a\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Activate(g); err != nil {
		t.Fatal(err)
	}
	before, err := os.Readlink(filepath.Join(dir, "current"))
	if err != nil {
		t.Fatal(err)
	}

	ft.err = &TestError{Output: "boom"}
	_, err = m.Prepare(context.Background(), renderFiles("b\n", ""))
	var te *TestError
	if !errors.As(err, &te) || te.Output != "boom" {
		t.Fatalf("want *TestError, got %v", err)
	}
	if n := genNames(t, dir); len(n) != 1 {
		t.Fatalf("failed generation left behind: %v", n)
	}
	after, _ := os.Readlink(filepath.Join(dir, "current"))
	if after != before {
		t.Fatalf("current changed: %q -> %q", before, after)
	}
}

func TestActivateSwapsAndPrunes(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir, &fakeTester{})
	var last *Generation
	for i := 0; i < 5; i++ {
		g, err := m.Prepare(context.Background(), renderFiles(strings.Repeat("x", i+1)+"\n", ""))
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Activate(g); err != nil {
			t.Fatal(err)
		}
		last = g
	}
	got, err := filepath.EvalSymlinks(filepath.Join(dir, "current"))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(last.Dir)
	if got != want {
		t.Fatalf("current = %s, want %s", got, want)
	}
	if n := genNames(t, dir); len(n) != 3 {
		t.Fatalf("want 3 generations, got %v", n)
	}
	if m.CurrentConf() != filepath.Join(dir, "current", "nginx.conf") {
		t.Fatalf("CurrentConf = %s", m.CurrentConf())
	}
}

func TestDiffShowsChangedLinesOnly(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir, &fakeTester{})
	g1, err := m.Prepare(context.Background(), renderFiles("keep\nold\nkeep2\n", "user:$2y$secret1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(g1.Diff, "+old") || !strings.Contains(g1.Diff, "htpasswd/acl1: (added)") {
		t.Fatalf("first diff should add everything:\n%s", g1.Diff)
	}
	if err := m.Activate(g1); err != nil {
		t.Fatal(err)
	}
	g2, err := m.Prepare(context.Background(), renderFiles("keep\nnew\nkeep2\n", "user:$2y$secret2\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"-old", "+new", "--- a/nginx.conf", "+++ b/nginx.conf", "htpasswd/acl1: (changed)"} {
		if !strings.Contains(g2.Diff, s) {
			t.Errorf("diff misses %q:\n%s", s, g2.Diff)
		}
	}
	if strings.Contains(g2.Diff, "secret") || strings.Contains(g2.Diff, "http/a.conf") {
		t.Errorf("diff leaks hash or shows unchanged file:\n%s", g2.Diff)
	}
}

func TestActiveFiles(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir, &fakeTester{})
	if name, files, err := m.ActiveFiles(); err != nil || name != "" || len(files) != 0 || m.ActiveName() != "" {
		t.Fatalf("no generation: %q %v %v", name, files, err)
	}
	g, err := m.Prepare(context.Background(), func(genDir string) (Files, error) {
		return Files{
			"nginx.conf":  []byte("include " + genDir + "/http/*.conf;\n"),
			"http/a.conf": []byte("server {\n}\n"),
			"htpasswd/x":  []byte("alice:$2a$10$hash\n"),
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Activate(g); err != nil {
		t.Fatal(err)
	}
	name, files, err := m.ActiveFiles()
	if err != nil || name != filepath.Base(g.Dir) || m.ActiveName() != name {
		t.Fatalf("%q %v", name, err)
	}
	if _, ok := files["htpasswd/x"]; ok || len(files) != 2 {
		t.Fatalf("files %v", files)
	}
	if got := string(files["nginx.conf"]); got != "include <gen>/http/*.conf;\n" {
		t.Fatalf("nginx.conf %q", got)
	}
}
