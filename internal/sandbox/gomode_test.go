package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// TestPackMode: pack writes files with normalized modes, keeps relative links, turns an absolute link inside the
// folder into a relative one, skips a link out of it (named on stderr), and its tar extracts with the git build
// limits without stripping a single top folder.
func TestPackMode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "src")
	for _, d := range []string{"bin", "public", "storage/app/public"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, mode := range map[string]os.FileMode{"a.txt": 0o644, "bin/x": 0o755, "storage/app/public/p.txt": 0o600} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), mode); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		"l": "a.txt", "public/storage": filepath.Join(dir, "storage/app/public"), "bad": "/etc/passwd",
	} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}

	var out, notes bytes.Buffer
	if err := RunGoMode(context.Background(), Spec{Mode: ModePack, Dir: dir, Target: dir}, nil, &out, &notes); err != nil {
		t.Fatal(err)
	}
	got := map[string]*tar.Header{}
	tr := tar.NewReader(bytes.NewReader(out.Bytes()))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got[h.Name] = h
	}
	for name, want := range map[string]int64{"a.txt": 0o644, "bin/x": 0o755, "storage/app/public/p.txt": 0o644} {
		if h := got[name]; h == nil || h.Typeflag != tar.TypeReg || h.Mode != want {
			t.Errorf("%s: %+v, want a file with mode %o", name, h, want)
		}
	}
	for name, want := range map[string]string{"l": "a.txt", "public/storage": "../storage/app/public"} {
		if h := got[name]; h == nil || h.Typeflag != tar.TypeSymlink || h.Linkname != want {
			t.Errorf("%s: %+v, want a symlink to %s", name, h, want)
		}
	}
	if got["bad"] != nil || !strings.Contains(notes.String(), `"bad"`) {
		t.Errorf("link to /etc/passwd: packed %v, notes %q", got["bad"] != nil, notes.String())
	}

	// A symlink between Dir and Target (an output folder the build replaced) cannot lead out of Dir.
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "dist")); err != nil {
		t.Fatal(err)
	}
	if err := RunGoMode(context.Background(), Spec{Mode: ModePack, Dir: dir, Target: filepath.Join(dir, "dist")}, nil, io.Discard, io.Discard); err == nil {
		t.Error("packed a folder outside Dir through a symlink")
	}
	if err := os.Remove(filepath.Join(dir, "dist")); err != nil {
		t.Fatal(err)
	}

	// The tar extracts with the limits of git builds; a tree whose only top folder is public/ keeps it (NoStrip).
	lim := sites.AppLimits
	lim.NoStrip = true
	extract := func(tarData []byte) string {
		t.Helper()
		f, err := os.Create(filepath.Join(t.TempDir(), "pack.tar"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.Write(tarData); err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(t.TempDir(), "app")
		if _, err := sites.Extract(context.Background(), f, int64(len(tarData)), dst, lim, time.Now()); err != nil {
			t.Fatal(err)
		}
		return dst
	}
	dst := extract(out.Bytes())
	if l, err := os.Readlink(filepath.Join(dst, "public/storage")); err != nil || l != "../storage/app/public" {
		t.Errorf("extracted public/storage: %q %v", l, err)
	}
	only := filepath.Join(t.TempDir(), "out")
	if err := os.MkdirAll(filepath.Join(only, "public"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(only, "public/index.html"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := RunGoMode(context.Background(), Spec{Mode: ModePack, Dir: only, Target: only}, nil, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(extract(out.Bytes()), "public/index.html")); err != nil {
		t.Errorf("single top folder public/ was not kept: %v", err)
	}
}

// TestDUUnreadable: a folder the build made unreadable is counted, not taken as empty (A-I4); before, chmod 000 hid
// any amount of data from the disk watchdog and the cache cap.
func TestDUUnreadable(t *testing.T) {
	dir := t.TempDir()
	hidden := filepath.Join(dir, "x", "y")
	if err := os.MkdirAll(hidden, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hidden, "big"), make([]byte, 1<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "x"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(filepath.Join(dir, "x"), 0o755) })
	var out bytes.Buffer
	if err := RunGoMode(context.Background(), Spec{Mode: ModeDU, Target: dir}, nil, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"bytes":1048576`) {
		t.Errorf("du: %s", out.String())
	}
}
