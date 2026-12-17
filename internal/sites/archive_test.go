package sites

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// zent is one zip entry. raw, when set, is written with CreateRaw (body = the raw data).
type zent struct {
	name string
	body string
	mode os.FileMode
	raw  *zip.FileHeader
}

func zipOf(t *testing.T, ents ...zent) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range ents {
		var w io.Writer
		var err error
		if e.raw != nil {
			e.raw.Name = e.name
			w, err = zw.CreateRaw(e.raw)
		} else {
			h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
			if e.mode != 0 {
				h.SetMode(e.mode)
			}
			w, err = zw.CreateHeader(h)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type tent struct {
	hdr  tar.Header
	body string
}

func tfile(name, body string) tent {
	return tent{tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(body))}, body}
}

func tdir(name string) tent {
	return tent{tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: 0o700}, ""}
}

func tarOf(t *testing.T, gz bool, ents ...tent) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w io.Writer = &buf
	var zw *gzip.Writer
	if gz {
		zw = gzip.NewWriter(&buf)
		w = zw
	}
	tw := tar.NewWriter(w)
	for _, e := range ents {
		h := e.hdr
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if zw != nil {
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

// bombHeader declares a 10-byte deflated entry whose data inflates to n zero bytes.
func bombEntry(t *testing.T, n int) zent {
	t.Helper()
	var c bytes.Buffer
	fw, _ := flate.NewWriter(&c, flate.BestCompression)
	if _, err := fw.Write(make([]byte, n)); err != nil {
		t.Fatal(err)
	}
	fw.Close()
	h := &zip.FileHeader{Method: zip.Deflate, UncompressedSize64: 10, CompressedSize64: uint64(c.Len())}
	return zent{name: "big.bin", body: c.String(), raw: h}
}

func TestExtract(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	idx := zent{name: "index.html", body: "<h1>hi</h1>"}
	symlink := tent{tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc"}, ""}
	small := Limits{MaxFiles: 5, MaxBytes: 1 << 20}

	cases := []struct {
		name   string
		data   []byte
		lim    Limits
		want   map[string]string // ok: file path → content
		reason string            // rejected: substring of ArchiveError.Reason
	}{
		{name: "zip ok", data: zipOf(t, idx, zent{name: "assets/app-BXk2a9Zq.js", body: "js"}),
			want: map[string]string{"index.html": "<h1>hi</h1>", "assets/app-BXk2a9Zq.js": "js"}},
		{name: "tar.gz of dot", data: tarOf(t, true, tdir("./"), tfile("./index.html", "x"), tdir("./css/"), tfile("./css/a.css", "c")),
			want: map[string]string{"index.html": "x", "css/a.css": "c"}},
		{name: "plain tar", data: tarOf(t, false, tfile("index.html", "x")), want: map[string]string{"index.html": "x"}},
		{name: "top dir stripped", data: zipOf(t, zent{name: "dist/"}, zent{name: "dist/index.html", body: "i"}, zent{name: "dist/a.css", body: "a"}),
			want: map[string]string{"index.html": "i", "a.css": "a"}},
		{name: "mac files skipped", data: zipOf(t, idx, zent{name: "__MACOSX/._index.html", body: "m"}, zent{name: ".DS_Store", body: "d"},
			zent{name: "assets/.DS_Store", body: "d"}, zent{name: ".well-known/security.txt", body: "s"}),
			want: map[string]string{"index.html": "<h1>hi</h1>", ".well-known/security.txt": "s"}},
		{name: "apple double skipped", data: tarOf(t, true, tfile("._dist", "m"), tdir("dist/"), tfile("dist/index.html", "i"), tfile("dist/._index.html", "m")),
			want: map[string]string{"index.html": "i"}},

		{name: "dot dot", data: zipOf(t, idx, zent{name: "../evil", body: "x"}), reason: `"../evil"`},
		{name: "absolute", data: zipOf(t, idx, zent{name: "/abs", body: "x"}), reason: `"/abs"`},
		{name: "dot dot inside", data: zipOf(t, idx, zent{name: "a/../../x", body: "x"}), reason: `"a/../../x"`},
		{name: "backslash", data: zipOf(t, idx, zent{name: `a\b.txt`, body: "x"}), reason: "re-create the zip"},
		{name: "nul", data: zipOf(t, idx, zent{name: "a\x00b", body: "x"}), reason: "control character"},
		{name: "invalid utf-8", data: zipOf(t, idx, zent{name: "a\xffb", body: "x"}), reason: "UTF-8"},
		{name: "long segment", data: zipOf(t, idx, zent{name: strings.Repeat("a", 300), body: "x"}), reason: "255 bytes"},
		{name: "too deep", data: zipOf(t, idx, zent{name: strings.Repeat("d/", 32) + "f", body: "x"}), reason: "32 levels"},
		{name: "duplicate", data: zipOf(t, idx, idx), reason: `duplicate entry "index.html"`},
		{name: "file then dir", data: zipOf(t, idx, zent{name: "a", body: "1"}, zent{name: "a/b", body: "2"}), reason: `"a/b"`},
		{name: "tar symlink", data: tarOf(t, true, tfile("index.html", "x"), symlink, tfile("link/passwd", "p")), reason: `"link"`},
		{name: "tar hard link", data: tarOf(t, true, tfile("index.html", "x"), tent{tar.Header{Name: "h", Typeflag: tar.TypeLink, Linkname: "index.html"}, ""}), reason: `"h"`},
		{name: "tar char device", data: tarOf(t, true, tfile("index.html", "x"), tent{tar.Header{Name: "null", Typeflag: tar.TypeChar}, ""}), reason: `"null"`},
		{name: "tar fifo", data: tarOf(t, true, tfile("index.html", "x"), tent{tar.Header{Name: "pipe", Typeflag: tar.TypeFifo}, ""}), reason: `"pipe"`},
		{name: "zip symlink", data: zipOf(t, idx, zent{name: "l", body: "/etc", mode: os.ModeSymlink | 0o777}), reason: `"l"`},
		{name: "encrypted", data: zipOf(t, idx, zent{name: "e", body: "x", raw: &zip.FileHeader{Method: zip.Store, Flags: 0x1, CompressedSize64: 1, UncompressedSize64: 1}}), reason: "encrypted"},
		{name: "method 99", data: zipOf(t, idx, zent{name: "m", body: "x", raw: &zip.FileHeader{Method: 99, CompressedSize64: 1, UncompressedSize64: 1}}), reason: "compression method 99"},
		{name: "no index", data: zipOf(t, zent{name: "a.html", body: "a"}), reason: "index.html is missing"},
		{name: "two top dirs", data: zipOf(t, zent{name: "a/index.html", body: "a"}, zent{name: "b/index.html", body: "b"}), reason: "index.html is missing"},
		{name: "empty zip", data: zipOf(t), reason: "empty archive"},
		{name: "plain text", data: []byte("hello, this is not an archive\n"), reason: "not a zip or tar"},

		{name: "zip bomb", data: zipOf(t, idx, bombEntry(t, 1<<20+1)), lim: small, reason: "more than 1 MiB"},
		{name: "too many files", data: zipOf(t, idx, zent{name: "1"}, zent{name: "2"}, zent{name: "3"}, zent{name: "4"}, zent{name: "5"}), lim: small, reason: "more than 5 files"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tmp := t.TempDir()
			src := filepath.Join(tmp, "upload")
			if err := os.WriteFile(src, c.data, 0o600); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(src)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			lim := c.lim
			if lim == (Limits{}) {
				lim = DefaultLimits
			}
			dst := filepath.Join(tmp, "out")
			st, err := Extract(context.Background(), f, int64(len(c.data)), dst, lim, now)

			if c.want == nil {
				var ae *ArchiveError
				if !errors.As(err, &ae) || !strings.Contains(ae.Reason, c.reason) {
					t.Fatalf("want ArchiveError with %q, got %v", c.reason, err)
				}
				if _, err := os.Lstat(dst); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("dst left behind: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			var size int64
			err = filepath.WalkDir(dst, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				info, err := d.Info()
				if err != nil {
					return err
				}
				wantMode := fs.FileMode(0o644)
				if d.IsDir() {
					wantMode = fs.ModeDir | 0o755
				}
				if info.Mode() != wantMode || !info.ModTime().Equal(now) {
					t.Errorf("%s: mode %v mtime %v", p, info.Mode(), info.ModTime())
				}
				if !d.IsDir() {
					b, err := os.ReadFile(p)
					if err != nil {
						return err
					}
					rel, _ := filepath.Rel(dst, p)
					got[filepath.ToSlash(rel)] = string(b)
					size += int64(len(b))
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(c.want) || st.Files != len(c.want) || st.Bytes != size {
				t.Fatalf("got %v stats %+v, want %v", got, st, c.want)
			}
			for k, v := range c.want {
				if got[k] != v {
					t.Fatalf("%s = %q, want %q", k, got[k], v)
				}
			}
		})
	}

	t.Run("spool", func(t *testing.T) {
		dir := t.TempDir()
		f, size, sum, err := Spool(strings.NewReader("abc"), dir)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		want := sha256.Sum256([]byte("abc"))
		b, _ := io.ReadAll(f)
		if size != 3 || sum != hex.EncodeToString(want[:]) || string(b) != "abc" {
			t.Fatalf("size %d sum %s body %q", size, sum, b)
		}
		info, _ := f.Stat()
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", info.Mode())
		}

		dir2 := t.TempDir()
		r := http.MaxBytesReader(nil, io.NopCloser(strings.NewReader("abc")), 2)
		var mbe *http.MaxBytesError
		if _, _, _, err := Spool(r, dir2); !errors.As(err, &mbe) {
			t.Fatalf("want MaxBytesError, got %v", err)
		}
		if left, _ := os.ReadDir(dir2); len(left) != 0 {
			t.Fatalf("files left: %v", left)
		}
	})
}

func TestExtractApps(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	lnk := func(name, target string) tent {
		return tent{tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target}, ""}
	}
	exe := tfile("bin/run", "#!/bin/sh\n")
	exe.hdr.Mode = 0o755
	app := AppLimits
	app.RootFile = "package.json"
	pkg := tfile("package.json", "{}")

	extract := func(t *testing.T, data []byte, lim Limits) (string, error) {
		tmp := t.TempDir()
		src := filepath.Join(tmp, "upload")
		if err := os.WriteFile(src, data, 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(src)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		dst := filepath.Join(tmp, "out")
		_, err = Extract(context.Background(), f, int64(len(data)), dst, lim, now)
		return dst, err
	}

	t.Run("symlink and exec kept", func(t *testing.T) {
		dst, err := extract(t, tarOf(t, true, pkg, exe, tfile("node_modules/next/dist/bin/next", "x"),
			lnk("node_modules/.bin/next", "../next/dist/bin/next")), app)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := os.Readlink(filepath.Join(dst, "node_modules/.bin/next")); err != nil || got != "../next/dist/bin/next" {
			t.Fatalf("symlink: %q %v", got, err)
		}
		if b, err := os.ReadFile(filepath.Join(dst, "node_modules/.bin/next")); err != nil || string(b) != "x" {
			t.Fatalf("through symlink: %q %v", b, err)
		}
		for name, want := range map[string]fs.FileMode{"bin/run": 0o755, "package.json": 0o644} {
			if info, err := os.Stat(filepath.Join(dst, name)); err != nil || info.Mode() != want || !info.ModTime().Equal(now) {
				t.Fatalf("%s: %v %v", name, info, err)
			}
		}
	})
	t.Run("zip symlink and exec", func(t *testing.T) {
		dst, err := extract(t, zipOf(t, zent{name: "package.json", body: "{}"}, zent{name: "bin/run", body: "x", mode: 0o755},
			zent{name: "l", body: "bin/run", mode: os.ModeSymlink | 0o777}), app)
		if err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(filepath.Join(dst, "bin/run")); err != nil || info.Mode() != 0o755 {
			t.Fatalf("bin/run: %v %v", info, err)
		}
		if got, err := os.Readlink(filepath.Join(dst, "l")); err != nil || got != "bin/run" {
			t.Fatalf("symlink: %q %v", got, err)
		}
	})
	t.Run("exec bits dropped without KeepExec", func(t *testing.T) {
		lim := app
		lim.KeepExec = false
		dst, err := extract(t, tarOf(t, true, pkg, exe), lim)
		if err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(filepath.Join(dst, "bin/run")); err != nil || info.Mode() != 0o644 {
			t.Fatalf("bin/run: %v %v", info, err)
		}
	})
	t.Run("top folder stripped, links re-checked", func(t *testing.T) {
		dst, err := extract(t, tarOf(t, true, tdir("node-v26.15.0-linux-x64/"), tfile("node-v26.15.0-linux-x64/bin/node", "n"),
			lnk("node-v26.15.0-linux-x64/bin/nodejs", "node")), Limits{MaxFiles: 100, MaxBytes: 1 << 20, Symlinks: true, KeepExec: true})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := os.Readlink(filepath.Join(dst, "bin/nodejs")); err != nil || got != "node" {
			t.Fatalf("symlink: %q %v", got, err)
		}
		// ".." stays inside the archive but leaves the folder that becomes the root
		_, err = extract(t, tarOf(t, true, tfile("top/x", "x"), lnk("top/l", "../top/x")), Limits{MaxFiles: 100, MaxBytes: 1 << 20, Symlinks: true})
		var ae *ArchiveError
		if !errors.As(err, &ae) {
			t.Fatalf("link out of the stripped folder: %v", err)
		}
	})
	t.Run("document root folder kept", func(t *testing.T) {
		dst, err := extract(t, tarOf(t, true, tfile("public/index.php", "x")), Limits{MaxFiles: 100, MaxBytes: 1 << 20, KeepTop: "public"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dst, "public/index.php")); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("two top entries not stripped", func(t *testing.T) {
		dst, err := extract(t, tarOf(t, true, tfile("a/x", "1"), tfile("b/x", "2")), Limits{MaxFiles: 100, MaxBytes: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dst, "a/x")); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("site limits reject symlinks", func(t *testing.T) {
		if _, err := extract(t, tarOf(t, true, tfile("index.html", "x"), lnk("l", "index.html")), DefaultLimits); err == nil {
			t.Fatal("symlink accepted with DefaultLimits")
		}
	})

	bad := []struct {
		name string
		ents []tent
		want string
	}{
		{"absolute target", []tent{pkg, lnk("link", "/etc/passwd")}, "absolute"},
		{"escaping target", []tent{pkg, lnk("a/link", "../../x")}, "leaves the root"},
		{"escape at the top", []tent{pkg, lnk("link", "../x")}, "leaves the root"},
		{"escape through a link", []tent{pkg, lnk("a/l1", ".."), lnk("l2", "a/l1/..")}, ".. after a name"},
		{"dot dot in the middle", []tent{pkg, lnk("l", "a/../b")}, ".. after a name"},
		{"empty target", []tent{pkg, lnk("l", "")}, "empty"},
		{"written through a link", []tent{pkg, tdir("sub/"), lnk("link", "sub"), tfile("link/f", "x")}, "through a symlink"},
		{"folder over a link", []tent{pkg, tdir("sub/"), lnk("link", "sub"), tdir("link/")}, "link"},
		{"link over a file", []tent{pkg, tfile("f", "x"), lnk("f", "pkg")}, "duplicate"},
		{"hard link", []tent{pkg, {tar.Header{Name: "h", Typeflag: tar.TypeLink, Linkname: "package.json"}, ""}}, `"h"`},
		{"char device", []tent{pkg, {tar.Header{Name: "null", Typeflag: tar.TypeChar}, ""}}, `"null"`},
		{"fifo", []tent{pkg, {tar.Header{Name: "pipe", Typeflag: tar.TypeFifo}, ""}}, `"pipe"`},
		{"root file missing", []tent{tfile("x", "x")}, "package.json is missing"},
	}
	for _, c := range bad {
		t.Run(c.name, func(t *testing.T) {
			dst, err := extract(t, tarOf(t, true, c.ents...), app)
			var ae *ArchiveError
			if !errors.As(err, &ae) || !strings.Contains(ae.Reason, c.want) {
				t.Fatalf("want ArchiveError with %q, got %v", c.want, err)
			}
			if _, err := os.Lstat(dst); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("dst left behind: %v", err)
			}
		})
	}
}
