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
