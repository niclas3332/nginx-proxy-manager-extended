package npmimport

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/npmimport/npmtest"
)

func TestReadArchive(t *testing.T) {
	fix := npmtest.Default(t)
	assertEmpty := func(t *testing.T, dir string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("%s not empty: %v", dir, entries)
		}
	}
	check := func(t *testing.T, f Files, work string) {
		t.Helper()
		if f.DBPath == "" {
			t.Fatal("no database found")
		}
		db, err := OpenSQLite(f.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		snap, err := ReadDB(context.Background(), db, "sqlite")
		db.Close()
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.ProxyHosts) != 2 {
			t.Fatalf("proxy hosts = %d, want 2", len(snap.ProxyHosts))
		}
		if le := f.LetsEncrypt[1]; le.Chain != fix.LetsEncrypt[1].Chain || le.Key != fix.LetsEncrypt[1].Key {
			t.Fatal("LetsEncrypt[1] is not the index-2 pair")
		}
		if c := f.CustomSSL[3]; c.Chain != fix.CustomSSL[3].Chain || c.Key != fix.CustomSSL[3].Key {
			t.Fatal("CustomSSL[3] missing")
		}
		if !f.FoundLetsEncrypt || !f.FoundCustomSSL {
			t.Fatalf("found flags = %v %v", f.FoundLetsEncrypt, f.FoundCustomSSL)
		}
		f.Cleanup()
		f.Cleanup()
		assertEmpty(t, work)
	}

	for _, format := range []string{"tgz", "zip"} {
		t.Run(format, func(t *testing.T) {
			work := t.TempDir()
			f, err := ReadArchive(bytes.NewReader(npmtest.Archive(t, fix, format)), work)
			if err != nil {
				t.Fatal(err)
			}
			check(t, f, work)
		})
	}

	t.Run("hostile", func(t *testing.T) {
		dbFile := filepath.Join(t.TempDir(), "database.sqlite")
		npmtest.WriteSQLite(t, dbFile, fix)
		dbBytes, err := os.ReadFile(dbFile)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		add := func(h *tar.Header, data []byte) {
			h.Mode, h.Size = 0o644, int64(len(data))
			if err := tw.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(data); err != nil {
				t.Fatal(err)
			}
		}
		add(&tar.Header{Name: "../escape.txt", Typeflag: tar.TypeReg}, []byte("x"))
		add(&tar.Header{Name: "/abs/database.sqlite", Typeflag: tar.TypeReg}, dbBytes)
		add(&tar.Header{Name: "letsencrypt/live/npm-5/fullchain.pem", Typeflag: tar.TypeReg}, []byte(fix.LetsEncrypt[1].Chain))
		add(&tar.Header{Name: "letsencrypt/live/npm-5/privkey.pem", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}, nil)
		add(&tar.Header{Name: "custom_ssl/npm-6/fullchain.pem", Typeflag: tar.TypeReg}, bytes.Repeat([]byte("A"), 70<<10))
		add(&tar.Header{Name: "custom_ssl/npm-6/privkey.pem", Typeflag: tar.TypeReg}, []byte(fix.CustomSSL[3].Key))
		add(&tar.Header{Name: "custom_ssl/npm-7/fullchain.pem", Typeflag: tar.TypeLink, Linkname: "/abs/database.sqlite"}, nil)
		add(&tar.Header{Name: "custom_ssl/npm-7/privkey.pem", Typeflag: tar.TypeReg}, []byte(fix.CustomSSL[3].Key))
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}

		parent := t.TempDir()
		work := filepath.Join(parent, "work")
		f, err := ReadArchive(&buf, work)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Cleanup()
		if entries, _ := os.ReadDir(parent); len(entries) != 1 || entries[0].Name() != "work" {
			t.Fatalf("files outside the work dir: %v", entries)
		}
		if _, ok := f.LetsEncrypt[5]; ok {
			t.Fatal("LetsEncrypt[5] read through a symlink")
		}
		if _, ok := f.CustomSSL[6]; ok {
			t.Fatal("CustomSSL[6] read from an oversized PEM")
		}
		if _, ok := f.CustomSSL[7]; ok {
			t.Fatal("CustomSSL[7] read through a hard link")
		}
		if f.DBPath == "" || !strings.HasPrefix(f.DBPath, work+string(filepath.Separator)) {
			t.Fatalf("DBPath = %q", f.DBPath)
		}

		// Many 64 KiB chain-only PEMs (never complete, so never dropped) end the read at the memory cap.
		pr, pw := io.Pipe()
		go func() {
			tw := tar.NewWriter(pw)
			chunk := bytes.Repeat([]byte("A"), 64<<10)
			for i := 1; i <= MaxPEMBytes/len(chunk)+1; i++ {
				h := &tar.Header{Name: fmt.Sprintf("letsencrypt/archive/npm-%d/fullchain1.pem", i), Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(chunk))}
				if tw.WriteHeader(h) != nil {
					return
				}
				if _, err := tw.Write(chunk); err != nil {
					return
				}
			}
			pw.CloseWithError(tw.Close())
		}()
		capWork := t.TempDir()
		_, err = ReadArchive(pr, capWork)
		pr.Close()
		if !errors.Is(err, ErrSourceInvalid) || !strings.Contains(err.Error(), "64 MiB") {
			t.Fatalf("err = %v, want the PEM memory cap", err)
		}
		assertEmpty(t, capWork)
	})

	t.Run("not an archive", func(t *testing.T) {
		work := t.TempDir()
		if _, err := ReadArchive(strings.NewReader("hello"), work); !errors.Is(err, ErrSourceInvalid) {
			t.Fatalf("err = %v, want ErrSourceInvalid", err)
		}
		assertEmpty(t, work)
	})

	t.Run("folder", func(t *testing.T) {
		root := t.TempDir()
		gz, err := gzip.NewReader(bytes.NewReader(npmtest.Archive(t, fix, "tgz")))
		if err != nil {
			t.Fatal(err)
		}
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(root, filepath.FromSlash(h.Name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if h.Typeflag == tar.TypeSymlink {
				err = os.Symlink(h.Linkname, p)
			} else {
				var b []byte
				if b, err = io.ReadAll(tr); err == nil {
					err = os.WriteFile(p, b, 0o600)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		work := t.TempDir()
		f, err := ReadDir(root, work)
		if err != nil {
			t.Fatal(err)
		}
		check(t, f, work)
	})
}
