package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

const (
	testKey = "0123456789abcdef0123456789abcdef-fake"
	siteA   = "0190a000-0000-7000-8000-00000000000a"
	siteB   = "0190a000-0000-7000-8000-00000000000b"
	verID   = "0190a000-0000-7000-8000-0000000000c1"
)

func bigFree() (int64, error) { return 1 << 40, nil }

func TestArchiveRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	w, err := NewWriter(&buf, testKey, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Stream("config/users.jsonl", func(o io.Writer) error {
		_, err := io.WriteString(o, "{\"table\":\"users\"}\n[1,\"a\"]\n")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	site := "files/sites/" + siteA
	html := "<h1>fake-site</h1>"
	for _, d := range []string{site, site + "/versions", site + "/versions/" + verID} {
		if err := w.Dir(d); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.File(site+"/versions/"+verID+"/index.html", int64(len(html)), strings.NewReader(html)); err != nil {
		t.Fatal(err)
	}
	if err := w.Symlink(site+"/current", "versions/"+verID); err != nil {
		t.Fatal(err)
	}
	want := Manifest{Kind: "manual", CreatedAt: time.Unix(1700000000, 0).UTC(), Dialect: "sqlite",
		ConfigSchema: 12, Tables: map[string]int64{"config/users": 1}, Sites: SitesInfo{Sites: 1, Files: 1, Bytes: 18}}
	if err := w.Close(want); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte("fake-site")) || bytes.Contains(buf.Bytes(), []byte("index.html")) {
		t.Fatal("archive contains plaintext")
	}

	dst := t.TempDir()
	m, err := Extract(bytes.NewReader(buf.Bytes()), testKey, dst, bigFree)
	if err != nil {
		t.Fatal(err)
	}
	if m.Tables["config/users"] != 1 || m.Kind != "manual" || m.Format != FormatName {
		t.Fatalf("manifest: %+v", m)
	}
	got, err := os.ReadFile(filepath.Join(dst, site, "versions", verID, "index.html"))
	if err != nil || string(got) != html {
		t.Fatalf("html: %q %v", got, err)
	}
	if tgt, err := os.Readlink(filepath.Join(dst, site, "current")); err != nil || tgt != "versions/"+verID {
		t.Fatalf("link: %q %v", tgt, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "config/users.jsonl")); !strings.Contains(string(b), "[1,\"a\"]") {
		t.Fatalf("jsonl: %q", b)
	}
	vm, err := Validate(bytes.NewReader(buf.Bytes()), testKey)
	if err != nil || vm.Tables["config/users"] != 1 {
		t.Fatalf("validate: %+v %v", vm, err)
	}
}

type ent struct {
	h    tar.Header
	body string
}

func raw(t *testing.T, key string, ents []ent, manifest bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	rcp, _ := age.NewScryptRecipient(key)
	rcp.SetWorkFactor(10)
	aw, err := age.Encrypt(&buf, rcp)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(aw)
	tw := tar.NewWriter(gz)
	for _, e := range ents {
		h := e.h
		h.Size = int64(len(e.body))
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(e.body))
	}
	if manifest {
		m := `{"format":"npme-backup","format_version":1}`
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "manifest.json", Size: int64(len(m)), Mode: 0o644})
		_, _ = tw.Write([]byte(m))
	}
	_ = tw.Close()
	_ = gz.Close()
	_ = aw.Close()
	return buf.Bytes()
}

func file(name string) ent { return ent{h: tar.Header{Name: name, Mode: 0o644}, body: "x"} }
func link(name, target string) ent {
	return ent{h: tar.Header{Typeflag: tar.TypeSymlink, Name: name, Linkname: target}}
}

func TestReadArchiveRejects(t *testing.T) {
	sa := "files/sites/" + siteA
	cases := map[string][]ent{
		"dotdot":             {file("../x")},
		"absolute":           {file("/etc/x")},
		"dotdot in site":     {file(sa + "/../../x")},
		"uppercase":          {file("config/Users.jsonl")},
		"files root":         {file("files/x")},
		"hard link":          {{h: tar.Header{Typeflag: tar.TypeLink, Name: sa + "/h", Linkname: sa + "/a"}}},
		"char device":        {{h: tar.Header{Typeflag: tar.TypeChar, Name: sa + "/c"}}},
		"fifo":               {{h: tar.Header{Typeflag: tar.TypeFifo, Name: sa + "/f"}}},
		"link to other site": {link(sa+"/l", "../../"+siteB+"/x")},
		"link absolute":      {link(sa+"/l", "/etc")},
		"duplicate":          {file(sa + "/a"), file(sa + "/a")},
		"file then dir":      {file(sa + "/a"), file(sa + "/a/b")},
	}
	for name, ents := range cases {
		t.Run(name, func(t *testing.T) {
			dst := t.TempDir()
			_, err := Extract(bytes.NewReader(raw(t, testKey, ents, true)), testKey, dst, bigFree)
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v", err)
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(dst), "x")); err == nil {
				t.Fatal("wrote outside dst")
			}
		})
	}

	t.Run("no manifest", func(t *testing.T) {
		_, err := Validate(bytes.NewReader(raw(t, testKey, []ent{file("config/a.jsonl")}, false)), testKey)
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("truncated", func(t *testing.T) {
		b := raw(t, testKey, []ent{file("config/a.jsonl")}, true)
		_, err := Validate(bytes.NewReader(b[:len(b)-100]), testKey)
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("wrong key", func(t *testing.T) {
		b := raw(t, testKey, []ent{file("config/a.jsonl")}, true)
		_, err := Validate(bytes.NewReader(b), "another-key-another-key-another-key-xx")
		if !errors.Is(err, ErrKeyMismatch) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("storage full", func(t *testing.T) {
		b := raw(t, testKey, []ent{file("config/a.jsonl")}, true)
		_, err := Extract(bytes.NewReader(b), testKey, t.TempDir(), func() (int64, error) { return 100 << 20, nil })
		if !errors.Is(err, ErrStorageFull) {
			t.Fatalf("err = %v", err)
		}
	})
}
