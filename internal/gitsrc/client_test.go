package gitsrc

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

func tarEntries(t *testing.T, b []byte) map[string]*tar.Header {
	t.Helper()
	m := map[string]*tar.Header{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return m
		}
		if err != nil {
			t.Fatal(err)
		}
		m[h.Name] = h
	}
}

func TestClient(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := makeRepo(t)
	mainSHA := gitRun(t, dir, "rev-parse", "main")
	featSHA := gitRun(t, dir, "rev-parse", "feature/x")
	tmp := t.TempDir()
	c := &Client{TmpDir: tmp}
	fileURL, err := ParseURL("file://"+dir, true)
	if err != nil {
		t.Fatal(err)
	}
	local := Remote{URL: fileURL, Auth: Auth{Kind: "none"}}

	heads, err := c.ListHeads(ctx, local)
	if err != nil || heads["main"] != mainSHA || heads["feature/x"] != featSHA {
		t.Fatalf("ListHeads: %v %v", heads, err)
	}

	s, err := c.Snapshot(ctx, local, "main", 0)
	if err != nil {
		t.Fatal(err)
	}
	if s.Commit.SHA != mainSHA || s.Commit.Subject != "Add site" || s.Commit.Author != "Octo Dev" {
		t.Errorf("commit %+v", s.Commit)
	}
	if b, err := fs.ReadFile(s.FS, "index.html"); err != nil || string(b) != "<h1>octo</h1>\n" {
		t.Errorf("ReadFile: %q %v", b, err)
	}
	var buf bytes.Buffer
	stats, err := s.Export(&buf, "")
	if err != nil {
		t.Fatal(err)
	}
	ents := tarEntries(t, buf.Bytes())
	if h := ents["index.html"]; h == nil || h.Typeflag != tar.TypeReg || h.Mode != 0o644 {
		t.Errorf("index.html: %+v", h)
	}
	if h := ents["bin/run"]; h == nil || h.Mode != 0o755 {
		t.Errorf("bin/run: %+v", h)
	}
	if h := ents["link"]; h == nil || h.Typeflag != tar.TypeSymlink || h.Linkname != "index.html" {
		t.Errorf("link: %+v", h)
	}
	if _, ok := ents["vendor/lib"]; ok || !slices.Equal(stats.Skipped, []string{"vendor/lib"}) {
		t.Errorf("gitlink exported or not skipped: %v", stats.Skipped)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "shallow")); err != nil {
		t.Errorf("clone is not shallow: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("clone left after Close: %v", err)
	}

	// A symlink out of the tree is exported unchanged; sites.Extract rejects the stream.
	s, err = c.Snapshot(ctx, local, "evil", 0)
	if err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if _, err := s.Export(&buf, ""); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if h := tarEntries(t, buf.Bytes())["evil"]; h == nil || h.Linkname != "../../etc/passwd" {
		t.Fatalf("evil: %+v", h)
	}
	spool := t.TempDir()
	f, size, _, err := sites.Spool(bytes.NewReader(buf.Bytes()), spool)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var ae *sites.ArchiveError
	if _, err := sites.Extract(ctx, f, size, filepath.Join(spool, "out"), sites.AppLimits, time.Now()); !errors.As(err, &ae) {
		t.Errorf("Extract of an escaping symlink: %v", err)
	}

	if _, err := c.Snapshot(ctx, local, "nope", 0); !errors.Is(err, ErrBranchNotFound) {
		t.Errorf("missing branch: %v", err)
	}
	if _, err := c.Snapshot(ctx, local, "main", 1024); !errors.Is(err, ErrTooLarge) {
		t.Errorf("maxBytes: %v", err)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("clone dirs left: %v", left)
	}

	t.Run("ssh", func(t *testing.T) {
		key, _ := testSigner(t)
		pub, err := parseKeyLine(key.Public)
		if err != nil {
			t.Fatal(err)
		}
		port, _ := sshServer(t, dir, pub)
		u, err := ParseURL("ssh://git@127.0.0.1:"+strconv.Itoa(port)+"/repo", false)
		if err != nil {
			t.Fatal(err)
		}
		r := Remote{URL: u, Auth: Auth{Kind: "ssh_key", Seed: key.Seed}}
		_, err = c.ListHeads(ctx, r)
		var he *HostKeyError
		if !errors.As(err, &he) || he.Status != HostKeyUnknown {
			t.Fatalf("unknown host key: %v", err)
		}
		r.Auth.HostKey = he.Line
		r.URL.Relative = true // scp-like git@host:repo: the path goes out without the leading slash
		if heads, err := c.ListHeads(ctx, r); err != nil || heads["main"] != mainSHA {
			t.Fatalf("trusted host key: %v %v", heads, err)
		}
		if p := <-sshPaths; p != "repo" {
			t.Errorf("home-relative path sent as %q", p)
		}
		other, _ := testSigner(t)
		r.Auth.Seed = other.Seed
		if _, err := c.ListHeads(ctx, r); !errors.Is(err, ErrAuth) {
			t.Errorf("other deploy key: %v", err)
		}

		// A server that accepts TCP and never sends its banner: handshake timeout, and ctx frees the call.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
			}
		}()
		r.URL.Port = ln.Addr().(*net.TCPAddr).Port
		old := sshHandshakeTimeout
		sshHandshakeTimeout = 300 * time.Millisecond
		start := time.Now()
		_, err = c.ListHeads(ctx, r)
		sshHandshakeTimeout = old
		if !errors.Is(err, ErrUnreachable) || time.Since(start) > 5*time.Second {
			t.Errorf("silent server: %v after %v", err, time.Since(start))
		}
		cctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defer cancel()
		start = time.Now()
		if _, err := c.ListHeads(cctx, r); err == nil || time.Since(start) > 5*time.Second {
			t.Errorf("silent server with ctx deadline: %v after %v", err, time.Since(start))
		}
	})

	t.Run("https", func(t *testing.T) {
		const token = "fake-token-123"
		srv := httpServer(t, filepath.Dir(dir), "x-access-token", token)
		InstallTransports(srv.Client())
		u, err := ParseURL(srv.URL+"/"+filepath.Base(dir), false)
		if err != nil {
			t.Fatal(err)
		}
		r := Remote{URL: u, Auth: Auth{Kind: "token", TokenUser: "x-access-token", Token: token}}
		s, err := c.Snapshot(ctx, r, "main", 0)
		if err != nil {
			t.Fatal(err)
		}
		if s.Commit.SHA != mainSHA {
			t.Errorf("https commit %s", s.Commit.SHA)
		}
		s.Close()
		r.Auth.Token = "wrong-token-456"
		_, err = c.Snapshot(ctx, r, "main", 0)
		if !errors.Is(err, ErrAuth) || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "wrong-token-456") {
			t.Errorf("wrong token: %v", err)
		}

		// Blob bomb: a 32 MiB zero blob compresses to a few KiB. One object above the cap fails while
		// the pack streams in (go-git would read it whole into memory); Export and FS refuse blobs above
		// Limits.MaxBytes by their stored size.
		big := filepath.Join(filepath.Dir(dir), "big")
		os.Mkdir(big, 0o755)
		gitRun(t, big, "init", "-q", "-b", "main")
		putFile(t, filepath.Join(big, "zero.bin"), strings.Repeat("\x00", 32<<20), 0o644)
		gitRun(t, big, "add", "-A")
		gitRun(t, big, "commit", "-q", "-m", "Big")
		r.Auth.Token = token
		r.URL, _ = ParseURL(srv.URL+"/big", false)
		if _, err := c.Snapshot(ctx, r, "main", 16<<20); !errors.Is(err, ErrTooLarge) {
			t.Errorf("object above the clone cap: %v", err)
		}
		s, err = c.Snapshot(ctx, r, "main", 0)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		s.Limits.MaxBytes = 8 << 20
		var out bytes.Buffer
		if _, err := s.Export(&out, ""); !errors.Is(err, ErrTooLarge) || out.Len() > 1024 {
			t.Errorf("Export of a blob above the limit: %v, %d bytes written", err, out.Len())
		}
		if _, err := fs.ReadFile(s.FS, "zero.bin"); !errors.Is(err, ErrTooLarge) {
			t.Errorf("ReadFile of a blob above the limit: %v", err)
		}
	})
}

// TestExportFolderBomb: five tree objects of 100 entries, each pointing at the next, are 100^4 folders. Folders count
// against the limit (A-I1); before, only files did and the export wrote gigabytes.
func TestExportFolderBomb(t *testing.T) {
	st := memory.NewStorage()
	put := func(o interface {
		Encode(plumbing.EncodedObject) error
	}) plumbing.Hash {
		obj := st.NewEncodedObject()
		if err := o.Encode(obj); err != nil {
			t.Fatal(err)
		}
		h, err := st.SetEncodedObject(obj)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	blob := st.NewEncodedObject()
	blob.SetType(plumbing.BlobObject)
	w, _ := blob.Writer()
	w.Write([]byte("x"))
	w.Close()
	h, err := st.SetEncodedObject(blob)
	if err != nil {
		t.Fatal(err)
	}
	mode := filemode.Regular
	for level := 0; level < 5; level++ {
		ents := make([]object.TreeEntry, 100)
		for i := range ents {
			ents[i] = object.TreeEntry{Name: fmt.Sprintf("d%03d", i), Mode: mode, Hash: h}
		}
		h, mode = put(&object.Tree{Entries: ents}), filemode.Dir
	}
	root, err := object.GetTree(st, h)
	if err != nil {
		t.Fatal(err)
	}
	s := &Snapshot{Limits: ExportLimits{MaxFiles: 1000, MaxBytes: 1 << 20, MaxDepth: 64}}
	s.FS = &treeFS{root: root, store: st, lim: &s.Limits}
	var n countWriter
	if _, err := s.Export(&n, ""); !errors.Is(err, ErrTooLarge) || n > 1<<20 {
		t.Fatalf("Export: %v after %d bytes", err, n)
	}
}

type countWriter int64

func (c *countWriter) Write(p []byte) (int, error) {
	*c += countWriter(len(p))
	return len(p), nil
}

// TestRefsLimit: a server that streams its ref advertisement without end fails ListHeads with ErrTooLarge after
// MaxRefsBytes (A-I2); before, go-git read millions of refs into memory.
func TestRefsLimit(t *testing.T) {
	pkt := func(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }
	sha := strings.Repeat("a", 40)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
		io.WriteString(w, pkt("# service=git-upload-pack\n")+"0000"+pkt(sha+" HEAD\x00multi_ack side-band-64k\n"))
		line := []byte(strings.Repeat(pkt(sha+" refs/heads/branch-name-of-some-length\n"), 1000))
		for r.Context().Err() == nil {
			if _, err := w.Write(line); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	InstallTransports(srv.Client())
	u, err := ParseURL(srv.URL+"/repo.git", false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	_, err = (&Client{TmpDir: t.TempDir()}).ListHeads(ctx, Remote{URL: u, Auth: Auth{Kind: "none"}})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("ListHeads: %v after %v", err, time.Since(start))
	}
}

// TestExportSkippedGitlinks: 50 folders pointing at one tree of 50 gitlinks are 2 500 skipped entries. They count
// against MaxFiles and only a few names are kept (a hostile repository must not grow memory per gitlink).
func TestExportSkippedGitlinks(t *testing.T) {
	st := memory.NewStorage()
	put := func(o *object.Tree) plumbing.Hash {
		obj := st.NewEncodedObject()
		if err := o.Encode(obj); err != nil {
			t.Fatal(err)
		}
		h, err := st.SetEncodedObject(obj)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	links := make([]object.TreeEntry, 50)
	for i := range links {
		links[i] = object.TreeEntry{Name: fmt.Sprintf("m%02d", i), Mode: filemode.Submodule, Hash: plumbing.NewHash("1111111111111111111111111111111111111111")}
	}
	shared := put(&object.Tree{Entries: links})
	dirs := make([]object.TreeEntry, 50)
	for i := range dirs {
		dirs[i] = object.TreeEntry{Name: fmt.Sprintf("d%02d", i), Mode: filemode.Dir, Hash: shared}
	}
	root, err := object.GetTree(st, put(&object.Tree{Entries: dirs}))
	if err != nil {
		t.Fatal(err)
	}
	export := func(maxFiles int) (ExportStats, error) {
		s := &Snapshot{Limits: ExportLimits{MaxFiles: maxFiles, MaxBytes: 1 << 20, MaxDepth: 64}}
		s.FS = &treeFS{root: root, store: st, lim: &s.Limits}
		return s.Export(io.Discard, "")
	}
	if _, err := export(1000); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Export with MaxFiles 1000: %v", err)
	}
	stats, err := export(100000)
	if err != nil {
		t.Fatal(err)
	}
	if stats.SkippedTotal != 2500 || len(stats.Skipped) != maxSkippedNames {
		t.Fatalf("SkippedTotal %d, %d names", stats.SkippedTotal, len(stats.Skipped))
	}
}
