package gitsrc

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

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
