package gitsrc

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

var gitBin, uploadPackBin string

// needGit skips unless git and git-upload-pack are installed; with NPME_TEST_GIT=1 it fails instead.
func needGit(t *testing.T) {
	t.Helper()
	g, err := exec.LookPath("git")
	if err == nil {
		gitBin = g
		uploadPackBin, err = exec.LookPath("git-upload-pack")
		if err != nil {
			var out []byte
			if out, err = exec.Command(g, "--exec-path").Output(); err == nil {
				uploadPackBin = filepath.Join(strings.TrimSpace(string(out)), "git-upload-pack")
				_, err = os.Stat(uploadPackBin)
			}
		}
	}
	if err != nil {
		if os.Getenv("NPME_TEST_GIT") == "1" {
			t.Fatalf("git and git-upload-pack are required (NPME_TEST_GIT=1): %v", err)
		}
		t.Skipf("git not available: %v", err)
	}
}

// gitEnv isolates the git binary from the user's configuration (signing, hooks, identity).
func gitEnv() []string {
	return append(os.Environ(),
		"GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Octo Dev", "GIT_AUTHOR_EMAIL=dev@example.test",
		"GIT_COMMITTER_NAME=Octo Dev", "GIT_COMMITTER_EMAIL=dev@example.test",
		"GIT_AUTHOR_DATE=2026-12-01T10:00:00Z", "GIT_COMMITTER_DATE=2026-12-01T10:00:00Z",
	)
}

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command(gitBin, args...)
	cmd.Dir = dir
	cmd.Env = gitEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func putFile(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}

// makeRepo creates a repository with two commits on main (index.html, bin/run 0755, link -> index.html,
// gitlink vendor/lib), a branch feature/x and a branch evil with a symlink pointing outside the tree.
func makeRepo(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "repo")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "init", "-q", "-b", "main")
	putFile(t, filepath.Join(dir, "README.md"), "# octo-site\n", 0o644)
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "Initial commit")
	first := gitRun(t, dir, "rev-parse", "HEAD")

	putFile(t, filepath.Join(dir, "index.html"), "<h1>octo</h1>\n", 0o644)
	putFile(t, filepath.Join(dir, "bin", "run"), "#!/bin/sh\necho run\n", 0o755)
	if err := os.Symlink("index.html", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+first+",vendor/lib")
	gitRun(t, dir, "commit", "-q", "-m", "Add site\n\nWith a body line.")

	gitRun(t, dir, "checkout", "-q", "-b", "feature/x")
	putFile(t, filepath.Join(dir, "feature.txt"), "x\n", 0o644)
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "Feature")

	gitRun(t, dir, "checkout", "-q", "-b", "evil", "main")
	if err := os.Symlink("../../etc/passwd", filepath.Join(dir, "evil")); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "Evil link")
	gitRun(t, dir, "checkout", "-q", "main")
	return dir
}

// sshPaths receives the path of every git-upload-pack exec request of sshServer.
var sshPaths = make(chan string, 16)

// sshServer serves git-upload-pack for repoDir over SSH on 127.0.0.1 and accepts only the key allowed.
func sshServer(t *testing.T, repoDir string, allowed ssh.PublicKey) (int, ssh.Signer) {
	t.Helper()
	_, hostSigner := testSigner(t)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if bytes.Equal(k.Marshal(), allowed.Marshal()) {
			return nil, nil
		}
		return nil, io.ErrUnexpectedEOF
	}}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSSH(c, cfg, repoDir)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, hostSigner
}

func serveSSH(c net.Conn, cfg *ssh.ServerConfig, repoDir string) {
	defer c.Close()
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			defer ch.Close()
			for req := range creqs {
				if req.Type != "exec" {
					req.Reply(false, nil)
					continue
				}
				var p struct{ Command string }
				ssh.Unmarshal(req.Payload, &p)
				path, ok := strings.CutPrefix(p.Command, "git-upload-pack ")
				if !ok {
					req.Reply(false, nil)
					return
				}
				select {
				case sshPaths <- strings.Trim(path, "'"):
				default:
				}
				req.Reply(true, nil)
				cmd := exec.Command(uploadPackBin, repoDir)
				cmd.Env = gitEnv()
				cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
				stdin, _ := cmd.StdinPipe()
				status := uint32(1)
				if cmd.Start() == nil {
					go func() { io.Copy(stdin, ch); stdin.Close() }()
					if cmd.Wait() == nil {
						status = 0
					}
				}
				b := make([]byte, 4)
				binary.BigEndian.PutUint32(b, status)
				ch.SendRequest("exit-status", false, b)
				return
			}
		}()
	}
}

func testSigner(t *testing.T) (Key, ssh.Signer) {
	t.Helper()
	k, err := GenerateKey("test")
	if err != nil {
		t.Fatal(err)
	}
	s, err := Signer(k.Seed)
	if err != nil {
		t.Fatal(err)
	}
	return k, s
}

// httpServer serves the repositories below root with git http-backend behind basic auth (TLS).
func httpServer(t *testing.T, root, user, pass string) *httptest.Server {
	t.Helper()
	h := &cgi.Handler{Path: gitBin, Args: []string{"http-backend"},
		Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1"}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != user || p != pass {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}
