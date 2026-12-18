package gitsrc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// gitServer serves the repositories below root with git http-backend behind basic auth (TLS); extra handles other
// paths first (the LFS API).
func gitServer(t *testing.T, root, user, pass string, extra http.Handler) *httptest.Server {
	t.Helper()
	h := &cgi.Handler{Path: gitBin, Args: []string{"http-backend"},
		Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1"}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/info/lfs/") || strings.HasPrefix(r.URL.Path, "/lfs-objects/") {
			extra.ServeHTTP(w, r)
			return
		}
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

func newRepo(t *testing.T, root, name string) string {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "init", "-q", "-b", "main")
	return dir
}

func commitAll(t *testing.T, dir, msg string) string {
	t.Helper()
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", msg)
	return gitRun(t, dir, "rev-parse", "HEAD")
}

func exportNames(t *testing.T, s *Snapshot) map[string]string {
	t.Helper()
	var buf bytes.Buffer
	if _, err := s.Export(&buf, ""); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for name := range tarEntries(t, buf.Bytes()) {
		b, _ := fs.ReadFile(s.FS, strings.TrimSuffix(name, "/"))
		out[name] = string(b)
	}
	return out
}

// TestSubmodules: a submodule at an older commit (fetched by "want <sha>"), a nested one with a relative URL, the
// fallback to the default branch of a server that does not serve single commits, and a commit it cannot fetch.
func TestSubmodules(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	root := t.TempDir()
	const token = "fake-token-123"

	nested := newRepo(t, root, "nested")
	putFile(t, filepath.Join(nested, "n.txt"), "nested\n", 0o644)
	nestedSHA := commitAll(t, nested, "Nested")

	sub := newRepo(t, root, "sub")
	gitRun(t, sub, "config", "uploadpack.allowReachableSHA1InWant", "true")
	putFile(t, filepath.Join(sub, "lib.txt"), "lib v1\n", 0o644)
	putFile(t, filepath.Join(sub, ".gitmodules"), "[submodule \"deps\"]\n\tpath = deps\n\turl = ../nested\n", 0o644)
	gitRun(t, sub, "add", "-A") // before the gitlink: add -A would drop a gitlink without a folder
	gitRun(t, sub, "update-index", "--add", "--cacheinfo", "160000,"+nestedSHA+",deps")
	gitRun(t, sub, "commit", "-q", "-m", "Lib v1")
	subSHA := gitRun(t, sub, "rev-parse", "HEAD")
	putFile(t, filepath.Join(sub, "lib.txt"), "lib v2\n", 0o644)
	gitRun(t, sub, "commit", "-q", "-a", "-m", "Lib v2") // the gitlink stays at v1: fetched by its SHA

	plain := newRepo(t, root, "plain") // no allowReachableSHA1InWant: the default branch is cloned
	putFile(t, filepath.Join(plain, "p.txt"), "plain old\n", 0o644)
	plainOld := commitAll(t, plain, "Old")
	putFile(t, filepath.Join(plain, "p.txt"), "plain head\n", 0o644)
	plainHead := commitAll(t, plain, "Head")

	parent := newRepo(t, root, "parent")
	putFile(t, filepath.Join(parent, "index.html"), "<h1>x</h1>\n", 0o644)
	putFile(t, filepath.Join(parent, ".gitmodules"), "[submodule \"lib\"]\n\tpath = vendor/lib\n\turl = ../sub\n"+
		"[submodule \"plain\"]\n\tpath = plain\n\turl = ../plain\n", 0o644)
	gitRun(t, parent, "add", "-A")
	gitRun(t, parent, "update-index", "--add", "--cacheinfo", "160000,"+subSHA+",vendor/lib")
	gitRun(t, parent, "update-index", "--add", "--cacheinfo", "160000,"+plainHead+",plain")
	gitRun(t, parent, "update-index", "--add", "--cacheinfo", "160000,"+plainHead+",unlisted")
	gitRun(t, parent, "commit", "-q", "-m", "Parent")
	gitRun(t, parent, "checkout", "-q", "-b", "old")
	gitRun(t, parent, "update-index", "--add", "--cacheinfo", "160000,"+plainOld+",plain")
	gitRun(t, parent, "commit", "-q", "-m", "Old plain")
	gitRun(t, parent, "checkout", "-q", "main")

	srv := gitServer(t, root, "x-access-token", token, http.NotFoundHandler())
	InstallTransports(srv.Client())
	u, err := ParseURL(srv.URL+"/parent", false)
	if err != nil {
		t.Fatal(err)
	}
	r := Remote{URL: u, Auth: Auth{Kind: "token", TokenUser: "x-access-token", Token: token}, Submodules: true}
	c := &Client{TmpDir: t.TempDir()}

	s, err := c.Snapshot(ctx, r, "main", 0)
	if err != nil {
		t.Fatal(err)
	}
	got := exportNames(t, s)
	want := map[string]string{"vendor/lib/lib.txt": "lib v1\n", "vendor/lib/deps/n.txt": "nested\n", "plain/p.txt": "plain head\n", "index.html": "<h1>x</h1>\n"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if _, ok := got["unlisted"]; ok {
		t.Error("a gitlink without a .gitmodules entry was exported")
	}
	if len(s.Notes) != 3 {
		t.Errorf("notes %q", s.Notes)
	}
	s.Close()

	// The old commit of plain is not its head and the server refuses single commits: a clear error naming it.
	_, err = c.Snapshot(ctx, r, "old", 0)
	if err == nil || !strings.Contains(err.Error(), "submodule plain") || !strings.Contains(err.Error(), "does not allow fetching commit") {
		t.Errorf("unfetchable commit: %v", err)
	}

	// Off: gitlinks are skipped as before.
	r.Submodules = false
	s, err = c.Snapshot(ctx, r, "main", 0)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	stats, err := s.Export(&buf, "")
	s.Close()
	if err != nil || stats.SkippedTotal != 3 {
		t.Errorf("submodules off: %+v %v", stats, err)
	}
	if left, _ := os.ReadDir(c.TmpDir); len(left) != 0 {
		t.Errorf("clone dirs left: %v", left)
	}
}

func TestSubmoduleRemote(t *testing.T) {
	parse := func(raw string) RepoURL {
		u, err := ParseURL(raw, false)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	tok := Remote{URL: parse("https://git.example.test/octo/site.git"), Auth: Auth{Kind: "token", TokenUser: "x", Token: "secret-token"}}
	key := Remote{URL: parse("git@git.example.test:octo/site.git"), Auth: Auth{Kind: "ssh_key", Seed: []byte("seed")}}
	cases := []struct {
		parent    Remote
		raw, want string
		auth      string
	}{
		{tok, "../lib.git", "https://git.example.test/octo/lib.git", "token"},
		{tok, "./lib", "https://git.example.test/octo/site.git/lib", "token"},
		{tok, "../../other/lib.git", "https://git.example.test/other/lib.git", "none"},
		{tok, "https://git.example.test/OCTO/lib", "https://git.example.test/OCTO/lib", "token"},
		{tok, "https://cdn.example.test/octo/lib", "https://cdn.example.test/octo/lib", "none"},
		{key, "../lib.git", "git@git.example.test:octo/lib.git", "ssh_key"},
		{key, "https://git.example.test/octo/lib.git", "https://git.example.test/octo/lib.git", "none"},
	}
	for _, c := range cases {
		got, err := submoduleRemote(c.parent, c.raw)
		if err != nil || got.URL.String() != c.want || got.Auth.Kind != c.auth {
			t.Errorf("%s + %s: %s %s %v", c.parent.URL.String(), c.raw, got.URL.String(), got.Auth.Kind, err)
		}
	}
	for _, c := range []struct {
		parent Remote
		raw    string
	}{
		{tok, "git@git.example.test:octo/lib.git"},  // SSH without the source's deploy key
		{key, "git@git.example.test:other/lib.git"}, // another owner
		{tok, "http://git.example.test/octo/lib"},
		{tok, "file:///etc"},
		{tok, "../../../x"},
		{tok, "ext::sh -c id"},
	} {
		if got, err := submoduleRemote(c.parent, c.raw); err == nil {
			t.Errorf("%s: accepted as %s", c.raw, got.URL.String())
		}
	}
}

// TestLFS: pointer files are replaced by their objects from the batch API (auth token to the API only, the action
// headers to the download), checked by SHA-256; a missing object fails with its path; without filter=lfs in
// .gitattributes nothing is fetched.
func TestLFS(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	root := t.TempDir()
	const token = "fake-token-123"
	content := strings.Repeat("binary data ", 1000)
	sum := sha256.Sum256([]byte(content))
	oid := hex.EncodeToString(sum[:])
	missing := strings.Repeat("ab", 32)
	pointer := func(oid string, size int) string {
		return fmt.Sprintf("version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %d\n", oid, size)
	}

	repo := newRepo(t, root, "assets")
	putFile(t, filepath.Join(repo, ".gitattributes"), "*.bin filter=lfs diff=lfs merge=lfs -text\n", 0o644)
	putFile(t, filepath.Join(repo, "img", "logo.bin"), pointer(oid, len(content)), 0o644)
	putFile(t, filepath.Join(repo, "readme.txt"), "hello\n", 0o644)
	commitAll(t, repo, "Assets")
	gitRun(t, repo, "checkout", "-q", "-b", "broken")
	putFile(t, filepath.Join(repo, "img", "gone.bin"), pointer(missing, 10), 0o644)
	commitAll(t, repo, "Broken")
	gitRun(t, repo, "checkout", "-q", "main")

	var srvURL string
	var downloadAuth []string
	lfs := http.NewServeMux()
	lfs.HandleFunc("POST /assets.git/info/lfs/objects/batch", func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "x-access-token" || p != token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			Objects []struct {
				OID  string `json:"oid"`
				Size int64  `json:"size"`
			} `json:"objects"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		var objs []any
		for _, o := range req.Objects {
			if o.OID == oid {
				objs = append(objs, map[string]any{"oid": o.OID, "size": o.Size, "actions": map[string]any{
					"download": map[string]any{"href": srvURL + "/lfs-objects/" + o.OID, "header": map[string]string{"Authorization": "RemoteAuth abc"}}}})
			} else {
				objs = append(objs, map[string]any{"oid": o.OID, "size": o.Size, "error": map[string]any{"code": 404, "message": "Object does not exist"}})
			}
		}
		w.Header().Set("Content-Type", lfsMediaType)
		json.NewEncoder(w).Encode(map[string]any{"transfer": "basic", "objects": objs})
	})
	lfs.HandleFunc("GET /lfs-objects/{oid}", func(w http.ResponseWriter, r *http.Request) {
		downloadAuth = append(downloadAuth, r.Header.Get("Authorization"))
		io.WriteString(w, content)
	})
	srv := gitServer(t, root, "x-access-token", token, lfs)
	srvURL = srv.URL
	InstallTransports(srv.Client())
	u, err := ParseURL(srv.URL+"/assets", false)
	if err != nil {
		t.Fatal(err)
	}
	r := Remote{URL: u, Auth: Auth{Kind: "token", TokenUser: "x-access-token", Token: token}, LFS: true}
	c := &Client{TmpDir: t.TempDir()}

	s, err := c.Snapshot(ctx, r, "main", 0)
	if err != nil {
		t.Fatal(err)
	}
	got := exportNames(t, s)
	if got["img/logo.bin"] != content || got["readme.txt"] != "hello\n" {
		t.Errorf("logo.bin %d bytes, readme %q", len(got["img/logo.bin"]), got["readme.txt"])
	}
	if len(downloadAuth) != 1 || downloadAuth[0] != "RemoteAuth abc" {
		t.Errorf("download headers %q", downloadAuth)
	}
	s.Close()

	if _, err := c.Snapshot(ctx, r, "broken", 0); err == nil || !strings.Contains(err.Error(), "img/gone.bin") {
		t.Errorf("missing object: %v", err)
	}
	if _, err := c.Snapshot(ctx, r, "main", int64(len(content))); err == nil {
		t.Error("objects above maxBytes were fetched")
	}

	r.LFS = false
	s, err = c.Snapshot(ctx, r, "main", 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := exportNames(t, s); got["img/logo.bin"] != pointer(oid, len(content)) {
		t.Errorf("LFS off: %q", got["img/logo.bin"])
	}
	s.Close()
}

func TestParsePointer(t *testing.T) {
	oid := strings.Repeat("0a", 32)
	ok := "version https://git-lfs.github.com/spec/v1\noid sha256:" + oid + "\nsize 12\n"
	if p, good := parsePointer([]byte(ok)); !good || p.OID != oid || p.Size != 12 {
		t.Errorf("valid pointer: %+v %v", p, good)
	}
	for _, bad := range []string{
		strings.TrimSuffix(ok, "\n"),
		strings.Replace(ok, "size 12", "size -1", 1),
		strings.Replace(ok, oid, strings.ToUpper(oid), 1),
		strings.Replace(ok, "sha256:", "sha1:", 1),
		"version https://git-lfs.github.com/spec/v1\nsize 12\n",
	} {
		if _, good := parsePointer([]byte(bad)); good {
			t.Errorf("accepted %q", bad)
		}
	}
}
