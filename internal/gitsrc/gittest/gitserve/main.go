// Command gitserve is a test tool for the end-to-end tests (make gitserve-up), never part of the image: it turns
// every fixture folder into a bare repository <root>/<name>.git with one commit on main and serves the bare
// repositories read-only over HTTP with the test machine's git http-backend.
//
//	go run ./internal/gitsrc/gittest/gitserve -root <tmp dir> -fixtures web/e2e/fixtures/git -listen 127.0.0.1:18190
//
// -listen takes several addresses separated by commas (make gitserve-up adds the Docker bridge gateway on Linux, so
// the test containers reach it without the port being open on other networks).
//
// POST /_fixture/<name>/commit adds a commit on main that changes CHANGES.txt and answers {"sha": "<new head>"};
// with ?branch=<name> the commit goes to that branch (created from main when it does not exist).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	gitBin   string
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	branchRe = regexp.MustCompile(`^[a-z0-9][a-z0-9/-]*$`)
	commits  sync.Mutex
)

// gitEnv isolates the git binary from the machine's configuration (signing, hooks, identity).
func gitEnv() []string {
	return append(os.Environ(),
		"GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Octo Dev", "GIT_AUTHOR_EMAIL=dev@example.test",
		"GIT_COMMITTER_NAME=Octo Dev", "GIT_COMMITTER_EMAIL=dev@example.test",
	)
}

func git(dir string, args ...string) (string, error) {
	cmd := exec.Command(gitBin, args...)
	cmd.Dir = dir
	cmd.Env = gitEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %w\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out)), nil
}

// copyTree copies the regular files and folders of src into dst and keeps the executable bits.
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o755)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s: only regular files are supported", p)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, data, info.Mode().Perm())
	})
}

// makeRepo creates <root>/<name>.git from the fixture folder src.
func makeRepo(root, name, src string) error {
	work := filepath.Join(root, ".work", name)
	if err := copyTree(src, work); err != nil {
		return err
	}
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "-A"}, {"commit", "-q", "-m", "Initial commit"}} {
		if _, err := git(work, args...); err != nil {
			return err
		}
	}
	_, err := git(root, "clone", "-q", "--bare", work, filepath.Join(root, name+".git"))
	return err
}

// commit adds a commit on branch of <root>/<name>.git that changes CHANGES.txt and returns the new head. A branch
// that does not exist is created from main.
func commit(root, name, branch string) (string, error) {
	commits.Lock()
	defer commits.Unlock()
	bare := filepath.Join(root, name+".git")
	if _, err := os.Stat(bare); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(filepath.Join(root, ".work"), "commit-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	if _, err := git(root, "clone", "-q", "-b", "main", bare, tmp); err != nil {
		return "", err
	}
	if branch != "main" {
		start := "main"
		if _, err := git(tmp, "rev-parse", "--verify", "-q", "origin/"+branch); err == nil {
			start = "origin/" + branch
		}
		if _, err := git(tmp, "checkout", "-q", "-b", branch, start); err != nil {
			return "", err
		}
	}
	line := fmt.Sprintf("change at %s\n", time.Now().UTC().Format(time.RFC3339Nano))
	f, err := os.OpenFile(filepath.Join(tmp, "CHANGES.txt"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(line)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	for _, args := range [][]string{{"add", "CHANGES.txt"}, {"commit", "-q", "-m", "Update CHANGES.txt"}, {"push", "-q", "origin", branch}} {
		if _, err := git(tmp, args...); err != nil {
			return "", err
		}
	}
	return git(tmp, "rev-parse", "HEAD")
}

func main() {
	root := flag.String("root", "", "folder for the bare repositories (created, must be empty)")
	fixtures := flag.String("fixtures", "web/e2e/fixtures/git", "folder with one sub-folder per repository")
	listen := flag.String("listen", "127.0.0.1:18190", "listen addresses, separated by commas")
	flag.Parse()
	if *root == "" {
		log.Fatal("gitserve: -root is required")
	}
	var err error
	if gitBin, err = exec.LookPath("git"); err != nil {
		log.Fatalf("gitserve: %v", err)
	}
	if err := os.MkdirAll(*root, 0o755); err != nil {
		log.Fatal(err)
	}
	if *root, err = filepath.Abs(*root); err != nil {
		log.Fatal(err)
	}
	entries, err := os.ReadDir(*fixtures)
	if err != nil {
		log.Fatal(err)
	}
	for _, e := range entries {
		if !e.IsDir() || !nameRe.MatchString(e.Name()) {
			continue
		}
		if err := makeRepo(*root, e.Name(), filepath.Join(*fixtures, e.Name())); err != nil {
			log.Fatalf("gitserve: %s: %v", e.Name(), err)
		}
		log.Printf("gitserve: %s.git", e.Name())
	}

	backend := &cgi.Handler{Path: gitBin, Args: []string{"http-backend"},
		Env: []string{"GIT_PROJECT_ROOT=" + *root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1"}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /_fixture/{name}/commit", func(w http.ResponseWriter, r *http.Request) {
		name, branch := r.PathValue("name"), r.URL.Query().Get("branch")
		if branch == "" {
			branch = "main"
		}
		if !nameRe.MatchString(name) || !branchRe.MatchString(branch) {
			http.NotFound(w, r)
			return
		}
		sha, err := commit(*root, name, branch)
		if errors.Is(err, fs.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			log.Printf("gitserve: commit %s: %v", name, err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"sha": sha})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Read-only: no pushes.
		if strings.HasSuffix(r.URL.Path, "/git-receive-pack") || r.URL.Query().Get("service") == "git-receive-pack" {
			http.Error(w, "read-only", http.StatusForbidden)
			return
		}
		backend.ServeHTTP(w, r)
	})
	addrs := strings.Split(*listen, ",")
	errc := make(chan error, len(addrs))
	for _, a := range addrs {
		a = strings.TrimSpace(a)
		ln, err := net.Listen("tcp", a)
		if err != nil {
			log.Fatalf("gitserve: listen on %s: %v", a, err)
		}
		log.Printf("gitserve: listening on %s", a)
		go func() { errc <- http.Serve(ln, mux) }()
	}
	log.Fatal(<-errc)
}
