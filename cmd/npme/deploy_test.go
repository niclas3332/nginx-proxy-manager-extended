package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/tlsself"
)

type recorded struct {
	method, path, query, auth, ctype, agent string
	body                                    []byte
}

func TestDeployCommand(t *testing.T) {
	var mu sync.Mutex
	var got []recorded
	fail := ""
	setFail := func(c string) { mu.Lock(); fail = c; mu.Unlock() }
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(got) }
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, recorded{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"),
			r.Header.Get("Content-Type"), r.Header.Get("User-Agent"), b})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		f := fail
		mu.Unlock()
		switch {
		case f != "":
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(422)
			_ = json.NewEncoder(w).Encode(map[string]string{"detail": "index.html is missing.", "code": f, "hint": "Put index.html at the top."})
		case r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"versions":[{"id":"v2id","number":2,"label":"b","files":3,"size_bytes":10,"active":true,"previous":false},`+
				`{"id":"v1id","number":1,"label":"","files":2,"size_bytes":5,"active":false,"previous":true}]}`)
		case strings.HasSuffix(r.URL.Path, "/versions"), r.URL.Path == "/api/deploy":
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"version":{"id":"v3id","number":3,"files":1,"size_bytes":7},"activated":true,"dry_run":false,"urls":["https://example.test/"]}`)
		default:
			_, _ = io.WriteString(w, `{"version":{"id":"v1id","number":1},"activated":true}`)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>hi</h1>"), 0o644))
	must(os.MkdirAll(filepath.Join(dir, ".git"), 0o755))
	must(os.WriteFile(filepath.Join(dir, ".git", "config"), []byte("x"), 0o644))
	must(os.WriteFile(filepath.Join(dir, ".DS_Store"), []byte("x"), 0o644))

	tokenFile := filepath.Join(t.TempDir(), "token")
	must(os.WriteFile(tokenFile, []byte("npme_file\n"), 0o600))
	fp := tlsself.Fingerprint(srv.Certificate().Raw)

	run := func(env map[string]string, args ...string) (string, error) {
		var out bytes.Buffer
		err := deploy(context.Background(), func(k string) string { return env[k] }, args, &out)
		return out.String(), err
	}
	env := map[string]string{"NPME_TOKEN": "npme_x", "NPME_URL": srv.URL}
	last := func() recorded {
		mu.Lock()
		defer mu.Unlock()
		return got[len(got)-1]
	}

	// No trust option: the self-signed certificate is rejected.
	if _, err := run(env, "--site", "shop", dir); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("without --insecure/--fingerprint: %v", err)
	}
	if count() != 0 {
		t.Fatal("a request reached the server without trust")
	}

	// Folder upload with --fingerprint (colons and case do not matter).
	out, err := run(env, "--site", "shop", "--fingerprint", strings.ToLower(strings.ReplaceAll(fp, ":", "")), "--label", "v 1", dir)
	if err != nil {
		t.Fatal(err)
	}
	r := last()
	if r.method != "POST" || r.path != "/api/v1/sites/shop/versions" || r.auth != "Bearer npme_x" ||
		r.ctype != "application/octet-stream" || !strings.HasPrefix(r.agent, "npme-cli/") {
		t.Fatalf("request: %+v", r)
	}
	if !strings.Contains(r.query, "activate=true") || !strings.Contains(r.query, "label=v+1") {
		t.Fatalf("query: %s", r.query)
	}
	if !strings.Contains(out, "3") || !strings.Contains(out, "https://example.test/") {
		t.Fatalf("output: %q", out)
	}
	gz, err := gzip.NewReader(bytes.NewReader(r.body))
	must(err)
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		must(err)
		names = append(names, h.Name)
	}
	if len(names) != 1 || names[0] != "index.html" {
		t.Fatalf("archive entries: %v", names)
	}

	// --lockfile: added as .npme/<name>; archives and unknown names are errors.
	lock := filepath.Join(t.TempDir(), "package-lock.json")
	must(os.WriteFile(lock, []byte(`{"lockfileVersion":3}`), 0o644))
	if _, err := run(env, "--site", "shop", "--insecure", "--lockfile", lock, dir); err != nil {
		t.Fatal(err)
	}
	gz, err = gzip.NewReader(bytes.NewReader(last().body))
	must(err)
	tr = tar.NewReader(gz)
	content := ""
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		must(err)
		if h.Name == ".npme/package-lock.json" {
			b, _ := io.ReadAll(tr)
			content = string(b)
		}
	}
	if content != `{"lockfileVersion":3}` {
		t.Fatalf("lockfile in the archive: %q", content)
	}
	archive := filepath.Join(t.TempDir(), "site.tar.gz")
	must(os.WriteFile(archive, []byte("x"), 0o644))
	if _, err := run(env, "--site", "shop", "--insecure", "--lockfile", lock, archive); err == nil || !strings.Contains(err.Error(), "works with a directory") {
		t.Fatalf("--lockfile with an archive: %v", err)
	}
	notes := filepath.Join(t.TempDir(), "notes.txt")
	must(os.WriteFile(notes, []byte("x"), 0o644))
	if _, err := run(env, "--site", "shop", "--insecure", "--lockfile", notes, dir); err == nil || !strings.Contains(err.Error(), "package-lock.json") {
		t.Fatalf("--lockfile notes.txt: %v", err)
	}

	// Token file, wrong fingerprint, missing token.
	if _, err := run(map[string]string{"NPME_URL": srv.URL}, "--site", "shop", "--insecure", "--token-file", tokenFile, dir); err != nil {
		t.Fatal(err)
	}
	if last().auth != "Bearer npme_file" {
		t.Fatalf("token file: %q", last().auth)
	}
	n := count()
	if _, err := run(env, "--site", "shop", "--fingerprint", strings.Repeat("00", 32), dir); err == nil || count() != n {
		t.Fatalf("wrong fingerprint: %v", err)
	}
	if _, err := run(map[string]string{"NPME_URL": srv.URL}, "--site", "shop", "--insecure", dir); err == nil ||
		!strings.Contains(err.Error(), "set NPME_TOKEN or --token-file") {
		t.Fatalf("no token: %v", err)
	}

	// Public deploy endpoint.
	if _, err := run(map[string]string{"NPME_TOKEN": "npme_x"}, "--insecure", "--deploy-url", srv.URL+"/api/deploy", "--site", "shop", dir); err != nil {
		t.Fatal(err)
	}
	if r := last(); r.path != "/api/deploy" || !strings.Contains(r.query, "site=shop") {
		t.Fatalf("deploy url request: %+v", r)
	}

	// Symlink: error names it, nothing is sent.
	must(os.Symlink("/etc/hosts", filepath.Join(dir, "link.txt")))
	n = count()
	if _, err := run(env, "--site", "shop", "--insecure", dir); err == nil || !strings.Contains(err.Error(), "link.txt") || count() != n {
		t.Fatalf("symlink: %v", err)
	}
	must(os.Remove(filepath.Join(dir, "link.txt")))

	// List, activate, rollback.
	out, err = run(env, "--site", "shop", "--insecure", "--list")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "live") || !strings.Contains(lines[1], "previous") {
		t.Fatalf("list output: %q", out)
	}
	if _, err := run(env, "--site", "shop", "--insecure", "--activate-version", "1"); err != nil || last().path != "/api/v1/sites/shop/versions/1/activate" {
		t.Fatalf("activate: %v %+v", err, last())
	}
	if _, err := run(env, "--site", "shop", "--insecure", "--rollback"); err != nil || last().path != "/api/v1/sites/shop/rollback" {
		t.Fatalf("rollback: %v %+v", err, last())
	}

	// Problem output.
	setFail("site_archive_invalid")
	_, err = run(env, "--site", "shop", "--insecure", dir)
	if err == nil || !strings.Contains(err.Error(), "(site_archive_invalid)") || !strings.Contains(err.Error(), "Put index.html at the top.") {
		t.Fatalf("problem: %v", err)
	}

	// Plain http: refused for a remote host without --allow-http, fine for loopback; --deploy-url needs an upload.
	n = count()
	_, err = run(env, "--site", "shop", "--url", "http://example.test:8081", "--list")
	if err == nil || !strings.Contains(err.Error(), "--allow-http") || count() != n {
		t.Fatalf("http to a remote host: %v", err)
	}
	if _, err = run(env, "--site", "shop", "--url", "http://127.0.0.1:1", "--list"); err == nil || strings.Contains(err.Error(), "--allow-http") {
		t.Fatalf("loopback http must pass the address check (and fail to connect): %v", err)
	}
	if _, err = run(env, "--site", "shop", "--insecure", "--deploy-url", srv.URL+"/api/deploy", "--list"); err == nil || !strings.Contains(err.Error(), "--deploy-url") {
		t.Fatalf("--deploy-url with --list: %v", err)
	}

	// A pack error (unreadable file) aborts the upload: the server never sees a complete archive.
	setFail("")
	bad := t.TempDir()
	must(os.WriteFile(filepath.Join(bad, "index.html"), []byte("x"), 0o644))
	must(os.WriteFile(filepath.Join(bad, "secret.txt"), []byte("x"), 0o000))
	n = count()
	_, err = run(env, "--site", "shop", "--insecure", bad)
	if err == nil {
		t.Fatal("unreadable file: no error")
	}
	if count() > n {
		r := last()
		if gz, gerr := gzip.NewReader(bytes.NewReader(r.body)); gerr == nil {
			if _, cerr := io.Copy(io.Discard, gz); cerr == nil {
				t.Fatal("server received a complete archive")
			}
		}
	}

	// --site and --app together, and --app with a site-only mode.
	if _, err := run(env, "--site", "x", "--app", "y", "--insecure", dir); err == nil || !strings.Contains(err.Error(), "use --site or --app") {
		t.Fatalf("--site with --app: %v", err)
	}
	if _, err := run(env, "--app", "shop", "--insecure", "--list"); err == nil || !strings.Contains(err.Error(), "--app only supports an upload") {
		t.Fatalf("--app --list: %v", err)
	}
}

func TestDeployApp(t *testing.T) {
	appPollInterval = 5 * time.Millisecond
	var mu sync.Mutex
	var reqs []recorded
	stage, versionStatus := "done", "ready"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqs = append(reqs, recorded{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, body: b})
		st, vs := stage, versionStatus
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		started, finished := "2026-12-17T10:00:00Z", "2026-12-17T10:00:42Z"
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/deploy":
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"version":{"id":"v4id","number":4,"label":"rel"},"deploy":{"version_id":"v4id","stage":"`+st+`","started_at":"`+started+`","finished_at":"`+finished+`"},"dry_run":false}`)
		case r.Method == http.MethodPost:
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"version":{"id":"v4id","number":4,"label":"rel","status":"building"},"dry_run":false}`)
		case strings.HasSuffix(r.URL.Path, "/build-log"):
			_, _ = io.WriteString(w, `{"log":"step 1\nnpm ERR! boom\n","truncated":false}`)
		case strings.HasSuffix(r.URL.Path, "/versions"):
			_, _ = io.WriteString(w, `{"versions":[{"id":"v4id","number":4,"label":"rel","status":"`+vs+`"}]}`)
		default:
			fin := `,"finished_at":"` + finished + `"`
			_, _ = io.WriteString(w, `{"app":{"port":20003,"deploy":{"version_id":"v4id","stage":"`+st+`","error":"build failed","started_at":"`+started+`"`+fin+`}}}`)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"NPME_TOKEN": "npme_x", "NPME_URL": srv.URL}
	run := func(args ...string) (string, error) {
		mu.Lock()
		reqs = nil
		mu.Unlock()
		var out bytes.Buffer
		err := deploy(context.Background(), func(k string) string { return env[k] }, append([]string{"--insecure"}, args...), &out)
		return out.String(), err
	}
	gets := func() int {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, r := range reqs {
			if r.method == http.MethodGet {
				n++
			}
		}
		return n
	}

	out, err := run("--app", "shop", dir)
	if err != nil {
		t.Fatal(err)
	}
	if reqs[0].method != "POST" || reqs[0].path != "/api/v1/apps/shop/versions" || !strings.Contains(reqs[0].query, "activate=true") {
		t.Fatalf("upload request: %+v", reqs[0])
	}
	if want := `Deployed version 4 ("rel") of app shop: built in 42s, live on port 20003.`; strings.TrimSpace(out) != want {
		t.Fatalf("output %q", out)
	}

	mu.Lock()
	stage, versionStatus = "failed", "failed"
	mu.Unlock()
	if _, err = run("--app", "shop", dir); err == nil || !strings.Contains(err.Error(), "npm ERR! boom") {
		t.Fatalf("failed build: %v", err)
	}

	if out, err = run("--app", "shop", "--no-wait", dir); err != nil || gets() != 0 || !strings.Contains(out, "Uploaded version 4") {
		t.Fatalf("--no-wait: %v %d %q", err, gets(), out)
	}

	mu.Lock()
	stage, versionStatus = "done", "ready"
	mu.Unlock()
	out, err = run("--app", "shop", "--deploy-url", srv.URL+"/api/deploy", dir)
	if err != nil || gets() != 0 || len(reqs) != 1 || !strings.Contains(reqs[0].query, "wait=true") || !strings.Contains(reqs[0].query, "app=shop") {
		t.Fatalf("--deploy-url: %v %+v", err, reqs)
	}
	if !strings.Contains(out, "Deployed version 4") {
		t.Fatalf("output %q", out)
	}
}

// TestDeployInstance: --instance goes through the controller's proxy with --url (the name resolved to the ID) and
// adds instance= to the deploy endpoint's query with --deploy-url.
func TestDeployInstance(t *testing.T) {
	var mu sync.Mutex
	var reqs []recorded
	role := "controller"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqs = append(reqs, recorded{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, body: b})
		ro := role
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/fleet/instances":
			_, _ = io.WriteString(w, `{"role":"`+ro+`","local":{"id":"local","name":"ctl"},"instances":[{"id":"i-1","name":"edge"},{"id":"edge","name":"other"}]}`)
		case strings.HasSuffix(r.URL.Path, "/apps/shop/versions") || strings.Contains(r.URL.RawQuery, "app=shop"):
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"version":{"id":"v4id","number":4},"deploy":{"version_id":"v4id","stage":"done"},"dry_run":false}`)
		default:
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"version":{"id":"v3id","number":3,"files":1,"size_bytes":7},"activated":true,"dry_run":false,"urls":[]}`)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>hi</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"NPME_TOKEN": "npme_x", "NPME_URL": srv.URL}
	run := func(args ...string) error {
		mu.Lock()
		reqs = nil
		mu.Unlock()
		return deploy(context.Background(), func(k string) string { return env[k] }, append([]string{"--insecure"}, args...), io.Discard)
	}
	lastReq := func() recorded { mu.Lock(); defer mu.Unlock(); return reqs[len(reqs)-1] }

	// --url: the instance's name and its ID both resolve to the ID (an ID wins over a name)
	for ref, id := range map[string]string{"edge": "edge", "i-1": "i-1", "other": "edge"} {
		if err := run("--instance", ref, "--site", "shop", dir); err != nil {
			t.Fatal(err)
		}
		if r := lastReq(); r.method != "POST" || r.path != "/api/v1/fleet/instances/"+id+"/api/v1/sites/shop/versions" {
			t.Fatalf("--instance %s: %+v", ref, r)
		} else if !strings.Contains(r.query, "source=push") {
			t.Fatalf("--instance %s: query %q lacks source=push", ref, r.query)
		}
	}
	if err := run("--instance", "i-1", "--site", "shop", "--list"); err != nil || lastReq().path != "/api/v1/fleet/instances/i-1/api/v1/sites/shop/versions" {
		t.Fatalf("--list: %v %+v", err, lastReq())
	}
	if err := run("--instance", "i-1", "--app", "shop", "--no-wait", dir); err != nil || lastReq().path != "/api/v1/fleet/instances/i-1/api/v1/apps/shop/versions" {
		t.Fatalf("--app: %v %+v", err, lastReq())
	}
	if !strings.Contains(lastReq().query, "source=push") {
		t.Fatalf("--app query lacks source=push: %+v", lastReq())
	}

	// --deploy-url: the controller's deploy endpoint gets instance=
	if err := run("--instance", "edge", "--site", "shop", "--deploy-url", srv.URL+"/api/deploy", dir); err != nil {
		t.Fatal(err)
	}
	if r := lastReq(); r.path != "/api/deploy" || !strings.Contains(r.query, "instance=edge") || !strings.Contains(r.query, "site=shop") || len(reqs) != 1 {
		t.Fatalf("--deploy-url site: %+v", r)
	}
	if err := run("--instance", "edge", "--app", "shop", "--deploy-url", srv.URL+"/api/deploy", dir); err != nil {
		t.Fatal(err)
	}
	if r := lastReq(); r.path != "/api/deploy" || !strings.Contains(r.query, "instance=edge") || !strings.Contains(r.query, "app=shop") ||
		!strings.Contains(r.query, "wait=true") {
		t.Fatalf("--deploy-url app: %+v", r)
	}

	if err := run("--instance", "nope", "--site", "shop", dir); err == nil || !strings.Contains(err.Error(), `no instance "nope"`) {
		t.Fatalf("unknown instance: %v", err)
	}
	if err := run("--instance", "", "--site", "shop", dir); err == nil || !strings.Contains(err.Error(), "--instance needs") {
		t.Fatalf("empty instance: %v", err)
	}
	mu.Lock()
	role = "off"
	mu.Unlock()
	if err := run("--instance", "edge", "--site", "shop", dir); err == nil || !strings.Contains(err.Error(), "fleet controller") || len(reqs) != 1 {
		t.Fatalf("no controller: %v", err)
	}
}
