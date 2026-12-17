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
}
