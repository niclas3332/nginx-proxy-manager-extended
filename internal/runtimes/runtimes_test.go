package runtimes

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

type tarEntry struct {
	name, body, link string
	mode             int64
	dir              bool
}

func tarGz(t *testing.T, ents ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range ents {
		h := &tar.Header{Name: e.name, Mode: e.mode, Size: int64(len(e.body)), Typeflag: tar.TypeReg}
		switch {
		case e.dir:
			h.Typeflag, h.Size = tar.TypeDir, 0
		case e.link != "":
			h.Typeflag, h.Linkname, h.Size = tar.TypeSymlink, e.link, 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func TestRuntimes(t *testing.T) {
	var embedded Catalog
	if err := json.Unmarshal(DefaultCatalog, &embedded); err != nil || len(embedded.PHP) != 3 || embedded.Composer.SHA256 == "" {
		t.Fatalf("embedded catalog: %v %+v", err, embedded)
	}

	top := "node-v26.15.0-linux-x64/"
	nodeTar := tarGz(t,
		tarEntry{name: top, dir: true, mode: 0o755},
		tarEntry{name: top + "bin/node", body: "#!/bin/sh\n", mode: 0o755},
		tarEntry{name: top + "lib/node_modules/npm/bin/npm-cli.js", body: "// npm\n", mode: 0o755},
		tarEntry{name: top + "bin/npm", link: "../lib/node_modules/npm/bin/npm-cli.js"},
	)
	cliTar := tarGz(t, tarEntry{name: "php", body: "php binary", mode: 0o755})
	fpmTar := tarGz(t, tarEntry{name: "php-fpm", body: "php-fpm binary", mode: 0o755})
	composer := []byte("composer phar")
	key := testNodeKey(t, time.Now(), 0)
	sumsBody := func(mode string) []byte {
		h := sum(nodeTar)
		if mode == "wronghash" {
			h = strings.Repeat("ab", 32)
		}
		return fmt.Appendf(nil, "%s  node-v26.15.0-darwin-arm64.tar.gz\n%s  node-v26.15.0-linux-x64.tar.gz\n", strings.Repeat("cd", 32), h)
	}
	sigs := map[bool][]byte{false: signNodeSums(t, key, sumsBody("ok"), time.Now()), true: signNodeSums(t, key, sumsBody("wronghash"), time.Now())}

	var (
		mu       sync.Mutex
		nodeMode = "ok" // ok | wronghash | redirect | short
		release  = make(chan struct{})
	)
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		mode := nodeMode
		mu.Unlock()
		switch r.URL.Path {
		case "/dist/index.json":
			fmt.Fprint(w, `[{"version":"v27.0.0-alpha.0.3.0","lts":false,"files":["linux-x64","linux-arm64"]},
				{"version":"v26.15.0","lts":"Example","files":["linux-x64","linux-arm64","win-x64-zip"]},
				{"version":"v18.20.0","lts":"Hydrogen","files":["linux-x64","linux-arm64"]}]`)
		case "/dist/v26.15.0/SHASUMS256.txt":
			w.Write(sumsBody(mode))
		case "/dist/v26.15.0/SHASUMS256.txt.sig":
			w.Write(sigs[mode == "wronghash"])
		case "/dist/v26.15.0/node-v26.15.0-linux-x64.tar.gz":
			switch mode {
			case "redirect":
				http.Redirect(w, r, "http://"+r.Host+r.URL.Path, http.StatusFound)
			case "short":
				w.Header().Set("Content-Length", fmt.Sprint(len(nodeTar)))
				w.Write(nodeTar[:len(nodeTar)/2])
			default:
				w.Write(nodeTar)
			}
		case "/php/cli.tar.gz":
			w.Write(cliTar)
		case "/php/fpm.tar.gz":
			w.Write(fpmTar)
		case "/php/slow.tar.gz":
			<-release
			w.Write(cliTar)
		case "/composer.phar":
			w.Write(composer)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	file := func(path string, body []byte) CatalogFile {
		return CatalogFile{URL: srv.URL + path, SHA256: sum(body), Size: int64(len(body))}
	}
	bad := file("/php/fpm.tar.gz", fpmTar)
	bad.SHA256 = strings.Repeat("ef", 32)
	cat, err := json.Marshal(Catalog{
		PHP: []CatalogPHP{
			{Version: "8.4.23", Files: map[string]CatalogPHPFiles{"amd64": {CLI: file("/php/cli.tar.gz", cliTar), FPM: file("/php/fpm.tar.gz", fpmTar)}}},
			{Version: "8.4.0", Files: map[string]CatalogPHPFiles{"amd64": {CLI: file("/php/cli.tar.gz", cliTar), FPM: bad}}},
			{Version: "8.3.0", Files: map[string]CatalogPHPFiles{"amd64": {CLI: file("/php/slow.tar.gz", cliTar), FPM: file("/php/fpm.tar.gz", fpmTar)}}},
		},
		Composer: CatalogComposer{Version: "2.11.4", URL: srv.URL + "/composer.phar", SHA256: sum(composer)},
	})
	if err != nil {
		t.Fatal(err)
	}

	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		dir := filepath.Join(t.TempDir(), "runtimes")
		m := New(Options{Dir: dir, Store: s, HTTP: srv.Client(), NodeBaseURL: srv.URL + "/dist", Catalog: cat, Arch: "amd64",
			NodeKeys: openpgp.EntityList{key}, Version: "test", Now: func() time.Time { return time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC) }})

		avail, err := m.Available(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		var node []Available
		for _, a := range avail {
			if a.Kind == KindNode {
				node = append(node, a)
			}
		}
		if len(node) != 1 || node[0].Version != "26.15.0" || node[0].LTS != "Example" {
			t.Fatalf("node versions: %+v", node)
		}

		status := func(kind Kind, version string) Installed {
			t.Helper()
			m.Wait()
			list, err := m.List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, in := range list {
				if in.Kind == kind && in.Version == version {
					return in
				}
			}
			t.Fatalf("%s %s not listed: %+v", kind, version, list)
			return Installed{}
		}
		tmpEmpty := func() {
			t.Helper()
			ents, err := os.ReadDir(filepath.Join(dir, ".tmp"))
			if err != nil || len(ents) != 0 {
				t.Fatalf(".tmp: %v %v", ents, err)
			}
		}
		setMode := func(mode string) {
			mu.Lock()
			nodeMode = mode
			mu.Unlock()
		}

		for _, mode := range []string{"wronghash", "redirect", "short"} {
			setMode(mode)
			if err := m.Install(ctx, KindNode, "26.15.0"); err != nil {
				t.Fatal(err)
			}
			in := status(KindNode, "26.15.0")
			if in.Status != StatusFailed || in.Error == "" || (mode == "wronghash" && !strings.Contains(in.Error, "checksum")) ||
				(mode == "redirect" && !strings.Contains(in.Error, "https")) {
				t.Fatalf("%s: %+v", mode, in)
			}
			if _, err := os.Lstat(filepath.Join(dir, "node", "26.15.0")); !os.IsNotExist(err) {
				t.Fatalf("%s: runtime dir exists: %v", mode, err)
			}
			if _, ok := m.Dir(KindNode, "26.15.0"); ok {
				t.Fatalf("%s: Dir reports a failed runtime", mode)
			}
			tmpEmpty()
		}

		setMode("ok")
		if err := m.Install(ctx, KindNode, "26.15.0"); err != nil {
			t.Fatal(err)
		}
		if in := status(KindNode, "26.15.0"); in.Status != StatusInstalled || in.Arch != "amd64" || in.SizeBytes == 0 {
			t.Fatalf("node: %+v", in)
		}
		nodeDir, ok := m.Dir(KindNode, "26.15.0")
		if !ok || nodeDir != filepath.Join(dir, "node", "26.15.0") {
			t.Fatalf("Dir: %q %v", nodeDir, ok)
		}
		if fi, err := os.Stat(filepath.Join(nodeDir, "bin", "node")); err != nil || fi.Mode().Perm() != 0o755 {
			t.Fatalf("bin/node: %v %v", fi, err)
		}
		if fi, err := os.Lstat(filepath.Join(nodeDir, "bin", "npm")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("bin/npm: %v %v", fi, err)
		}
		tmpEmpty()
		if err := m.Install(ctx, KindNode, "18.20.0"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("old node: %v", err)
		}

		if err := m.Install(ctx, KindPHP, "8.4.23"); err != nil {
			t.Fatal(err)
		}
		if in := status(KindPHP, "8.4.23"); in.Status != StatusInstalled {
			t.Fatalf("php: %+v", in)
		}
		phpDir, _ := m.Dir(KindPHP, "8.4.23")
		for _, f := range []string{"bin/php", "bin/php-fpm", "lib/composer.phar", "bin/composer"} {
			if _, err := os.Stat(filepath.Join(phpDir, f)); err != nil {
				t.Fatal(err)
			}
		}
		wrapper, err := os.ReadFile(filepath.Join(phpDir, "bin", "composer"))
		fi, _ := os.Stat(filepath.Join(phpDir, "bin", "composer"))
		if err != nil || fi.Mode().Perm() != 0o755 || !strings.Contains(string(wrapper), "composer.phar") {
			t.Fatalf("bin/composer: %q %v", wrapper, err)
		}

		if err := m.Install(ctx, KindPHP, "8.4.0"); err != nil {
			t.Fatal(err)
		}
		if in := status(KindPHP, "8.4.0"); in.Status != StatusFailed || !strings.Contains(in.Error, "checksum") {
			t.Fatalf("php hash mismatch: %+v", in)
		}
		if _, err := os.Lstat(filepath.Join(dir, "php", "8.4.0")); !os.IsNotExist(err) {
			t.Fatalf("php 8.4.0 dir exists: %v", err)
		}
		tmpEmpty()

		if err := m.Install(ctx, KindPHP, "8.3.0"); err != nil {
			t.Fatal(err)
		}
		if err := m.Install(ctx, KindNode, "26.15.0"); !errors.Is(err, ErrBusy) {
			t.Fatalf("second install: %v", err)
		}
		release <- struct{}{}
		if in := status(KindPHP, "8.3.0"); in.Status != StatusInstalled {
			t.Fatalf("php 8.3.0: %+v", in)
		}

		if err := m.Delete(ctx, KindNode, "26.15.0", func(Kind, string) []string { return []string{"shop"} }); !errors.Is(err, ErrInUse) {
			t.Fatalf("delete in use: %v", err)
		}
		if err := m.Delete(ctx, KindNode, "26.15.0", func(Kind, string) []string { return nil }); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(nodeDir); !os.IsNotExist(err) {
			t.Fatalf("deleted runtime dir: %v", err)
		}
		if _, ok := m.Dir(KindNode, "26.15.0"); ok {
			t.Fatal("Dir after delete")
		}
	})
}

// testNodeKey creates a signing key made at created; lifetime 0 = the key never expires.
func testNodeKey(t *testing.T, created time.Time, lifetime time.Duration) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity("Node.js test releaser", "", "releaser@example.com", &packet.Config{
		Algorithm: packet.PubKeyAlgoEdDSA, Time: func() time.Time { return created }, KeyLifetimeSecs: uint32(lifetime / time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// signNodeSums returns a detached binary signature of sums made at at (like SHASUMS256.txt.sig).
func signNodeSums(t *testing.T, e *openpgp.Entity, sums []byte, at time.Time) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := openpgp.DetachSign(&buf, e, bytes.NewReader(sums), &packet.Config{Time: func() time.Time { return at }}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestNodeSignature(t *testing.T) {
	nodeTar := tarGz(t, tarEntry{name: "node-v26.15.0-linux-x64/bin/node", body: "#!/bin/sh\n", mode: 0o755})
	sums := fmt.Appendf(nil, "%s  node-v26.15.0-linux-x64.tar.gz\n", sum(nodeTar))
	key, other := testNodeKey(t, time.Now(), 0), testNodeKey(t, time.Now(), 0)
	sigs := map[string][]byte{
		"good":     signNodeSums(t, key, sums, time.Now()),
		"otherkey": signNodeSums(t, other, sums, time.Now()),
		"changed":  signNodeSums(t, key, sums, time.Now()),
	}
	var (
		mu   sync.Mutex
		mode string
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		md := mode
		mu.Unlock()
		switch r.URL.Path {
		case "/dist/index.json":
			fmt.Fprint(w, `[{"version":"v26.15.0","lts":false,"files":["linux-x64"]}]`)
		case "/dist/v26.15.0/SHASUMS256.txt":
			if md == "changed" {
				w.Write(append([]byte("# changed\n"), sums...))
				return
			}
			w.Write(sums)
		case "/dist/v26.15.0/SHASUMS256.txt.sig":
			if md == "nosig" {
				http.NotFound(w, r)
				return
			}
			w.Write(sigs[md])
		case "/dist/v26.15.0/node-v26.15.0-linux-x64.tar.gz":
			w.Write(nodeTar)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		m := New(Options{Dir: filepath.Join(t.TempDir(), "runtimes"), Store: s, HTTP: srv.Client(), NodeBaseURL: srv.URL + "/dist",
			Arch: "amd64", NodeKeys: openpgp.EntityList{key}, Version: "test"})
		install := func(md string) Installed {
			t.Helper()
			mu.Lock()
			mode = md
			mu.Unlock()
			if err := m.Install(ctx, KindNode, "26.15.0"); err != nil {
				t.Fatal(err)
			}
			m.Wait()
			list, err := m.List(ctx)
			if err != nil || len(list) != 1 {
				t.Fatalf("list: %+v %v", list, err)
			}
			return list[0]
		}
		const unsigned = "SHASUMS256.txt of Node.js 26.15.0 is not signed by a Node.js release key. Update npme to get new release keys."
		for _, md := range []string{"otherkey", "changed", "nosig"} {
			if in := install(md); in.Status != StatusFailed || in.Error != unsigned {
				t.Fatalf("%s: %+v", md, in)
			}
		}
		if in := install("good"); in.Status != StatusInstalled {
			t.Fatalf("good: %+v", in)
		}
	})
}

func TestNodeSignatureExpiredKey(t *testing.T) {
	created := time.Now().Add(-48 * time.Hour)
	sums := []byte("0000  node-v20.0.0-linux-x64.tar.gz\n")

	// The key expired 47 hours ago; the release was signed while it was valid. The check runs now (2 days later).
	key := testNodeKey(t, created, time.Hour)
	sig := signNodeSums(t, key, sums, created.Add(10*time.Minute))
	if err := verifyNodeSums(openpgp.EntityList{key}, sums, sig); err != nil {
		t.Fatalf("expired key: %v", err)
	}

	// A signature made after the key expired never verifies (go-crypto refuses to sign with an expired key, so the
	// lifetime is hidden while signing).
	ident := key.Identities["Node.js test releaser <releaser@example.com>"]
	lt := ident.SelfSignature.KeyLifetimeSecs
	ident.SelfSignature.KeyLifetimeSecs = nil
	late := signNodeSums(t, key, sums, created.Add(2*time.Hour))
	ident.SelfSignature.KeyLifetimeSecs = lt
	if err := verifyNodeSums(openpgp.EntityList{key}, sums, late); err == nil {
		t.Fatal("a signature made after the key expired verified")
	}

	// The releaser extended the key a day after signing: the newest self-signature is younger than the signature.
	later, lifetime := created.Add(24*time.Hour), uint32(30*24*3600)
	ns := *ident.SelfSignature
	ns.CreationTime, ns.KeyLifetimeSecs = later, &lifetime
	if err := ns.SignUserId(ident.UserId.Id, key.PrimaryKey, key.PrivateKey, &packet.Config{Time: func() time.Time { return later }}); err != nil {
		t.Fatal(err)
	}
	ident.SelfSignature = &ns
	if err := verifyNodeSums(openpgp.EntityList{key}, sums, sig); err != nil {
		t.Fatalf("key extended after signing: %v", err)
	}
}

func TestNodeKeyringEmbedded(t *testing.T) {
	keys, err := DefaultNodeKeys()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) < 30 { // make nodekeys printed "wrote 30 keys"
		t.Fatalf("embedded keyring holds %d keys", len(keys))
	}
}
