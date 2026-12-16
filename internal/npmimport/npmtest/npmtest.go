// Package npmtest builds NPM-shaped fixtures for tests. It must not import npmimport.
package npmtest

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

type Pair struct{ Chain, Key string }

// Fixture is NPM data in NPM's own shape: rows per table with NPM column names (JSON columns as JSON text,
// booleans as 0/1), plus certificate files.
type Fixture struct {
	Rows        map[string][]map[string]any
	LetsEncrypt map[int]Pair // archive/npm-<id>/{fullchain,privkey}2.pem
	CustomSSL   map[int]Pair // custom_ssl/npm-<id>/
}

// tableColumns lists NPM's real columns per table, in order.
var tableColumns = []struct {
	name string
	cols []string
}{
	{"proxy_host", []string{"id", "is_deleted", "domain_names", "forward_scheme", "forward_host", "forward_port", "access_list_id", "certificate_id", "ssl_forced", "caching_enabled", "block_exploits", "advanced_config", "meta", "allow_websocket_upgrade", "http2_support", "enabled", "locations", "hsts_enabled", "hsts_subdomains", "trust_forwarded_proto"}},
	{"redirection_host", []string{"id", "is_deleted", "domain_names", "forward_domain_name", "preserve_path", "certificate_id", "ssl_forced", "block_exploits", "advanced_config", "meta", "http2_support", "enabled", "hsts_enabled", "hsts_subdomains", "forward_scheme", "forward_http_code"}},
	{"dead_host", []string{"id", "is_deleted", "domain_names", "certificate_id", "ssl_forced", "advanced_config", "meta", "http2_support", "enabled", "hsts_enabled", "hsts_subdomains"}},
	{"stream", []string{"id", "is_deleted", "incoming_port", "forwarding_host", "forwarding_port", "tcp_forwarding", "udp_forwarding", "enabled", "certificate_id", "meta"}},
	{"access_list", []string{"id", "is_deleted", "name", "meta", "satisfy_any", "pass_auth"}},
	{"access_list_auth", []string{"id", "access_list_id", "username", "password", "meta"}},
	{"access_list_client", []string{"id", "access_list_id", "address", "directive", "meta"}},
	{"certificate", []string{"id", "is_deleted", "provider", "nice_name", "domain_names", "expires_on", "meta"}},
}

func js(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Default returns the standard fixture (example.test domains, documentation address ranges, fake secrets).
func Default(t testing.TB) Fixture {
	t.Helper()
	now := time.Now()
	aChain60, aKey60 := SelfSigned(t, now.Add(60*24*time.Hour), "a.example.test", "www.a.example.test")
	aChain30, aKey30 := SelfSigned(t, now.Add(30*24*time.Hour), "a.example.test", "www.a.example.test")
	dChain, dKey := SelfSigned(t, now.Add(90*24*time.Hour), "d.example.test")
	exp := now.Add(60 * 24 * time.Hour).UTC().Format("2006-01-02 15:04:05")
	return Fixture{
		Rows: map[string][]map[string]any{
			"proxy_host": {
				{"id": 1, "is_deleted": 0, "domain_names": js(t, []string{"a.example.test", "www.a.example.test"}),
					"forward_scheme": "http", "forward_host": "app", "forward_port": 8080, "access_list_id": 1, "certificate_id": 1,
					"ssl_forced": 1, "caching_enabled": 0, "block_exploits": 1, "advanced_config": "include /data/nginx/custom/x.conf;",
					"meta": "{}", "allow_websocket_upgrade": 1, "http2_support": 1, "enabled": 1,
					"locations":    js(t, []map[string]any{{"path": "/api", "forward_scheme": "http", "forward_host": "api/v2", "forward_port": 9000}}),
					"hsts_enabled": 1, "hsts_subdomains": 0, "trust_forwarded_proto": 0},
				{"id": 2, "is_deleted": 0, "domain_names": js(t, []string{"b.example.test"}),
					"forward_scheme": "http", "forward_host": "192.0.2.10", "forward_port": 80, "access_list_id": 0, "certificate_id": 4,
					"ssl_forced": 0, "caching_enabled": 0, "block_exploits": 0, "advanced_config": "", "meta": "{}",
					"allow_websocket_upgrade": 0, "http2_support": 0, "enabled": 0, "locations": "[]",
					"hsts_enabled": 0, "hsts_subdomains": 0, "trust_forwarded_proto": 1},
				{"id": 3, "is_deleted": 1, "domain_names": js(t, []string{"deleted.example.test"}),
					"forward_scheme": "http", "forward_host": "192.0.2.11", "forward_port": 80, "access_list_id": 0, "certificate_id": 0,
					"ssl_forced": 0, "caching_enabled": 0, "block_exploits": 0, "advanced_config": "", "meta": "{}",
					"allow_websocket_upgrade": 0, "http2_support": 0, "enabled": 1, "locations": "[]",
					"hsts_enabled": 0, "hsts_subdomains": 0, "trust_forwarded_proto": 0},
			},
			"redirection_host": {
				{"id": 1, "is_deleted": 0, "domain_names": js(t, []string{"old.example.test"}), "forward_domain_name": "new.example.test",
					"preserve_path": 1, "certificate_id": 0, "ssl_forced": 0, "block_exploits": 1, "advanced_config": "", "meta": "{}",
					"http2_support": 0, "enabled": 1, "hsts_enabled": 0, "hsts_subdomains": 0, "forward_scheme": "$scheme", "forward_http_code": 301},
			},
			"dead_host": {
				{"id": 1, "is_deleted": 0, "domain_names": js(t, []string{"gone.example.test"}), "certificate_id": 0, "ssl_forced": 0,
					"advanced_config": "", "meta": "{}", "http2_support": 0, "enabled": 1, "hsts_enabled": 0, "hsts_subdomains": 0},
			},
			"stream": {
				{"id": 1, "is_deleted": 0, "incoming_port": 2222, "forwarding_host": "198.51.100.5", "forwarding_port": 22,
					"tcp_forwarding": 1, "udp_forwarding": 1, "enabled": 1, "certificate_id": 0, "meta": "{}"},
			},
			"access_list": {
				{"id": 1, "is_deleted": 0, "name": "Home", "meta": "{}", "satisfy_any": 1, "pass_auth": 0},
			},
			"access_list_auth": {
				{"id": 1, "access_list_id": 1, "username": "alice", "password": "alice-secret-pw", "meta": "{}"},
			},
			"access_list_client": {
				{"id": 1, "access_list_id": 1, "address": "192.0.2.0/24", "directive": "allow", "meta": "{}"},
				{"id": 2, "access_list_id": 1, "address": "all", "directive": "deny", "meta": "{}"},
			},
			"certificate": {
				{"id": 1, "is_deleted": 0, "provider": "letsencrypt", "nice_name": "a.example.test", "expires_on": exp,
					"domain_names": js(t, []string{"a.example.test", "www.a.example.test"}), "meta": js(t, map[string]any{"dns_challenge": false})},
				{"id": 2, "is_deleted": 0, "provider": "letsencrypt", "nice_name": "*.c.example.test", "expires_on": exp,
					"domain_names": js(t, []string{"*.c.example.test"}),
					"meta":         js(t, map[string]any{"dns_challenge": true, "dns_provider": "cloudflare", "dns_provider_credentials": "dns_cloudflare_api_token = cf-secret-token", "propagation_seconds": 30, "key_type": "ecdsa"})},
				{"id": 3, "is_deleted": 0, "provider": "other", "nice_name": "d.example.test", "expires_on": exp,
					"domain_names": js(t, []string{"d.example.test"}),
					"meta":         js(t, map[string]any{"certificate": dChain, "certificate_key": dKey})},
				{"id": 4, "is_deleted": 0, "provider": "letsencrypt", "nice_name": "a.example.test", "expires_on": exp,
					"domain_names": js(t, []string{"a.example.test", "www.a.example.test"}), "meta": js(t, map[string]any{"dns_challenge": false})},
			},
		},
		LetsEncrypt: map[int]Pair{1: {aChain60, aKey60}, 4: {aChain30, aKey30}},
		CustomSSL:   map[int]Pair{3: {dChain, dKey}},
	}
}

// WriteSQLite creates an NPM-shaped SQLite file. "table.column" entries in dropColumns are left out (old NPM).
func WriteSQLite(t testing.TB, path string, f Fixture, dropColumns ...string) {
	t.Helper()
	drop := map[string]bool{}
	for _, d := range dropColumns {
		drop[d] = true
	}
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, tbl := range tableColumns {
		var cols []string
		for _, c := range tbl.cols {
			if !drop[tbl.name+"."+c] {
				cols = append(cols, c)
			}
		}
		if _, err := db.Exec(fmt.Sprintf("CREATE TABLE %s (%s)", tbl.name, strings.Join(cols, ", "))); err != nil {
			t.Fatal(err)
		}
		ph := strings.TrimSuffix(strings.Repeat("?,", len(cols)), ",")
		for _, r := range f.Rows[tbl.name] {
			args := make([]any, len(cols))
			for i, c := range cols {
				args[i] = r[c]
			}
			if _, err := db.Exec(fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", tbl.name, strings.Join(cols, ","), ph), args...); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// SelfSigned returns a self-signed ECDSA P-256 certificate and key as PEM.
func SelfSigned(t testing.TB, notAfter time.Time, domains ...string) (chainPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	cn := "example.test"
	if len(domains) > 0 {
		cn = domains[0]
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, DNSNames: domains,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))
}

// Archive packs the fixture like an NPM data + letsencrypt backup: "tgz" or "zip".
// Layout: data/database.sqlite, data/custom_ssl/npm-<id>/{fullchain,privkey}.pem,
// letsencrypt/archive/npm-<id>/{fullchain,privkey}{1,2}.pem (2 = the fixture pair, 1 = an older pair),
// letsencrypt/live/npm-<id>/{fullchain,privkey}.pem as symlinks to the index-2 files, data/logs/proxy-host-1_access.log.
func Archive(t testing.TB, f Fixture, format string) []byte {
	t.Helper()
	dbPath := t.TempDir() + "/database.sqlite"
	WriteSQLite(t, dbPath, f)
	dbBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"data/database.sqlite":              dbBytes,
		"data/logs/proxy-host-1_access.log": []byte("192.0.2.1 - - [16/Dec/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 0\n"),
	}
	links := map[string]string{}
	for id, p := range f.CustomSSL {
		files[fmt.Sprintf("data/custom_ssl/npm-%d/fullchain.pem", id)] = []byte(p.Chain)
		files[fmt.Sprintf("data/custom_ssl/npm-%d/privkey.pem", id)] = []byte(p.Key)
	}
	for id, p := range f.LetsEncrypt {
		oldChain, oldKey := SelfSigned(t, time.Now().Add(10*24*time.Hour), "old.example.test")
		files[fmt.Sprintf("letsencrypt/archive/npm-%d/fullchain1.pem", id)] = []byte(oldChain)
		files[fmt.Sprintf("letsencrypt/archive/npm-%d/privkey1.pem", id)] = []byte(oldKey)
		files[fmt.Sprintf("letsencrypt/archive/npm-%d/fullchain2.pem", id)] = []byte(p.Chain)
		files[fmt.Sprintf("letsencrypt/archive/npm-%d/privkey2.pem", id)] = []byte(p.Key)
		links[fmt.Sprintf("letsencrypt/live/npm-%d/fullchain.pem", id)] = fmt.Sprintf("../../archive/npm-%d/fullchain2.pem", id)
		links[fmt.Sprintf("letsencrypt/live/npm-%d/privkey.pem", id)] = fmt.Sprintf("../../archive/npm-%d/privkey2.pem", id)
	}
	names := make([]string, 0, len(files)+len(links))
	for n := range files {
		names = append(names, n)
	}
	for n := range links {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	switch format {
	case "tgz":
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for _, n := range names {
			hdr := &tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg}
			if target, ok := links[n]; ok {
				hdr = &tar.Header{Name: n, Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: target}
			}
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(files[n]); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
	case "zip":
		zw := zip.NewWriter(&buf)
		for _, n := range names {
			data := files[n]
			hdr := &zip.FileHeader{Name: n, Method: zip.Deflate}
			hdr.SetMode(0o644)
			if target, ok := links[n]; ok {
				hdr.SetMode(os.ModeSymlink | 0o777)
				data = []byte(target)
			}
			w, err := zw.CreateHeader(hdr)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(data); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("npmtest: unknown archive format %q", format)
	}
	return buf.Bytes()
}
