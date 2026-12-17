// Command gencatalog writes the PHP runtime catalog (make phpcatalog → internal/runtimes/php_catalog.json): it
// downloads every static-php-cli cli and fpm tarball for amd64 and arm64 and composer.phar, computes their SHA-256,
// checks that each tarball holds its binary and that composer.phar matches getcomposer.org's .sha256sum.
// Review the diff before committing the catalog.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/runtimes"
)

const (
	phpURL      = "https://dl.static-php.dev/static-php-cli/common/php-%s-%s-linux-%s.tar.gz"
	composerURL = "https://getcomposer.org/download/%s/composer.phar"
	maxBytes    = 256 << 20
)

// arches maps Go architectures to static-php-cli names.
var arches = []struct{ goarch, spc string }{{"amd64", "x86_64"}, {"arm64", "aarch64"}}

// client follows at most 3 redirects and only to https, like the runtime manager: a downgraded redirect must never
// pin the hash of a foreign file.
var client = &http.Client{Timeout: 10 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
	if len(via) > 3 {
		return errors.New("redirected too often")
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("redirected to %s without https", req.URL.Host)
	}
	return nil
}}

func main() {
	php := flag.String("php", "", "comma-separated PHP versions, e.g. 8.3.32,8.4.23,8.5.8")
	composer := flag.String("composer", "", "Composer version, e.g. 2.11.4")
	flag.Parse()
	if *php == "" || *composer == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(strings.Split(*php, ","), *composer); err != nil {
		fmt.Fprintln(os.Stderr, "gencatalog:", err)
		os.Exit(1)
	}
}

func run(versions []string, composer string) error {
	var cat runtimes.Catalog
	for _, v := range versions {
		rel := runtimes.CatalogPHP{Version: v, Files: map[string]runtimes.CatalogPHPFiles{}}
		for _, a := range arches {
			var files runtimes.CatalogPHPFiles
			for _, part := range []struct {
				name, bin string
				dst       *runtimes.CatalogFile
			}{{"cli", "php", &files.CLI}, {"fpm", "php-fpm", &files.FPM}} {
				url := fmt.Sprintf(phpURL, v, part.name, a.spc)
				b, err := fetch(url)
				if err != nil {
					return err
				}
				if err := hasEntry(b, part.bin); err != nil {
					return fmt.Errorf("%s: %w", url, err)
				}
				*part.dst = runtimes.CatalogFile{URL: url, SHA256: digest(b), Size: int64(len(b))}
				fmt.Fprintf(os.Stderr, "%s  %s\n", part.dst.SHA256, url)
			}
			rel.Files[a.goarch] = files
		}
		cat.PHP = append(cat.PHP, rel)
	}

	url := fmt.Sprintf(composerURL, composer)
	b, err := fetch(url)
	if err != nil {
		return err
	}
	sums, err := fetch(url + ".sha256sum")
	if err != nil {
		return err
	}
	published := strings.Fields(string(sums))
	if len(published) == 0 || published[0] != digest(b) {
		return fmt.Errorf("%s does not match its .sha256sum", url)
	}
	cat.Composer = runtimes.CatalogComposer{Version: composer, URL: url, SHA256: digest(b)}
	fmt.Fprintf(os.Stderr, "%s  %s (matches .sha256sum)\n", cat.Composer.SHA256, url)

	out, err := json.MarshalIndent(cat, "", "  ")
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(append(out, '\n'))
	return err
}

func fetch(url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	if len(b) > maxBytes {
		return nil, fmt.Errorf("%s: larger than 256 MiB", url)
	}
	return b, nil
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// hasEntry checks that the tar.gz b holds the regular file name (at the top or below one folder).
func hasEntry(b []byte, name string) error {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return err
	}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("no %s in the archive", name)
		}
		if err != nil {
			return err
		}
		p := strings.TrimPrefix(h.Name, "./")
		if _, rest, ok := strings.Cut(p, "/"); ok {
			p = rest
		}
		if p == name && h.Typeflag == tar.TypeReg {
			return nil
		}
	}
}
