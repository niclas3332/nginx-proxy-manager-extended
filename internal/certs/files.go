package certs

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginxuser"
)

const (
	dirMode     = 0o700
	privkeyMode = 0o600
	chainMode   = 0o644
)

// safeIDRe guards the path: the directory name is the certificate ID and nothing else.
var safeIDRe = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

// WriteFiles writes <dir>/<id>/fullchain.pem and privkey.pem. A file is only rewritten when its content differs.
func WriteFiles(dir string, c Certificate) error {
	if !safeIDRe.MatchString(c.ID) {
		return fmt.Errorf("certificate id %q is not valid for a file path", c.ID)
	}
	cdir := filepath.Join(dir, c.ID)
	if err := os.MkdirAll(cdir, dirMode); err != nil {
		return fmt.Errorf("create certificate dir: %w", err)
	}
	if err := os.Chmod(cdir, dirMode); err != nil {
		return fmt.Errorf("chmod certificate dir: %w", err)
	}
	// apps mode: nginx runs as its own user and reads the files through the nginx group (folder 0750, files 0640)
	if err := nginxuser.Grant(cdir, nginxuser.ReadDir); err != nil {
		return err
	}
	if err := writeIfChanged(filepath.Join(cdir, "privkey.pem"), []byte(c.KeyPEM), privkeyMode); err != nil {
		return err
	}
	return writeIfChanged(filepath.Join(cdir, "fullchain.pem"), []byte(c.CertPEM), chainMode)
}

// Sync writes all ready certificates and removes subdirectories of dir whose name is not a known certificate ID.
func Sync(dir string, certs []Certificate) error {
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return fmt.Errorf("create certs dir: %w", err)
	}
	if err := nginxuser.Grant(dir, nginxuser.ReadDir); err != nil {
		return err
	}
	known := make(map[string]bool, len(certs))
	for _, c := range certs {
		known[c.ID] = true
		if !c.Ready() {
			continue
		}
		if err := WriteFiles(dir, c); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read certs dir: %w", err)
	}
	for _, e := range entries {
		if !e.IsDir() || known[e.Name()] {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return fmt.Errorf("remove stale certificate dir: %w", err)
		}
	}
	return nil
}

func writeIfChanged(path string, data []byte, mode os.FileMode) error {
	if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, data) {
		return nil
	}
	return writeAtomic(path, data, mode)
}

// writeAtomic writes data to a temp file in the same directory and renames it to path.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a successful rename
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := nginxuser.Grant(tmp, nginxuser.ReadFile); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename %s: %w", filepath.Base(path), err)
	}
	return nil
}
