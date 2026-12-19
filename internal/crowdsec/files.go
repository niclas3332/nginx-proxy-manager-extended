package crowdsec

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginxuser"
)

// Marker files: nginx closes a request with 444 when <dir>/<$remote_addr> exists (P11 Ruling 16, P16b Ruling 25).
// nginx runs as the same user as npme, so the directory is 0700 and the files are empty with 0600. Names that do
// not parse as an address are never touched.

// ensureDir creates dir with mode 0700 (also the mode of an existing dir). dir must be a real directory.
func ensureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s must be a directory, not a symlink or file", dir)
	}
	// apps mode: nginx runs as its own user and checks the files through the nginx group (0710); set that mode
	// directly, so nginx never loses access during a re-sync
	if nginxuser.Enabled() {
		return nginxuser.Grant(dir, nginxuser.Traverse)
	}
	return os.Chmod(dir, 0o700) // MkdirAll keeps the mode of an existing directory
}

// syncDir makes dir hold exactly the marker files of want: it creates missing ones and removes names that parse as
// an address and are not wanted.
func syncDir(dir string, want map[netip.Addr]struct{}) error {
	if err := ensureDir(dir); err != nil {
		return err
	}
	names := make(map[string]bool, 2*len(want))
	for a := range want {
		for _, n := range nginx.AddrNames(a) {
			names[n] = true
		}
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range ents {
		name := e.Name()
		if names[name] {
			delete(names, name) // present
			continue
		}
		if _, err := netip.ParseAddr(name); err == nil {
			errs = append(errs, remove(filepath.Join(dir, name)))
		}
	}
	for name := range names {
		errs = append(errs, touch(filepath.Join(dir, name)))
	}
	return errors.Join(errs...)
}

// addFiles creates the marker files of a.
func addFiles(dir string, a netip.Addr) error {
	var errs []error
	for _, n := range nginx.AddrNames(a) {
		errs = append(errs, touch(filepath.Join(dir, n)))
	}
	return errors.Join(errs...)
}

// removeFiles removes the marker files of a; missing files are no error.
func removeFiles(dir string, a netip.Addr) error {
	var errs []error
	for _, n := range nginx.AddrNames(a) {
		errs = append(errs, remove(filepath.Join(dir, n)))
	}
	return errors.Join(errs...)
}

func remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// touch creates an empty file with mode 0600 (an existing file is kept as it is). In apps mode the file gets group
// nginx and mode 0640: with disable_symlinks (site and PHP hosts) nginx opens the file for "-f" instead of a stat.
func touch(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return nginxuser.Grant(path, nginxuser.ReadFile)
}
