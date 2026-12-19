package scanner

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

// Marker files (Ruling 16): nginx closes a request with 444 when <dir>/<$remote_addr> exists. nginx runs as the
// same user as npme, so the directory is 0700 and the files are empty with 0600.

// ensureDir creates dir with mode 0700 (also the mode of an existing dir). dir must be a real directory, not a
// symlink.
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

// syncFiles makes dir hold exactly the marker files of active: it creates missing ones and removes names that
// parse as an address and are not wanted. Other names are left alone.
func syncFiles(dir string, active []netip.Addr) error {
	if err := ensureDir(dir); err != nil {
		return err
	}
	want := make(map[string]bool, 2*len(active))
	for _, ip := range active {
		for _, n := range nginx.AddrNames(ip) {
			want[n] = true
		}
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range ents {
		name := e.Name()
		if want[name] {
			delete(want, name) // present
			continue
		}
		if _, err := netip.ParseAddr(name); err == nil {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	for name := range want {
		if err := touch(filepath.Join(dir, name)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// addFiles creates the marker files of ip.
func addFiles(dir string, ip netip.Addr) error {
	var errs []error
	for _, n := range nginx.AddrNames(ip) {
		errs = append(errs, touch(filepath.Join(dir, n)))
	}
	return errors.Join(errs...)
}

// removeFiles removes the marker files of ip; missing files are no error.
func removeFiles(dir string, ip netip.Addr) error {
	var errs []error
	for _, n := range nginx.AddrNames(ip) {
		if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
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
