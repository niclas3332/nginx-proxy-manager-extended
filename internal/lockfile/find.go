package lockfile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"syscall"
)

const (
	errNotRegular = "not a regular file"
	errHardLinks  = "has several hard links"
	errTooLarge   = "lockfile is larger than 32 MiB"
	errTotal      = "lockfiles of this version are larger than 64 MiB in total"
	errCount      = "more than 8 lockfiles"
)

// budget tracks the limits of one version.
type budget struct {
	files int
	total int64
}

// admit checks the count and total limits for a file of the given size.
func (b *budget) admit(size int64) string {
	if b.files >= MaxFiles {
		return errCount
	}
	if b.total+size > MaxTotalBytes {
		return errTotal
	}
	b.files++
	b.total += size
	return ""
}

// FindDir reads the lockfiles of a version root per Rulings 2 and 6: names of Names in "." and ".npme",
// and for app versions (app=true) "node_modules/.package-lock.json" when "." has no npm lockfile.
// Refused candidates come back as Info with Error (no File). Missing root is an error.
func FindDir(root string, app bool) ([]File, []Info, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()

	files := []File{}
	var infos []Info
	var b budget
	rootNpm := false

	try := func(p string) bool {
		f, info, exists := readRootFile(r, p, &b)
		if f != nil {
			files = append(files, *f)
		}
		if info != nil {
			infos = append(infos, *info)
		}
		return exists
	}

	for _, dir := range []string{".", ".npme"} {
		if dir != "." && !isRealDir(r, dir) {
			continue
		}
		for _, name := range Names {
			p := name
			if dir != "." {
				p = dir + "/" + name
			}
			exists := try(p)
			if exists && dir == "." && (name == "package-lock.json" || name == "npm-shrinkwrap.json") {
				rootNpm = true
			}
		}
	}
	if app && !rootNpm && isRealDir(r, "node_modules") {
		try("node_modules/.package-lock.json")
	}
	return files, infos, nil
}

// isRealDir reports whether name is a directory and not a symlink.
func isRealDir(r *os.Root, name string) bool {
	fi, err := r.Lstat(name)
	return err == nil && fi.IsDir()
}

// readRootFile checks and reads one candidate. exists is false when the candidate is absent.
func readRootFile(r *os.Root, p string, b *budget) (file *File, info *Info, exists bool) {
	fi, err := r.Lstat(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, false
		}
		return nil, &Info{Path: p, Error: "cannot read lockfile"}, true
	}
	refuse := func(msg string) (*File, *Info, bool) { return nil, &Info{Path: p, Error: msg}, true }
	if !fi.Mode().IsRegular() {
		return refuse(errNotRegular)
	}
	if linkCount(fi) > 1 {
		return refuse(errHardLinks)
	}
	if fi.Size() > MaxFileBytes {
		return refuse(errTooLarge)
	}
	if msg := b.admit(fi.Size()); msg != "" {
		return refuse(msg)
	}
	// O_NONBLOCK: a file swapped for a FIFO after Lstat must not block the open.
	f, err := r.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return refuse("cannot read lockfile")
	}
	defer f.Close()
	fi2, err := f.Stat()
	if err != nil || !fi2.Mode().IsRegular() {
		return refuse(errNotRegular)
	}
	if linkCount(fi2) > 1 {
		return refuse(errHardLinks)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return refuse("cannot read lockfile")
	}
	if len(data) > MaxFileBytes {
		return refuse(errTooLarge)
	}
	return &File{Path: p, Data: data}, nil, true
}

// FindFS reads lockfiles (Names) from the given folders of a read-only tree (git commit, P14); duplicate folders
// are read once; always returns a non-nil slice (empty = the repository has none). A folder "" is read as ".".
func FindFS(fsys fs.FS, dirs ...string) ([]File, []Info, error) {
	files := []File{}
	var infos []Info
	var b budget
	seen := map[string]bool{}
	for _, d := range dirs {
		if d == "" {
			d = "."
		}
		d = path.Clean(d)
		if !fs.ValidPath(d) {
			return nil, nil, fmt.Errorf("invalid folder %q", d)
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		for _, name := range Names {
			p := path.Join(d, name)
			fi, err := fs.Lstat(fsys, p)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				infos = append(infos, Info{Path: p, Error: "cannot read lockfile"})
				continue
			}
			refuse := func(msg string) { infos = append(infos, Info{Path: p, Error: msg}) }
			if !fi.Mode().IsRegular() {
				refuse(errNotRegular)
				continue
			}
			if fi.Size() > MaxFileBytes {
				refuse(errTooLarge)
				continue
			}
			if msg := b.admit(fi.Size()); msg != "" {
				refuse(msg)
				continue
			}
			f, err := fsys.Open(p)
			if err != nil {
				refuse("cannot read lockfile")
				continue
			}
			data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
			f.Close()
			if err != nil {
				refuse("cannot read lockfile")
				continue
			}
			if len(data) > MaxFileBytes {
				refuse(errTooLarge)
				continue
			}
			files = append(files, File{Path: p, Data: data})
		}
	}
	return files, infos, nil
}
