package lockfile

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"syscall"
)

// maxManifestBytes caps the package.json read next to a yarn.lock.
const maxManifestBytes = 1 << 20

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
	read  int64 // bytes actually read
}

// readAll reads at most min(MaxFileBytes, MaxTotalBytes-read) bytes; ok is false when the data is larger.
func (b *budget) readAll(r io.Reader) (data []byte, ok bool, err error) {
	limit := int64(MaxFileBytes)
	if rest := int64(MaxTotalBytes) - b.read; rest < limit {
		limit = rest
	}
	data, err = io.ReadAll(io.LimitReader(r, limit+1))
	b.read += int64(len(data))
	return data, int64(len(data)) <= limit, err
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

// bunBinary is the refusal of a bun.lockb (binary; refused by name without reading it).
func bunBinary(p string) *Info { return &Info{Path: p, Kind: "bun", Error: bunBinaryMessage} }

// FindDir reads the lockfiles of a version root per Rulings 2 and 6: names of Names in "." and ".npme",
// and for app versions (app=true) "node_modules/.package-lock.json" when "." has no npm lockfile.
// Refused candidates come back as Info with Error (no File). Missing root is an error.
func FindDir(root string, app bool) ([]File, []Info, error) {
	// os.OpenRoot follows a symlink at the last component: refuse it, and check that the opened folder is the one Lstat saw.
	lst, err := os.Lstat(root)
	if err != nil {
		return nil, nil, err
	}
	if !lst.IsDir() {
		return []File{}, []Info{{Path: ".", Error: "version folder is not a regular directory"}}, nil
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	if st, err := r.Stat("."); err != nil || !os.SameFile(lst, st) {
		return []File{}, []Info{{Path: ".", Error: "version folder is not a regular directory"}}, nil
	}

	files := []File{}
	var infos []Info
	var b budget
	rootNpm := false

	// try reports whether p was read (a refused candidate is not).
	try := func(p string) bool {
		f, info, _ := readRootFile(r, p, &b)
		if f != nil {
			files = append(files, *f)
		}
		if info != nil {
			infos = append(infos, *info)
		}
		return f != nil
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
			// a refused root npm lockfile does not hide node_modules/.package-lock.json
			if read := try(p); read && dir == "." && (name == "package-lock.json" || name == "npm-shrinkwrap.json") {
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
	if path.Base(p) == "bun.lockb" {
		return nil, bunBinary(p), true // refused by name, never read
	}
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
	data, ok, err := b.readAll(f)
	if err != nil {
		return refuse("cannot read lockfile")
	}
	if !ok {
		return refuse(errTooLarge)
	}
	file = &File{Path: p, Data: data}
	if path.Base(p) == "yarn.lock" {
		file.Manifest = readRootManifest(r, path.Join(path.Dir(p), "package.json"))
	}
	return file, nil, true
}

// readRootManifest reads a regular, single-link package.json of at most 1 MiB; nil otherwise.
func readRootManifest(r *os.Root, p string) []byte {
	fi, err := r.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || linkCount(fi) > 1 || fi.Size() > maxManifestBytes {
		return nil
	}
	f, err := r.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi2, err := f.Stat()
	if err != nil || !fi2.Mode().IsRegular() || linkCount(fi2) > 1 {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil || len(data) > maxManifestBytes {
		return nil
	}
	return data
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
			infos = append(infos, Info{Path: ".", Error: "invalid folder"})
			continue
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
			if name == "bun.lockb" {
				infos = append(infos, *bunBinary(p)) // refused by name, never read
				continue
			}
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
			data, ok, err := b.readAll(f)
			f.Close()
			if err != nil {
				refuse("cannot read lockfile")
				continue
			}
			if !ok {
				refuse(errTooLarge)
				continue
			}
			nf := File{Path: p, Data: data}
			if name == "yarn.lock" {
				nf.Manifest = readFSManifest(fsys, path.Join(d, "package.json"))
			}
			files = append(files, nf)
		}
	}
	return files, infos, nil
}

// readFSManifest is readRootManifest for a read-only tree.
func readFSManifest(fsys fs.FS, p string) []byte {
	fi, err := fs.Lstat(fsys, p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxManifestBytes {
		return nil
	}
	f, err := fsys.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil || len(data) > maxManifestBytes {
		return nil
	}
	return data
}
