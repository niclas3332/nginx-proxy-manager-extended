package gitsrc

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/storer"
)

// maxSkippedNames is how many skipped paths ExportStats keeps; SkippedTotal counts all of them.
const maxSkippedNames = 20

// ExportStats counts the written entries. Skipped lists the first maxSkippedNames gitlink (submodule) and
// unsupported-mode paths, relative to subdir; SkippedTotal is the number of all skipped entries. Skipped entries
// count against ExportLimits.MaxFiles like written files.
type ExportStats struct {
	Files        int
	Bytes        int64
	Skipped      []string
	SkippedTotal int
}

// ExportLimits bound an export: MaxFiles entries that are not folders and MaxFiles folders (counted apart, like
// sites.Extract does), MaxBytes file content in total (a single blob above it is refused by its stored size before
// it is read), MaxDepth folder levels.
type ExportLimits struct {
	MaxFiles int
	MaxBytes int64
	MaxDepth int
}

// DefaultExportLimits match sites.AppLimits (200 000 files, 200 000 folders, 2 GiB); 64 folder levels.
var DefaultExportLimits = ExportLimits{MaxFiles: 200000, MaxBytes: 2 << 30, MaxDepth: 64}

// maxLinkTarget is the longest symlink target Export writes (PATH_MAX); a longer one is refused.
const maxLinkTarget = 4096

// Export writes the tree below subdir ("" = root) as a tar stream (Ruling 5); entry names are relative
// to subdir. Directories 0755, files 0644 or 0755 (any x bit), symlinks as tar symlinks with the stored
// target, gitlinks skipped; mtime = commit time. It checks only s.Limits (→ an error wrapping
// ErrTooLarge, before the entry is written); sites.Extract checks the entries. A commit tree is walked by the
// hashes of its sub-trees, so nothing is kept per visited path (a tree whose entries point at the same sub-tree
// again and again stops at the folder limit, with constant memory).
func (s *Snapshot) Export(w io.Writer, subdir string) (ExportStats, error) {
	root := "."
	if subdir != "" {
		root = path.Clean(subdir)
	}
	if !fs.ValidPath(root) {
		return ExportStats{}, fmt.Errorf("git: invalid folder %q", subdir)
	}
	fi, err := fs.Lstat(s.FS, root)
	if err != nil {
		return ExportStats{}, fmt.Errorf("git: folder %q: %w", subdir, err)
	}
	if !fi.IsDir() {
		return ExportStats{}, fmt.Errorf("git: %q is not a folder", subdir)
	}
	x := &exporter{tw: tar.NewWriter(w), lim: s.Limits, mtime: s.Commit.Time}
	if t, ok := s.FS.(*treeFS); ok {
		ft, rest := t.locate(root)
		var tree *object.Tree
		if tree, err = ft.dirTree(rest); err == nil {
			base := rest
			if base == "." {
				base = ""
			}
			err = x.walkTree(ft, tree, "", base)
		}
	} else {
		err = x.walkFS(s.FS, root)
	}
	if err != nil {
		return x.stats, fmt.Errorf("git: export: %w", err)
	}
	if err := x.tw.Close(); err != nil {
		return x.stats, fmt.Errorf("git: export: %w", err)
	}
	return x.stats, nil
}

// exporter writes the entries of one Export and checks the limits before each entry.
type exporter struct {
	tw    *tar.Writer
	lim   ExportLimits
	mtime time.Time
	stats ExportStats
	dirs  int
}

func (x *exporter) depth(rel string) error {
	if x.lim.MaxDepth > 0 && strings.Count(rel, "/") >= x.lim.MaxDepth {
		return fmt.Errorf("%w: more than %d folder levels", ErrTooLarge, x.lim.MaxDepth)
	}
	return nil
}

func (x *exporter) dir(rel string) error {
	if err := x.depth(rel); err != nil {
		return err
	}
	if x.lim.MaxFiles > 0 && x.dirs >= x.lim.MaxFiles {
		return fmt.Errorf("%w: more than %d folders", ErrTooLarge, x.lim.MaxFiles)
	}
	x.dirs++
	return x.tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: rel + "/", Mode: 0o755, ModTime: x.mtime})
}

// entry checks the limits of a file or symlink of size bytes (size counts only for regular files).
func (x *exporter) entry(rel string, size int64, regular bool) error {
	if err := x.depth(rel); err != nil {
		return err
	}
	if x.lim.MaxFiles > 0 && x.stats.Files+x.stats.SkippedTotal >= x.lim.MaxFiles {
		return fmt.Errorf("%w: more than %d files", ErrTooLarge, x.lim.MaxFiles)
	}
	if regular && x.lim.MaxBytes > 0 && size > x.lim.MaxBytes-x.stats.Bytes {
		return fmt.Errorf("%w: files larger than %d bytes in total", ErrTooLarge, x.lim.MaxBytes)
	}
	return nil
}

// skip records a skipped entry (gitlink or unsupported mode); it counts against MaxFiles like a file.
func (x *exporter) skip(rel string) error {
	if err := x.entry(rel, 0, false); err != nil {
		return err
	}
	x.stats.SkippedTotal++
	if len(x.stats.Skipped) < maxSkippedNames {
		x.stats.Skipped = append(x.stats.Skipped, rel)
	}
	return nil
}

func (x *exporter) link(rel, target string) error {
	if err := x.entry(rel, 0, false); err != nil {
		return err
	}
	if len(target) > maxLinkTarget {
		return fmt.Errorf("%w: a symlink target longer than %d bytes", ErrTooLarge, maxLinkTarget)
	}
	x.stats.Files++
	return x.tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: rel, Linkname: target, Mode: 0o777, ModTime: x.mtime})
}

func (x *exporter) file(rel string, exec bool, size int64, r io.Reader) error {
	mode := int64(0o644)
	if exec {
		mode = 0o755
	}
	if err := x.tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: rel, Mode: mode, Size: size, ModTime: x.mtime}); err != nil {
		return err
	}
	if _, err := io.CopyN(x.tw, r, size); err != nil {
		return err
	}
	x.stats.Files++
	x.stats.Bytes += size
	return nil
}

// walkTree exports the entries of tree below prefix ("" = the exported folder itself); base is the path of tree in t
// ("" = its root), for the submodule mounts of t.
func (x *exporter) walkTree(t *treeFS, tree *object.Tree, prefix, base string) error {
	for i := range tree.Entries {
		e := &tree.Entries[i]
		// git never writes these names; a crafted tree fails here instead of being joined into another path.
		if e.Name == "" || e.Name == "." || e.Name == ".." || strings.Contains(e.Name, "/") {
			return fmt.Errorf("invalid tree entry name %q", e.Name)
		}
		rel := e.Name
		if prefix != "" {
			rel = prefix + "/" + e.Name
		}
		full := e.Name
		if base != "" {
			full = base + "/" + e.Name
		}
		switch e.Mode {
		case filemode.Dir:
			if err := x.dir(rel); err != nil {
				return err
			}
			sub, err := object.GetTree(t.store, e.Hash)
			if err != nil {
				return err
			}
			if err := x.walkTree(t, sub, rel, full); err != nil {
				return err
			}
		case filemode.Submodule:
			if m := t.mounts[full]; m != nil {
				if err := x.dir(rel); err != nil {
					return err
				}
				if err := x.walkTree(m, m.root, rel, ""); err != nil {
					return err
				}
				continue
			}
			if err := x.skip(rel); err != nil {
				return err
			}
		case filemode.Symlink:
			target, err := t.blobText(e, maxLinkTarget)
			if err != nil {
				return err
			}
			if err := x.link(rel, target); err != nil {
				return err
			}
		case filemode.Regular, filemode.Executable, filemode.Deprecated:
			b, err := object.GetBlob(t.store, e.Hash)
			if err != nil {
				return err
			}
			size, open := b.Size, func() (io.ReadCloser, error) { return b.Reader() }
			if obj, ok, err := t.lfsObject(b); err != nil {
				return fmt.Errorf("%s: %w", rel, err)
			} else if ok {
				size, open = obj.size, obj.open
			}
			if err := x.entry(rel, size, true); err != nil {
				return err
			}
			r, err := open()
			if err != nil {
				return err
			}
			err = x.file(rel, e.Mode == filemode.Executable, size, r)
			r.Close()
			if err != nil {
				return err
			}
		default:
			if err := x.skip(rel); err != nil {
				return err
			}
		}
	}
	return nil
}

// walkFS exports another fs.FS (NewTestSnapshot): mode 0o111 → 0755, fs.ModeSymlink → symlink,
// fs.ModeIrregular → skipped.
func (x *exporter) walkFS(fsys fs.FS, root string) error {
	return fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		rel := p
		if root != "." {
			rel = p[len(root)+1:]
		}
		switch t := d.Type(); {
		case t.IsDir():
			return x.dir(rel)
		case t&fs.ModeSymlink != 0:
			target, err := readLink(fsys, p)
			if err != nil {
				return err
			}
			return x.link(rel, target)
		case t.IsRegular():
			f, err := fsys.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			fi, err := f.Stat()
			if err != nil {
				return err
			}
			if err := x.entry(rel, fi.Size(), true); err != nil {
				return err
			}
			return x.file(rel, fi.Mode()&0o111 != 0, fi.Size(), f)
		default:
			return x.skip(rel)
		}
	})
}

// readLink returns a symlink target: fs.ReadLink when fsys supports it, else the file content.
func readLink(fsys fs.FS, p string) (string, error) {
	if _, ok := fsys.(fs.ReadLinkFS); ok {
		return fs.ReadLink(fsys, p)
	}
	b, err := fs.ReadFile(fsys, p)
	return string(b), err
}

// treeFS is a read-only fs.FS over a commit tree. Symlinks are not followed: Open returns the link
// itself (content = target, mode fs.ModeSymlink); gitlinks have mode fs.ModeIrregular and no content, unless a
// fetched submodule is mounted there (mounts: gitlink path → the submodule's tree, a folder then). Git LFS pointer
// files whose object was fetched (lfs) read as the object. Open refuses a blob larger than lim.MaxBytes by its stored
// size, before reading it. Paths are resolved by the hashes of the sub-trees (object.GetTree): go-git's
// Tree.FindEntry would keep every visited sub-tree.
type treeFS struct {
	root   *object.Tree
	store  storer.EncodedObjectStorer
	mtime  time.Time
	lim    *ExportLimits
	mounts map[string]*treeFS
	lfs    *lfsStore
}

// locate returns the tree that holds name (t or a mounted submodule) and name relative to it ("." = its root).
func (t *treeFS) locate(name string) (*treeFS, string) {
	for p, sub := range t.mounts {
		switch {
		case name == p:
			return sub, "."
		case strings.HasPrefix(name, p+"/"):
			return sub.locate(name[len(p)+1:])
		}
	}
	return t, name
}

func (t *treeFS) entry(name string) (*object.TreeEntry, error) {
	if name == "." {
		return &object.TreeEntry{Name: ".", Mode: filemode.Dir, Hash: t.root.Hash}, nil
	}
	tree := t.root
	parts := strings.Split(name, "/")
	for i, part := range parts {
		var e *object.TreeEntry
		for j := range tree.Entries {
			if tree.Entries[j].Name == part {
				e = &tree.Entries[j]
				break
			}
		}
		if e == nil {
			return nil, object.ErrEntryNotFound
		}
		if i == len(parts)-1 {
			return e, nil
		}
		if e.Mode != filemode.Dir {
			return nil, object.ErrEntryNotFound
		}
		var err error
		if tree, err = object.GetTree(t.store, e.Hash); err != nil {
			return nil, err
		}
	}
	return nil, object.ErrEntryNotFound
}

// dirTree returns the tree of the folder name ("." = the root).
func (t *treeFS) dirTree(name string) (*object.Tree, error) {
	if name == "." {
		return t.root, nil
	}
	e, err := t.entry(name)
	if err != nil {
		return nil, err
	}
	if e.Mode != filemode.Dir {
		return nil, fmt.Errorf("%q is not a folder", name)
	}
	return object.GetTree(t.store, e.Hash)
}

// blobText returns the content of a blob of at most max bytes (a symlink target).
func (t *treeFS) blobText(e *object.TreeEntry, max int64) (string, error) {
	b, err := object.GetBlob(t.store, e.Hash)
	if err != nil {
		return "", err
	}
	if b.Size > max {
		return "", fmt.Errorf("%w: a symlink target longer than %d bytes", ErrTooLarge, max)
	}
	r, err := b.Reader()
	if err != nil {
		return "", err
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, max))
	return string(data), err
}

func (t *treeFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	ft, rest := t.locate(name)
	e, err := ft.entry(rest)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	info := &entryInfo{fsys: ft, e: e, name: path.Base(name)}
	switch {
	case e.Mode == filemode.Dir:
		tree, err := ft.dirTree(rest)
		if err != nil {
			return nil, &fs.PathError{Op: "open", Path: name, Err: err}
		}
		dir := rest
		if dir == "." {
			dir = ""
		}
		return &treeDir{fsys: ft, tree: tree, info: info, dir: dir}, nil
	case e.Mode == filemode.Submodule:
		return &blobFile{info: info, r: eofReader{}}, nil
	default:
		b, err := object.GetBlob(ft.store, e.Hash)
		if err != nil {
			return nil, &fs.PathError{Op: "open", Path: name, Err: err}
		}
		size, open := b.Size, func() (io.ReadCloser, error) { return b.Reader() }
		if obj, ok, err := ft.lfsObject(b); err != nil {
			return nil, &fs.PathError{Op: "open", Path: name, Err: err}
		} else if ok {
			size, open = obj.size, obj.open
		}
		if ft.lim != nil && ft.lim.MaxBytes > 0 && size > ft.lim.MaxBytes {
			return nil, &fs.PathError{Op: "open", Path: name, Err: fmt.Errorf("%w: file of %d bytes", ErrTooLarge, size)}
		}
		r, err := open()
		if err != nil {
			return nil, &fs.PathError{Op: "open", Path: name, Err: err}
		}
		info.size, info.sized = size, true
		return &blobFile{info: info, r: r}, nil
	}
}

// ReadLink implements fs.ReadLinkFS.
func (t *treeFS) ReadLink(name string) (string, error) {
	fi, err := t.Lstat(name)
	if err != nil {
		return "", err
	}
	if fi.Mode()&fs.ModeSymlink == 0 {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
	}
	b, err := fs.ReadFile(t, name)
	return string(b), err
}

// Lstat implements fs.ReadLinkFS.
func (t *treeFS) Lstat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrInvalid}
	}
	ft, rest := t.locate(name)
	e, err := ft.entry(rest)
	if err != nil {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrNotExist}
	}
	return &entryInfo{fsys: ft, e: e, name: path.Base(name)}, nil
}

// entryInfo is the fs.FileInfo and fs.DirEntry of a tree entry; the blob size is read on demand. mounted marks a
// gitlink with a fetched submodule (a folder).
type entryInfo struct {
	fsys    *treeFS
	e       *object.TreeEntry
	name    string
	size    int64
	sized   bool
	mounted bool
}

func (i *entryInfo) Name() string       { return i.name }
func (i *entryInfo) ModTime() time.Time { return i.fsys.mtime }
func (i *entryInfo) IsDir() bool        { return i.e.Mode == filemode.Dir || i.mounted }
func (i *entryInfo) Sys() any           { return nil }
func (i *entryInfo) Type() fs.FileMode  { return i.Mode().Type() }
func (i *entryInfo) Info() (fs.FileInfo, error) {
	return i, nil
}

func (i *entryInfo) Mode() fs.FileMode {
	if i.mounted {
		return fs.ModeDir | 0o755
	}
	switch i.e.Mode {
	case filemode.Dir:
		return fs.ModeDir | 0o755
	case filemode.Symlink:
		return fs.ModeSymlink | 0o777
	case filemode.Submodule:
		return fs.ModeIrregular
	case filemode.Executable:
		return 0o755
	default:
		return 0o644
	}
}

func (i *entryInfo) Size() int64 {
	if !i.sized && i.e.Mode != filemode.Dir && i.e.Mode != filemode.Submodule {
		if f, err := i.fsys.root.TreeEntryFile(i.e); err == nil {
			i.size = f.Size
		}
		i.sized = true
	}
	return i.size
}

type blobFile struct {
	info *entryInfo
	r    io.Reader
}

func (f *blobFile) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *blobFile) Read(p []byte) (int, error) { return f.r.Read(p) }
func (f *blobFile) Close() error {
	if c, ok := f.r.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

type eofReader struct{}

func (eofReader) Read([]byte) (int, error) { return 0, io.EOF }

type treeDir struct {
	fsys *treeFS
	tree *object.Tree
	info *entryInfo
	dir  string // path of tree in fsys ("" = its root), for the submodule mounts
	off  int
}

func (d *treeDir) Stat() (fs.FileInfo, error) { return d.info, nil }
func (d *treeDir) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: d.info.name, Err: errors.New("is a directory")}
}
func (d *treeDir) Close() error { return nil }

// ReadDir returns the entries sorted by name (fs.ReadDirFile).
func (d *treeDir) ReadDir(n int) ([]fs.DirEntry, error) {
	all := make([]fs.DirEntry, 0, len(d.tree.Entries))
	for i := range d.tree.Entries {
		// git never writes these names; a crafted tree fails here instead of being joined into another path.
		if n := d.tree.Entries[i].Name; n == "" || n == "." || n == ".." || strings.Contains(n, "/") {
			return nil, &fs.PathError{Op: "readdir", Path: d.info.name, Err: fmt.Errorf("invalid tree entry name %q", n)}
		}
		e := &d.tree.Entries[i]
		info := &entryInfo{fsys: d.fsys, e: e, name: e.Name}
		if e.Mode == filemode.Submodule && d.fsys.mounts[path.Join(d.dir, e.Name)] != nil {
			info.mounted = true
		}
		all = append(all, info)
	}
	slices.SortFunc(all, func(a, b fs.DirEntry) int {
		switch {
		case a.Name() < b.Name():
			return -1
		case a.Name() > b.Name():
			return 1
		}
		return 0
	})
	rest := all[min(d.off, len(all)):]
	if n <= 0 {
		d.off = len(all)
		return rest, nil
	}
	if len(rest) == 0 {
		return nil, io.EOF
	}
	rest = rest[:min(n, len(rest))]
	d.off += len(rest)
	return rest, nil
}
