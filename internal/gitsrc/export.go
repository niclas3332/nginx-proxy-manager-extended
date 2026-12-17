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
)

// ExportStats counts the written entries. Skipped lists gitlink (submodule) paths, relative to subdir.
type ExportStats struct {
	Files   int
	Bytes   int64
	Skipped []string
}

// ExportLimits bound an export: MaxFiles entries that are not folders, MaxBytes file content in total
// (a single blob above it is refused by its stored size before it is read), MaxDepth folder levels.
type ExportLimits struct {
	MaxFiles int
	MaxBytes int64
	MaxDepth int
}

// DefaultExportLimits match sites.AppLimits (200 000 files, 2 GiB); 64 folder levels.
var DefaultExportLimits = ExportLimits{MaxFiles: 200000, MaxBytes: 2 << 30, MaxDepth: 64}

// Export writes the tree below subdir ("" = root) as a tar stream (Ruling 5); entry names are relative
// to subdir. Directories 0755, files 0644 or 0755 (any x bit), symlinks as tar symlinks with the stored
// target, gitlinks skipped; mtime = commit time. It checks only s.Limits (→ an error wrapping
// ErrTooLarge, before the entry is written); sites.Extract checks the entries.
func (s *Snapshot) Export(w io.Writer, subdir string) (ExportStats, error) {
	var stats ExportStats
	lim := s.Limits
	root := "."
	if subdir != "" {
		root = path.Clean(subdir)
	}
	if !fs.ValidPath(root) {
		return stats, fmt.Errorf("git: invalid folder %q", subdir)
	}
	fi, err := fs.Lstat(s.FS, root)
	if err != nil {
		return stats, fmt.Errorf("git: folder %q: %w", subdir, err)
	}
	if !fi.IsDir() {
		return stats, fmt.Errorf("git: %q is not a folder", subdir)
	}
	mtime := s.Commit.Time
	tw := tar.NewWriter(w)
	err = fs.WalkDir(s.FS, root, func(p string, d fs.DirEntry, err error) error {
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
		if lim.MaxDepth > 0 && strings.Count(rel, "/") >= lim.MaxDepth {
			return fmt.Errorf("%w: more than %d folder levels", ErrTooLarge, lim.MaxDepth)
		}
		if !d.IsDir() && d.Type()&fs.ModeIrregular == 0 {
			if lim.MaxFiles > 0 && stats.Files >= lim.MaxFiles {
				return fmt.Errorf("%w: more than %d files", ErrTooLarge, lim.MaxFiles)
			}
			if lim.MaxBytes > 0 && d.Type().IsRegular() {
				fi, err := d.Info()
				if err != nil {
					return err
				}
				if fi.Size() > lim.MaxBytes-stats.Bytes {
					return fmt.Errorf("%w: files larger than %d bytes in total", ErrTooLarge, lim.MaxBytes)
				}
			}
		}
		switch t := d.Type(); {
		case t.IsDir():
			return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: rel + "/", Mode: 0o755, ModTime: mtime})
		case t&fs.ModeIrregular != 0:
			stats.Skipped = append(stats.Skipped, rel)
			return nil
		case t&fs.ModeSymlink != 0:
			target, err := readLink(s.FS, p)
			if err != nil {
				return err
			}
			stats.Files++
			return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: rel, Linkname: target, Mode: 0o777, ModTime: mtime})
		case t.IsRegular():
			n, err := writeFile(tw, s.FS, p, rel, mtime)
			if err != nil {
				return err
			}
			stats.Files++
			stats.Bytes += n
			return nil
		default:
			stats.Skipped = append(stats.Skipped, rel)
			return nil
		}
	})
	if err != nil {
		return stats, fmt.Errorf("git: export: %w", err)
	}
	if err := tw.Close(); err != nil {
		return stats, fmt.Errorf("git: export: %w", err)
	}
	return stats, nil
}

func writeFile(tw *tar.Writer, fsys fs.FS, p, rel string, mtime time.Time) (int64, error) {
	f, err := fsys.Open(p)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	mode := int64(0o644)
	if fi.Mode()&0o111 != 0 {
		mode = 0o755
	}
	size := fi.Size()
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: rel, Mode: mode, Size: size, ModTime: mtime}); err != nil {
		return 0, err
	}
	if _, err := io.CopyN(tw, f, size); err != nil {
		return 0, err
	}
	return size, nil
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
// itself (content = target, mode fs.ModeSymlink); gitlinks have mode fs.ModeIrregular and no content.
// Open refuses a blob larger than lim.MaxBytes by its stored size, before reading it.
type treeFS struct {
	root  *object.Tree
	mtime time.Time
	lim   *ExportLimits
}

func (t *treeFS) entry(name string) (*object.TreeEntry, error) {
	if name == "." {
		return &object.TreeEntry{Name: ".", Mode: filemode.Dir, Hash: t.root.Hash}, nil
	}
	return t.root.FindEntry(name)
}

func (t *treeFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	e, err := t.entry(name)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	info := &entryInfo{fsys: t, e: e, name: path.Base(name)}
	switch {
	case e.Mode == filemode.Dir:
		tree := t.root
		if name != "." {
			if tree, err = t.root.Tree(name); err != nil {
				return nil, &fs.PathError{Op: "open", Path: name, Err: err}
			}
		}
		return &treeDir{fsys: t, tree: tree, info: info}, nil
	case e.Mode == filemode.Submodule:
		return &blobFile{info: info, r: eofReader{}}, nil
	default:
		f, err := t.root.TreeEntryFile(e)
		if err != nil {
			return nil, &fs.PathError{Op: "open", Path: name, Err: err}
		}
		if t.lim != nil && t.lim.MaxBytes > 0 && f.Size > t.lim.MaxBytes {
			return nil, &fs.PathError{Op: "open", Path: name, Err: fmt.Errorf("%w: file of %d bytes", ErrTooLarge, f.Size)}
		}
		r, err := f.Reader()
		if err != nil {
			return nil, &fs.PathError{Op: "open", Path: name, Err: err}
		}
		info.size, info.sized = f.Size, true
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
	e, err := t.entry(name)
	if err != nil {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrNotExist}
	}
	return &entryInfo{fsys: t, e: e, name: path.Base(name)}, nil
}

// entryInfo is the fs.FileInfo and fs.DirEntry of a tree entry; the blob size is read on demand.
type entryInfo struct {
	fsys  *treeFS
	e     *object.TreeEntry
	name  string
	size  int64
	sized bool
}

func (i *entryInfo) Name() string       { return i.name }
func (i *entryInfo) ModTime() time.Time { return i.fsys.mtime }
func (i *entryInfo) IsDir() bool        { return i.e.Mode == filemode.Dir }
func (i *entryInfo) Sys() any           { return nil }
func (i *entryInfo) Type() fs.FileMode  { return i.Mode().Type() }
func (i *entryInfo) Info() (fs.FileInfo, error) {
	return i, nil
}

func (i *entryInfo) Mode() fs.FileMode {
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
		all = append(all, &entryInfo{fsys: d.fsys, e: &d.tree.Entries[i], name: d.tree.Entries[i].Name})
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
