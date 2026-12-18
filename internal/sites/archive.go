package sites

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

// MaxUploadBytes is the largest archive a deploy accepts.
const MaxUploadBytes = 256 << 20

// Limits caps what one archive may unpack to.
type Limits struct {
	MaxFiles int
	MaxBytes int64
	// RootFile marks the root of the content: it must exist at the top or in the only top-level folder.
	// "" = no marker: one top-level folder is stripped only when it is the only entry at the root.
	RootFile string
	// Symlinks allows symlink entries with a relative target that stays inside the root (a leading "../"
	// run is allowed, "." and ".." in the middle are not, so a chain of links cannot leave the root).
	// An entry below a symlink rejects the archive. Hard links, devices and FIFOs stay rejected.
	Symlinks bool
	// KeepExec gives regular files with any x bit in the tar header / zip attributes mode 0755, others 0644.
	KeepExec bool
	// KeepTop is a folder name that is never stripped as the only top-level folder (RootFile ""): the first part of
	// a PHP app's document root, so an archive with only public/ keeps it.
	KeepTop string
	// NoStrip never strips a single top-level folder (git trees keep their layout); a RootFile must be at the top.
	NoStrip bool
}

// DefaultLimits are the limits of every site deploy.
var DefaultLimits = Limits{MaxFiles: 20000, MaxBytes: 1 << 30, RootFile: "index.html"}

// AppLimits are the limits of app and runtime archives (the caller sets RootFile).
var AppLimits = Limits{MaxFiles: 200000, MaxBytes: 2 << 30, Symlinks: true, KeepExec: true}

// Stats describes an extracted site root.
type Stats struct {
	Files int
	Bytes int64
}

// ArchiveError is a client error: Reason is safe to show (entry names quoted with %q, cut to 200 bytes).
type ArchiveError struct{ Reason string }

func (e *ArchiveError) Error() string { return e.Reason }

func archiveErr(format string, args ...any) *ArchiveError {
	return &ArchiveError{Reason: fmt.Sprintf(format, args...)}
}

// quote cuts an entry name to 200 bytes and quotes it.
func quote(name string) string {
	if len(name) > 200 {
		name = name[:200]
	}
	return fmt.Sprintf("%q", name)
}

const (
	maxPathBytes    = 1024
	maxSegmentBytes = 255
	maxDepth        = 32
	// zipMetaBudget caps the bytes zip.NewReader may read (end record and central directory):
	// it keeps every entry header in memory, so a directory with millions of tiny entries must stop early.
	zipMetaBudget = 16 << 20
)

// storageErr wraps disk-full errors with ErrStorageFull.
func storageErr(err error) error {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return fmt.Errorf("%w: %w", ErrStorageFull, err)
	}
	return err
}

// Spool copies r into a new file under dir (0600) while hashing; at most max bytes (else *http.MaxBytesError from r).
// r is normally an http.MaxBytesReader; Spool also stops itself after MaxUploadBytes.
// The returned file is positioned at its start; the caller closes and removes it.
func Spool(r io.Reader, dir string) (f *os.File, size int64, sha256hex string, err error) {
	out, err := os.OpenFile(filepath.Join(dir, rand.Text()+".upload"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, 0, "", storageErr(fmt.Errorf("sites: spool: %w", err))
	}
	fail := func(err error) (*os.File, int64, string, error) {
		out.Close()
		os.Remove(out.Name())
		return nil, 0, "", err
	}
	h := sha256.New()
	size, err = io.Copy(io.MultiWriter(out, h), io.LimitReader(r, MaxUploadBytes+1))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return fail(err)
		}
		return fail(storageErr(fmt.Errorf("sites: spool: %w", err)))
	}
	if size > MaxUploadBytes {
		return fail(&http.MaxBytesError{Limit: MaxUploadBytes})
	}
	if _, err := out.Seek(0, io.SeekStart); err != nil {
		return fail(fmt.Errorf("sites: spool: %w", err))
	}
	return out, size, hex.EncodeToString(h.Sum(nil)), nil
}

type format int

const (
	formatZip format = iota + 1
	formatTar
	formatTarGz
)

// sniff detects the archive format by magic bytes, never by name.
func sniff(r io.ReaderAt, size int64) (format, error) {
	head := make([]byte, 512)
	n, err := r.ReadAt(head, 0)
	if err != nil && err != io.EOF {
		return 0, fmt.Errorf("sites: read upload: %w", err)
	}
	head = head[:n]
	switch {
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		return formatTarGz, nil
	case bytes.HasPrefix(head, []byte("PK\x03\x04")):
		return formatZip, nil
	case bytes.HasPrefix(head, []byte("PK\x05\x06")):
		return 0, archiveErr("empty archive")
	case len(head) >= 262 && string(head[257:262]) == "ustar":
		return formatTar, nil
	}
	return 0, archiveErr("not a zip or tar archive (upload a .zip, .tar.gz or .tar file)")
}

// Extract unpacks the archive in src (zip, tar or tar.gz, sniffed by magic bytes) into dst, which must not exist.
// It creates dst with os.Root-confined writes only, applies Rulings 5 and 6 and returns the stats of the site root.
// On any error dst is removed. Disk-full errors wrap ErrStorageFull. A read error of src itself (a local I/O
// error) is an internal error, never an *ArchiveError.
func Extract(ctx context.Context, src *os.File, size int64, dst string, lim Limits, now time.Time) (Stats, error) {
	sf := &srcFile{r: src}
	st, err := extract(ctx, sf, size, dst, lim, now)
	if err != nil && sf.err != nil {
		return Stats{}, storageErr(fmt.Errorf("sites: read the archive file: %w", sf.err))
	}
	return st, err
}

// srcFile keeps the first read error of the archive file, so Extract can tell a local I/O error from a damaged
// archive (the parsers report both as corrupt data).
type srcFile struct {
	r   io.ReaderAt
	err error
}

func (f *srcFile) ReadAt(p []byte, off int64) (int, error) {
	n, err := f.r.ReadAt(p, off)
	if err != nil && err != io.EOF && f.err == nil {
		f.err = err
	}
	return n, err
}

func extract(ctx context.Context, src io.ReaderAt, size int64, dst string, lim Limits, now time.Time) (st Stats, err error) {
	sr := io.NewSectionReader(src, 0, size)
	kind, err := sniff(sr, size)
	if err != nil {
		return Stats{}, err
	}
	if err := os.Mkdir(dst, 0o755); err != nil {
		return Stats{}, storageErr(fmt.Errorf("sites: create %s: %w", dst, err))
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dst)
		}
	}()
	root, err := os.OpenRoot(dst)
	if err != nil {
		return Stats{}, fmt.Errorf("sites: open %s: %w", dst, err)
	}
	x := &extractor{ctx: ctx, root: root, lim: lim, entries: map[string]entryKind{}, links: map[string]string{}}
	switch kind {
	case formatZip:
		err = x.zip(sr, size)
	case formatTar:
		err = x.tar(sr)
	case formatTarGz:
		var gz *gzip.Reader
		if gz, err = gzip.NewReader(sr); err != nil {
			err = archiveErr("invalid gzip data")
		} else {
			err = x.tar(gz)
		}
	}
	root.Close()
	if err != nil {
		return Stats{}, err
	}
	top, err := x.siteRoot()
	if err != nil {
		return Stats{}, err
	}
	if top != "" {
		// a link target was checked against the whole archive; the folder that is stripped is the new root
		for p, target := range x.links {
			if err := checkLinkTarget(strings.TrimPrefix(p, top+"/"), target); err != nil {
				return Stats{}, err
			}
		}
		if err := stripTop(dst, top); err != nil {
			return Stats{}, err
		}
	}
	if err := normalize(dst, now, lim); err != nil {
		return Stats{}, err
	}
	return Stats{Files: x.files, Bytes: x.bytes}, nil
}

type entryKind int

const (
	kindFile entryKind = iota + 1
	kindDir
	kindImplicitDir // a parent of an entry, not listed itself
	kindSymlink
)

type extractor struct {
	ctx     context.Context
	root    *os.Root
	lim     Limits
	entries map[string]entryKind
	links   map[string]string // symlink path -> target
	files   int
	dirs    int
	bytes   int64
}

// cleanName applies the name rules of Ruling 5. It returns the cleaned path, or skip for
// root entries (".", "./") and macOS metadata (__MACOSX/, .DS_Store).
func cleanName(name string, isDir bool) (clean string, skip bool, err error) {
	if !utf8.ValidString(name) {
		return "", false, archiveErr("entry name %s is not valid UTF-8", quote(name))
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", false, archiveErr("entry name %s contains a control character", quote(name))
		}
	}
	if strings.Contains(name, `\`) {
		return "", false, archiveErr(`entry name %s contains a backslash: re-create the zip with a current tool`, quote(name))
	}
	p := strings.TrimPrefix(name, "./")
	if p == "" || p == "." {
		if isDir {
			return "", true, nil
		}
		return "", false, archiveErr("invalid entry name %s", quote(name))
	}
	if isDir {
		p = strings.TrimSuffix(p, "/")
	}
	if strings.HasPrefix(p, "/") {
		return "", false, archiveErr("entry %s has an absolute path", quote(name))
	}
	if len(p) > maxPathBytes {
		return "", false, archiveErr("entry path %s is longer than %d bytes", quote(name), maxPathBytes)
	}
	segs := strings.Split(p, "/")
	if len(segs) > maxDepth {
		return "", false, archiveErr("entry %s is more than %d levels deep", quote(name), maxDepth)
	}
	appleDouble := false // macOS metadata ("._<name>"), written by bsdtar next to files with extended attributes
	for _, s := range segs {
		switch {
		case s == "":
			return "", false, archiveErr("entry name %s has an empty path segment", quote(name))
		case s == "." || s == "..":
			return "", false, archiveErr("entry name %s contains %q", quote(name), s)
		case len(s) > maxSegmentBytes:
			return "", false, archiveErr("entry name %s has a segment longer than %d bytes", quote(name), maxSegmentBytes)
		}
		if strings.HasPrefix(s, "._") {
			appleDouble = true
		}
	}
	if segs[0] == "__MACOSX" || segs[len(segs)-1] == ".DS_Store" || appleDouble {
		return "", true, nil
	}
	return p, false, nil
}

// add records an entry and its parents; it rejects duplicates and file/folder conflicts
// and creates listed folders (parents of files are created by writeFile).
func (x *extractor) add(p, name string, kind entryKind) error {
	if prev, ok := x.entries[p]; ok {
		if prev == kindFile || prev == kindSymlink || kind == kindFile || kind == kindSymlink {
			if (prev == kindFile || prev == kindSymlink) && (kind == kindFile || kind == kindSymlink) {
				return archiveErr("duplicate entry %s", quote(name))
			}
			return archiveErr("entry %s is both a file and a folder", quote(name))
		}
		if prev == kindDir {
			return archiveErr("duplicate entry %s", quote(name))
		}
	}
	for i := strings.LastIndexByte(p, '/'); i > 0; i = strings.LastIndexByte(p[:i], '/') {
		parent := p[:i]
		prev, ok := x.entries[parent]
		if prev == kindFile {
			return archiveErr("entry %s is inside a file", quote(name))
		}
		if prev == kindSymlink {
			return archiveErr("entry %s is written through a symlink", quote(name))
		}
		if ok {
			break // its parents were recorded with it
		}
		if err := x.newDir(parent, kindImplicitDir); err != nil {
			return err
		}
	}
	if kind == kindFile || kind == kindSymlink {
		x.files++
		if x.files > x.lim.MaxFiles {
			return archiveErr("the archive has more than %d files", x.lim.MaxFiles)
		}
		x.entries[p] = kind
		return nil
	}
	if _, ok := x.entries[p]; ok { // implicit before, now listed
		x.entries[p] = kindDir
	} else if err := x.newDir(p, kindDir); err != nil {
		return err
	}
	if err := x.root.MkdirAll(p, 0o755); err != nil {
		return x.fsErr(err, name)
	}
	return nil
}

func (x *extractor) newDir(p string, kind entryKind) error {
	x.dirs++
	if x.dirs > x.lim.MaxFiles {
		return archiveErr("the archive has more than %d folders", x.lim.MaxFiles)
	}
	x.entries[p] = kind
	return nil
}

// writeFile creates p (parents included) and copies r into it, counting the bytes while writing.
// With KeepExec and exec set the file gets mode 0755.
func (x *extractor) writeFile(p, name string, r io.Reader, wantCRC uint32, checkCRC, exec bool) error {
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		if err := x.root.MkdirAll(p[:i], 0o755); err != nil {
			return x.fsErr(err, name)
		}
	}
	f, err := x.root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return x.fsErr(err, name)
	}
	if exec && x.lim.KeepExec {
		if err := f.Chmod(0o755); err != nil {
			f.Close()
			return storageErr(fmt.Errorf("sites: write %s: %w", p, err))
		}
	}
	crc := crc32.NewIEEE()
	buf := make([]byte, 32<<10)
	for {
		if err := x.ctx.Err(); err != nil {
			f.Close()
			return err
		}
		n, rerr := r.Read(buf)
		if n > 0 {
			x.bytes += int64(n)
			if x.bytes > x.lim.MaxBytes {
				f.Close()
				return x.tooBig()
			}
			crc.Write(buf[:n])
			if _, err := f.Write(buf[:n]); err != nil {
				f.Close()
				return storageErr(fmt.Errorf("sites: write %s: %w", p, err))
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			f.Close()
			return x.readErr(rerr, name)
		}
	}
	if err := f.Close(); err != nil {
		return storageErr(fmt.Errorf("sites: write %s: %w", p, err))
	}
	if checkCRC && crc.Sum32() != wantCRC {
		return archiveErr("entry %s is corrupt (checksum mismatch)", quote(name))
	}
	return nil
}

func (x *extractor) tooBig() error {
	return archiveErr("the archive unpacks to more than %s", humanBytes(x.lim.MaxBytes))
}

// fsErr maps file system errors: a name clash the map did not catch (a case-insensitive
// file system) is a client error, everything else is internal.
func (x *extractor) fsErr(err error, name string) error {
	if errors.Is(err, fs.ErrExist) || errors.Is(err, syscall.ENOTDIR) {
		return archiveErr("duplicate entry %s", quote(name))
	}
	return storageErr(fmt.Errorf("sites: extract: %w", err))
}

var (
	errStreamTooBig = errors.New("stream too big")
	errMetaTooBig   = errors.New("zip directory too big")
)

func (x *extractor) readErr(err error, name string) error {
	switch {
	case errors.Is(err, errStreamTooBig):
		return x.tooBig()
	case x.ctx.Err() != nil:
		return x.ctx.Err()
	}
	return archiveErr("entry %s is corrupt", quote(name))
}

// zip extracts a zip archive. Contents are inflated from the raw data, so the header sizes are never trusted.
func (x *extractor) zip(r io.ReaderAt, size int64) error {
	br := &budgetReaderAt{r: r, left: zipMetaBudget}
	zr, err := zip.NewReader(br, size)
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		if errors.Is(err, errMetaTooBig) {
			return archiveErr("the zip has too many entries")
		}
		return archiveErr("invalid zip archive")
	}
	br.left = -1 // contents are limited by Limits, not by the budget
	if len(zr.File) == 0 {
		return archiveErr("empty archive")
	}
	for _, zf := range zr.File {
		if err := x.ctx.Err(); err != nil {
			return err
		}
		mode := zf.Mode()
		isDir := mode.IsDir()
		isLink := x.lim.Symlinks && mode.Type() == fs.ModeSymlink
		if !isDir && !isLink && !mode.IsRegular() {
			return archiveErr("entry %s is not a regular file or folder (symlinks, links and devices are not allowed)", quote(zf.Name))
		}
		if zf.Flags&0x41 != 0 {
			return archiveErr("entry %s is encrypted", quote(zf.Name))
		}
		if zf.Method != zip.Store && zf.Method != zip.Deflate {
			return archiveErr("entry %s uses compression method %d (only store and deflate are supported)", quote(zf.Name), zf.Method)
		}
		p, skip, err := cleanName(zf.Name, isDir)
		if err != nil {
			return err
		}
		if skip {
			continue
		}
		if isDir {
			if err := x.add(p, zf.Name, kindDir); err != nil {
				return err
			}
			continue
		}
		raw, err := zf.OpenRaw()
		if err != nil {
			return archiveErr("entry %s is corrupt", quote(zf.Name))
		}
		data := io.NopCloser(raw)
		if zf.Method == zip.Deflate {
			data = flate.NewReader(raw)
		}
		if isLink {
			target, rerr := io.ReadAll(io.LimitReader(data, maxPathBytes+1))
			data.Close()
			if rerr != nil {
				return archiveErr("entry %s is corrupt", quote(zf.Name))
			}
			if err := x.symlink(p, zf.Name, string(target)); err != nil {
				return err
			}
			continue
		}
		if err := x.add(p, zf.Name, kindFile); err != nil {
			data.Close()
			return err
		}
		err = x.writeFile(p, zf.Name, data, zf.CRC32, zf.CRC32 != 0, mode&0o111 != 0)
		data.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// tar extracts a tar stream. The whole stream (headers, padding and skipped entries included) is capped too.
func (x *extractor) tar(r io.Reader) error {
	cr := &cappedReader{r: r, left: x.lim.MaxBytes + 64<<20 + int64(x.lim.MaxFiles)*4096}
	tr := tar.NewReader(cr)
	for {
		if err := x.ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) {
			if errors.Is(err, errStreamTooBig) {
				return x.tooBig()
			}
			return archiveErr("invalid tar archive")
		}
		var isDir bool
		switch h.Typeflag {
		case tar.TypeReg:
		case tar.TypeDir:
			isDir = true
		case tar.TypeXGlobalHeader:
			continue // metadata only (git archive writes one)
		case tar.TypeSymlink:
			if !x.lim.Symlinks {
				return archiveErr("entry %s is not a regular file or folder (symlinks, links and devices are not allowed)", quote(h.Name))
			}
			p, skip, err := cleanName(h.Name, false)
			if err != nil {
				return err
			}
			if skip {
				continue
			}
			if err := x.symlink(p, h.Name, h.Linkname); err != nil {
				return err
			}
			continue
		default:
			return archiveErr("entry %s is not a regular file or folder (symlinks, links and devices are not allowed)", quote(h.Name))
		}
		for k := range h.PAXRecords {
			if strings.HasPrefix(k, "GNU.sparse.") {
				return archiveErr("entry %s is a sparse file", quote(h.Name))
			}
		}
		p, skip, err := cleanName(h.Name, isDir)
		if err != nil {
			return err
		}
		if skip {
			continue
		}
		if isDir {
			if err := x.add(p, h.Name, kindDir); err != nil {
				return err
			}
			continue
		}
		if err := x.add(p, h.Name, kindFile); err != nil {
			return err
		}
		if err := x.writeFile(p, h.Name, tr, 0, false, h.FileInfo().Mode()&0o111 != 0); err != nil {
			return err
		}
	}
}

// siteRoot applies Ruling 6: "" when the root file is at the top, else the single top-level
// folder that holds it. Without a RootFile it is the only top-level entry, when that is a folder. With NoStrip
// it is always "".
func (x *extractor) siteRoot() (string, error) {
	rf := x.lim.RootFile
	if rf != "" && x.entries[rf] == kindFile || rf == "" && x.lim.NoStrip {
		return "", nil
	}
	if x.lim.NoStrip {
		return "", archiveErr("%s is missing at the top level", rf)
	}
	var top string
	for p := range x.entries {
		first, _, _ := strings.Cut(p, "/")
		if top != "" && first != top {
			top = ""
			break
		}
		top = first
	}
	if rf == "" {
		if top != "" && top != x.lim.KeepTop && x.entries[top] != kindFile && x.entries[top] != kindSymlink {
			return top, nil
		}
		return "", nil
	}
	if top != "" && x.entries[top] != kindFile && x.entries[top+"/"+rf] == kindFile {
		return top, nil
	}
	return "", archiveErr("%s is missing at the top level", rf)
}

// symlink records and creates the symlink p -> target (Limits.Symlinks).
func (x *extractor) symlink(p, name, target string) error {
	if err := checkLinkTarget(p, target); err != nil {
		return err
	}
	if err := x.add(p, name, kindSymlink); err != nil {
		return err
	}
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		if err := x.root.MkdirAll(p[:i], 0o755); err != nil {
			return x.fsErr(err, name)
		}
	}
	if err := x.root.Symlink(target, p); err != nil {
		return x.fsErr(err, name)
	}
	x.links[p] = target
	return nil
}

// checkLinkTarget accepts a relative target that stays inside the root when resolved from the folder of the
// link p: a run of leading "../" (at most as many as p has folders) followed by plain names. "." and ".."
// after the first name are rejected, so a path through another link cannot climb out of the root.
func checkLinkTarget(p, target string) error {
	bad := func(why string) error {
		return archiveErr("symlink %s points to %s (%s)", quote(p), quote(target), why)
	}
	switch {
	case target == "" || len(target) > maxPathBytes:
		return bad("empty or too long")
	case !utf8.ValidString(target) || strings.Contains(target, `\`) || strings.IndexFunc(target, unicode.IsControl) >= 0:
		return bad("invalid characters")
	case strings.HasPrefix(target, "/"):
		return bad("absolute targets are not allowed")
	}
	up := strings.Count(p, "/")
	names := 0
	for _, seg := range strings.Split(strings.TrimSuffix(target, "/"), "/") {
		switch seg {
		case "", ".":
			return bad("empty or . segment")
		case "..":
			if names > 0 {
				return bad(".. after a name")
			}
			up--
			if up < 0 {
				return bad("leaves the root")
			}
		default:
			names++
		}
	}
	return nil
}

// stripTop makes dst/<top> the new dst: dst/<top> is renamed to a sibling, the now empty dst is
// removed and the sibling is renamed back. Every step runs inside a root on dst's parent.
func stripTop(dst, top string) (err error) {
	pr, err := os.OpenRoot(filepath.Dir(dst))
	if err != nil {
		return fmt.Errorf("sites: strip: %w", err)
	}
	defer pr.Close()
	base := filepath.Base(dst)
	tmp := "." + base + ".strip-" + rand.Text()
	if err := pr.Rename(base+"/"+top, tmp); err != nil {
		return fmt.Errorf("sites: strip: %w", err)
	}
	defer func() {
		if err != nil {
			pr.RemoveAll(tmp)
		}
	}()
	if err := pr.Remove(base); err != nil {
		return fmt.Errorf("sites: strip: %w", err)
	}
	if err := pr.Rename(tmp, base); err != nil {
		return fmt.Errorf("sites: strip: %w", err)
	}
	return nil
}

// normalize sets folders to 0755, files to 0644 and every mtime to now, so nginx can read the
// files and its ETag/Last-Modified change with every version.
func normalize(dst string, now time.Time, lim Limits) error {
	root, err := os.OpenRoot(dst)
	if err != nil {
		return fmt.Errorf("sites: normalize: %w", err)
	}
	defer root.Close()
	return fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("sites: normalize: %w", err)
		}
		mode := fs.FileMode(0o644)
		switch {
		case d.IsDir():
			mode = 0o755
		case d.Type() == fs.ModeSymlink && lim.Symlinks:
			return nil // Chmod and Chtimes would follow the link
		case !d.Type().IsRegular():
			return fmt.Errorf("sites: normalize: unexpected file type at %s", p)
		case lim.KeepExec:
			// the x bits were set from the tar header / zip attributes while writing
			info, err := d.Info()
			if err != nil {
				return fmt.Errorf("sites: normalize: %w", err)
			}
			if info.Mode()&0o111 != 0 {
				mode = 0o755
			}
		}
		if err := root.Chmod(p, mode); err != nil {
			return fmt.Errorf("sites: normalize: %w", err)
		}
		if err := root.Chtimes(p, now, now); err != nil {
			return fmt.Errorf("sites: normalize: %w", err)
		}
		return nil
	})
}

// budgetReaderAt fails reads once left bytes are used up; left < 0 means no limit.
type budgetReaderAt struct {
	r    io.ReaderAt
	left int64
}

func (b *budgetReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if b.left >= 0 {
		if int64(len(p)) > b.left {
			return 0, errMetaTooBig
		}
		b.left -= int64(len(p))
	}
	return b.r.ReadAt(p, off)
}

// cappedReader fails once more than left bytes were read.
type cappedReader struct {
	r    io.Reader
	left int64
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errStreamTooBig
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30 && n%(1<<30) == 0:
		return fmt.Sprintf("%d GiB", n>>30)
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%d MiB", n>>20)
	}
	return fmt.Sprintf("%d bytes", n)
}
