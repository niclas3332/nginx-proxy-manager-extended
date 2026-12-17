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
}

// DefaultLimits are the limits of every deploy.
var DefaultLimits = Limits{MaxFiles: 20000, MaxBytes: 1 << 30}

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
// On any error dst is removed. Disk-full errors wrap ErrStorageFull.
func Extract(ctx context.Context, src *os.File, size int64, dst string, lim Limits, now time.Time) (st Stats, err error) {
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
	x := &extractor{ctx: ctx, root: root, lim: lim, entries: map[string]entryKind{}}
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
		if err := stripTop(dst, top); err != nil {
			return Stats{}, err
		}
	}
	if err := normalize(dst, now); err != nil {
		return Stats{}, err
	}
	return Stats{Files: x.files, Bytes: x.bytes}, nil
}

type entryKind int

const (
	kindFile entryKind = iota + 1
	kindDir
	kindImplicitDir // a parent of an entry, not listed itself
)

type extractor struct {
	ctx     context.Context
	root    *os.Root
	lim     Limits
	entries map[string]entryKind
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
		if prev == kindFile || kind == kindFile {
			if prev == kindFile && kind == kindFile {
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
		if ok {
			break // its parents were recorded with it
		}
		if err := x.newDir(parent, kindImplicitDir); err != nil {
			return err
		}
	}
	if kind == kindFile {
		x.files++
		if x.files > x.lim.MaxFiles {
			return archiveErr("the archive has more than %d files", x.lim.MaxFiles)
		}
		x.entries[p] = kindFile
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
func (x *extractor) writeFile(p, name string, r io.Reader, wantCRC uint32, checkCRC bool) error {
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		if err := x.root.MkdirAll(p[:i], 0o755); err != nil {
			return x.fsErr(err, name)
		}
	}
	f, err := x.root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return x.fsErr(err, name)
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
		if !isDir && !mode.IsRegular() {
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
		if err := x.add(p, zf.Name, kindFile); err != nil {
			return err
		}
		raw, err := zf.OpenRaw()
		if err != nil {
			return archiveErr("entry %s is corrupt", quote(zf.Name))
		}
		data := io.NopCloser(raw)
		if zf.Method == zip.Deflate {
			data = flate.NewReader(raw)
		}
		err = x.writeFile(p, zf.Name, data, zf.CRC32, zf.CRC32 != 0)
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
		if err := x.writeFile(p, h.Name, tr, 0, false); err != nil {
			return err
		}
	}
}

// siteRoot applies Ruling 6: "" when index.html is at the top, else the single top-level
// folder that holds index.html.
func (x *extractor) siteRoot() (string, error) {
	if x.entries["index.html"] == kindFile {
		return "", nil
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
	if top != "" && x.entries[top] != kindFile && x.entries[top+"/index.html"] == kindFile {
		return top, nil
	}
	return "", archiveErr("index.html is missing at the top level")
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
func normalize(dst string, now time.Time) error {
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
		case !d.Type().IsRegular():
			return fmt.Errorf("sites: normalize: unexpected file type at %s", p)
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
