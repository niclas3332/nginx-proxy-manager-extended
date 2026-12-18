package npmimport

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"container/heap"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Limits for archives and folders (global constraints).
const (
	MaxUploadBytes  = 256 << 20 // archive size
	maxUncompressed = 2 << 30   // bytes read after decompression, and bytes read from entries
	maxEntries      = 100_000   // archive entries or folder entries
	maxDBBytes      = 1 << 30   // database.sqlite and database.sqlite-wal, each
	maxPEMFileBytes = 64 << 10  // each PEM file; bigger files are ignored
	MaxPEMBytes     = 64 << 20  // all PEM bytes held in memory during one read
	maxDirDepth     = 6         // folder source: deepest path below the root
)

// ErrSourceInvalid is wrapped by every format and limit error of ReadArchive and ReadDir.
var ErrSourceInvalid = errors.New("not a readable NPM export")

type PEMPair struct{ Chain, Key string }

// Files are the parts of an NPM installation the importer needs. PEMs are in memory; DBPath is a temporary copy.
type Files struct {
	DBPath                           string          // "" when no database.sqlite was found; "<workDir>/<random>/database.sqlite"
	LetsEncrypt                      map[int]PEMPair // NPM certificate id → chain and key
	CustomSSL                        map[int]PEMPair
	FoundLetsEncrypt, FoundCustomSSL bool  // a letsencrypt/ (live/ or archive/) or custom_ssl/ directory was seen
	Unreadable                       int   // ReadDir only: entries skipped because of missing permissions
	FromAPI                          bool  // read through NPM's API: it hides keys, DNS credentials and access list passwords
	TooLarge                         []int // API only: letsencrypt certificates left out at the MaxPEMBytes cap

	dir string // <workDir>/<random>, removed by Cleanup
}

// Cleanup removes the temporary DB copy and its directory. Safe to call twice.
func (f *Files) Cleanup() {
	if f.dir != "" {
		os.RemoveAll(f.dir)
		f.dir = ""
	}
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrSourceInvalid, fmt.Sprintf(format, a...))
}

// asInvalid marks a read or parse error of the source. The original error stays in the chain
// (for example *http.MaxBytesError).
func asInvalid(err error) error {
	if errors.Is(err, ErrSourceInvalid) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrSourceInvalid, err)
}

var (
	errUploadTooBig   = invalid("archive is larger than %d MiB", MaxUploadBytes>>20)
	errExpandsTooBig  = invalid("archive expands to more than %d GiB", maxUncompressed>>30)
	errTooManyEntries = invalid("more than %d entries", maxEntries)
	errPEMTooBig      = invalid("certificate files exceed %d MiB", MaxPEMBytes>>20)
)

// capReader returns err once more than *left bytes were read through it. left may be shared.
type capReader struct {
	r    io.Reader
	left *int64
	err  error
}

func (c *capReader) Read(p []byte) (int, error) {
	if *c.left < 0 {
		return 0, c.err
	}
	if int64(len(p)) > *c.left+1 {
		p = p[:*c.left+1]
	}
	n, err := c.r.Read(p)
	*c.left -= int64(n)
	if *c.left < 0 {
		return n, c.err
	}
	return n, err
}

// readTagger remembers the last read error, so a copy can tell source errors from write errors.
type readTagger struct {
	r   io.Reader
	err error
}

func (t *readTagger) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err != nil && err != io.EOF {
		t.err = err
	}
	return n, err
}

// ReadArchive reads an uploaded NPM backup: gzip (1f 8b) → tar; "ustar" at 257 → tar; "PK\x03\x04" → zip
// (spooled to workDir, removed before return). Entry names are only matched, never used as write paths;
// only regular entries are read.
func ReadArchive(r io.Reader, workDir string) (_ Files, err error) {
	upload := int64(MaxUploadBytes)
	br := bufio.NewReaderSize(&capReader{r: r, left: &upload, err: errUploadTooBig}, 64<<10)
	head, perr := br.Peek(262)
	if perr != nil && perr != io.EOF {
		return Files{}, asInvalid(perr)
	}
	c, err := newCollector(workDir)
	if err != nil {
		return Files{}, err
	}
	done := false
	defer func() {
		if !done { // error or panic
			os.RemoveAll(c.tmp)
		}
	}()
	switch {
	case len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b:
		gz, gerr := gzip.NewReader(br)
		if gerr != nil {
			return Files{}, asInvalid(gerr)
		}
		err = c.readTar(gz)
	case len(head) >= 262 && string(head[257:262]) == "ustar":
		err = c.readTar(br)
	case len(head) >= 4 && string(head[:4]) == "PK\x03\x04":
		err = c.readZip(br)
	default:
		return Files{}, invalid("unknown archive format (expected .tar, .tar.gz or .zip)")
	}
	if err != nil {
		return Files{}, err
	}
	f, err := c.finish()
	if err != nil {
		return Files{}, err
	}
	done = true
	return f, nil
}

// ReadDir reads a mounted NPM folder read-only: max depth 6, directories named "logs" are skipped,
// symlinked directories are not entered, and a file symlink is followed only when it stays inside the
// resolved root (os.Root enforces this per open, without a check-then-use race).
func ReadDir(root, workDir string) (_ Files, err error) {
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		return Files{}, asInvalid(err)
	}
	rt, err := os.OpenRoot(real)
	if err != nil {
		return Files{}, asInvalid(err)
	}
	defer rt.Close()
	c, err := newCollector(workDir)
	if err != nil {
		return Files{}, err
	}
	done := false
	defer func() {
		if !done { // error or panic
			os.RemoveAll(c.tmp)
		}
	}()
	count := 0
	err = filepath.WalkDir(real, func(p string, d fs.DirEntry, werr error) error {
		if p == real {
			if werr != nil {
				return asInvalid(werr)
			}
			return nil
		}
		if werr != nil { // unreadable entry: skipped
			if errors.Is(werr, fs.ErrPermission) {
				c.files.Unreadable++
			}
			return nil
		}
		if count++; count > maxEntries {
			return errTooManyEntries
		}
		rel, rerr := filepath.Rel(real, p)
		if rerr != nil {
			return rerr
		}
		name := filepath.ToSlash(rel)
		t := c.classify(name)
		if d.IsDir() {
			if d.Name() == "logs" || strings.Count(name, "/")+1 >= maxDirDepth {
				return fs.SkipDir
			}
			return nil
		}
		if t.kind == kindNone || (!d.Type().IsRegular() && d.Type()&fs.ModeSymlink == 0) {
			return nil
		}
		// Follows a symlink only inside the root. O_NONBLOCK: a FIFO in the folder must not block the open.
		f, oerr := rt.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if oerr != nil {
			if errors.Is(oerr, fs.ErrPermission) {
				c.files.Unreadable++
			}
			return nil
		}
		defer f.Close()
		fi, ferr := f.Stat()
		if ferr != nil || !fi.Mode().IsRegular() {
			return nil
		}
		return c.add(t, fi.Size(), f)
	})
	if err != nil {
		return Files{}, err
	}
	f, err := c.finish()
	if err != nil {
		return Files{}, err
	}
	done = true
	return f, nil
}

type kind int

const (
	kindNone kind = iota
	kindDB
	kindWAL
	kindArchive // letsencrypt archive/npm-<N>/{fullchain,privkey}<K>.pem
	kindLive    // letsencrypt live/npm-<N>/{fullchain,privkey}.pem
	kindCustom  // custom_ssl/npm-<N>/{fullchain,privkey}.pem
)

// target is a wanted entry. dir is the cleaned directory of the entry (for PEMs the npm-<N> directory).
type target struct {
	kind kind
	name string
	dir  string
	n, k int
	part string // fullchain | privkey
}

type dbSlot struct {
	dir, path     string
	order         int
	hasDB, hasWAL bool
}

type pemKey struct {
	kind kind
	dir  string
	k    int
}

type pemParts struct {
	n          int
	order      int // first-seen order of dir
	chain, key string
}

type collector struct {
	tmp       string // <workDir>/<random>
	extracted int64  // remaining bytes that may be read from entries
	pemHeld   int64  // PEM bytes held in pems
	files     Files
	seen      map[string]bool
	slots     map[string]*dbSlot
	pems      map[pemKey]*pemParts
	archDirs  map[string]*archiveDir
	dirOrder  map[string]int
}

func newCollector(workDir string) (*collector, error) {
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(workDir, "npm-") // 0700
	if err != nil {
		return nil, err
	}
	return &collector{
		tmp: tmp, extracted: maxUncompressed,
		seen: map[string]bool{}, slots: map[string]*dbSlot{}, pems: map[pemKey]*pemParts{}, archDirs: map[string]*archiveDir{}, dirOrder: map[string]int{},
	}, nil
}

func (c *collector) readTar(r io.Reader) error {
	stream := int64(maxUncompressed)
	tr := tar.NewReader(&capReader{r: r, left: &stream, err: errExpandsTooBig})
	for n := 0; ; n++ {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) { // names are never used as paths
			return asInvalid(err)
		}
		if n >= maxEntries {
			return errTooManyEntries
		}
		t := c.classify(hdr.Name)
		if t.kind == kindNone || hdr.Typeflag != tar.TypeReg {
			continue // symlinks, hard links, devices, directories, unwanted files
		}
		if err := c.add(t, hdr.Size, tr); err != nil {
			return err
		}
	}
}

func (c *collector) readZip(r io.Reader) error {
	spool, err := os.OpenFile(filepath.Join(c.tmp, "upload.zip"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		spool.Close()
		os.Remove(spool.Name())
	}()
	src := &readTagger{r: r}
	sigs := &sigCounter{}
	size, err := io.Copy(io.MultiWriter(spool, sigs), src)
	if err != nil {
		if src.err != nil {
			return asInvalid(src.err)
		}
		return err
	}
	// zip.NewReader parses central directory headers until the signature stops (it checks the EOCD count only
	// modulo 65536), so the signature count is an upper bound on what it allocates.
	if sigs.n > maxEntries {
		return errTooManyEntries
	}
	zr, err := zip.NewReader(spool, size)
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) { // names are never used as paths
		return asInvalid(err)
	}
	if len(zr.File) > maxEntries {
		return errTooManyEntries
	}
	for _, f := range zr.File {
		t := c.classify(f.Name)
		if t.kind == kindNone || !f.Mode().IsRegular() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return asInvalid(err)
		}
		err = c.add(t, int64(min(f.UncompressedSize64, math.MaxInt64)), rc)
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

var centralDirSig = []byte("PK\x01\x02")

// sigCounter counts central directory header signatures in a byte stream, also across write boundaries.
type sigCounter struct {
	tail []byte // last up to 3 bytes written
	n    int
}

func (s *sigCounter) Write(p []byte) (int, error) {
	s.n += bytes.Count(append(append([]byte(nil), s.tail...), p[:min(len(p), 3)]...), centralDirSig) // spanning matches
	s.n += bytes.Count(p, centralDirSig)
	all := append(s.tail, p[max(0, len(p)-3):]...)
	s.tail = append([]byte(nil), all[max(0, len(all)-3):]...)
	return len(p), nil
}

// npmNumber parses a positive decimal without sign or leading zero (so "npm-01" cannot alias "npm-1").
func npmNumber(s string) int {
	if len(s) == 0 || len(s) > 9 || s[0] < '1' || s[0] > '9' {
		return 0
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0
		}
	}
	n, _ := strconv.Atoi(s)
	return n
}

// classify cleans an entry name, records the Found flags and reports whether the entry is wanted.
func (c *collector) classify(name string) target {
	clean := path.Clean("/" + strings.ReplaceAll(name, `\`, "/"))[1:]
	if clean == "" {
		return target{}
	}
	segs := strings.Split(clean, "/")
	for i, s := range segs {
		switch s {
		case "letsencrypt":
			c.files.FoundLetsEncrypt = true
		case "custom_ssl":
			c.files.FoundCustomSSL = true
		case "live", "archive":
			if i+1 < len(segs) {
				if id, ok := strings.CutPrefix(segs[i+1], "npm-"); ok && npmNumber(id) > 0 {
					c.files.FoundLetsEncrypt = true
				}
			}
		}
	}
	last := segs[len(segs)-1]
	dir := strings.Join(segs[:len(segs)-1], "/")
	switch last {
	case "database.sqlite":
		return target{kind: kindDB, name: clean, dir: dir}
	case "database.sqlite-wal":
		return target{kind: kindWAL, name: clean, dir: dir}
	}
	if len(segs) < 3 {
		return target{}
	}
	id, ok := strings.CutPrefix(segs[len(segs)-2], "npm-")
	n := npmNumber(id)
	if !ok || n == 0 {
		return target{}
	}
	t := target{name: clean, dir: dir, n: n}
	switch segs[len(segs)-3] {
	case "archive":
		for _, part := range []string{"fullchain", "privkey"} {
			if rest, ok := strings.CutPrefix(last, part); ok {
				if num, ok := strings.CutSuffix(rest, ".pem"); ok && npmNumber(num) > 0 {
					t.kind, t.k, t.part = kindArchive, npmNumber(num), part
					return t
				}
			}
		}
	case "live", "custom_ssl":
		if last == "fullchain.pem" || last == "privkey.pem" {
			t.kind, t.part = kindLive, strings.TrimSuffix(last, ".pem")
			if segs[len(segs)-3] == "custom_ssl" {
				t.kind = kindCustom
			}
			return t
		}
	}
	return target{}
}

// add reads one wanted regular entry. size is the declared size; the reads are capped anyway.
func (c *collector) add(t target, size int64, r io.Reader) error {
	if c.seen[t.name] {
		return invalid("duplicate entry %q", short(t.name))
	}
	c.seen[t.name] = true
	r = &capReader{r: r, left: &c.extracted, err: errExpandsTooBig}
	if t.kind == kindDB || t.kind == kindWAL {
		if size > maxDBBytes {
			return invalid("%s is larger than %d GiB", path.Base(t.name), maxDBBytes>>30)
		}
		return c.addDB(t, r)
	}
	if size > maxPEMFileBytes {
		return nil // ignored
	}
	var ad *archiveDir
	if t.kind == kindArchive {
		if ad = c.archDirs[t.dir]; ad == nil {
			ad = &archiveDir{}
			c.archDirs[t.dir] = ad
		}
		if t.k < ad.best {
			return nil // a higher K of this directory is already complete
		}
	}
	b, err := io.ReadAll(io.LimitReader(r, maxPEMFileBytes+1))
	if err != nil {
		return asInvalid(err)
	}
	if len(b) > maxPEMFileBytes {
		return nil // ignored
	}
	key := pemKey{kind: t.kind, dir: t.dir, k: t.k}
	p := c.pems[key]
	if p == nil {
		order, ok := c.dirOrder[t.dir]
		if !ok {
			order = len(c.dirOrder)
			c.dirOrder[t.dir] = order
		}
		p = &pemParts{n: t.n, order: order}
		c.pems[key] = p
		if ad != nil {
			heap.Push(&ad.ks, t.k)
		}
	}
	if t.part == "fullchain" {
		p.chain = string(b)
	} else {
		p.key = string(b)
	}
	c.pemHeld += int64(len(b))
	// Archive: once K is complete, the parts of every lower K of the directory are dropped.
	if ad != nil && p.chain != "" && p.key != "" && t.k > ad.best {
		ad.best = t.k
		for ad.ks.Len() > 0 && ad.ks[0] < ad.best {
			lower := pemKey{kind: kindArchive, dir: t.dir, k: heap.Pop(&ad.ks).(int)}
			if q := c.pems[lower]; q != nil {
				c.pemHeld -= int64(len(q.chain) + len(q.key))
				delete(c.pems, lower)
			}
		}
	}
	if c.pemHeld > MaxPEMBytes {
		return errPEMTooBig
	}
	return nil
}

// archiveDir tracks one letsencrypt archive/npm-<N> directory.
type archiveDir struct {
	best int   // highest complete K, 0 = none yet
	ks   kHeap // Ks with parts held, smallest first
}

type kHeap []int

func (h kHeap) Len() int           { return len(h) }
func (h kHeap) Less(i, j int) bool { return h[i] < h[j] }
func (h kHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *kHeap) Push(x any)        { *h = append(*h, x.(int)) }
func (h *kHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// addDB copies a database.sqlite(-wal) into its own slot directory; finish keeps the shortest path.
func (c *collector) addDB(t target, r io.Reader) error {
	s := c.slots[t.dir]
	if s == nil {
		p := filepath.Join(c.tmp, "db"+strconv.Itoa(len(c.slots)))
		if err := os.Mkdir(p, 0o700); err != nil {
			return err
		}
		s = &dbSlot{dir: t.dir, path: p, order: len(c.slots)}
		c.slots[t.dir] = s
	}
	name := "database.sqlite"
	if t.kind == kindWAL {
		name = "database.sqlite-wal"
	}
	f, err := os.OpenFile(filepath.Join(s.path, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	src := &readTagger{r: io.LimitReader(r, maxDBBytes+1)}
	n, err := io.Copy(f, src)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		if src.err != nil {
			return asInvalid(src.err)
		}
		return err
	}
	if n > maxDBBytes {
		return invalid("%s is larger than %d GiB", name, maxDBBytes>>30)
	}
	if t.kind == kindWAL {
		s.hasWAL = true
	} else {
		s.hasDB = true
	}
	return nil
}

func (c *collector) finish() (Files, error) {
	var best *dbSlot
	for _, s := range c.slots {
		if s.hasDB && (best == nil || len(s.dir) < len(best.dir) || len(s.dir) == len(best.dir) && s.order < best.order) {
			best = s
		}
	}
	if best != nil {
		c.files.DBPath = filepath.Join(c.tmp, "database.sqlite")
		if err := os.Rename(filepath.Join(best.path, "database.sqlite"), c.files.DBPath); err != nil {
			return Files{}, err
		}
		if best.hasWAL {
			if err := os.Rename(filepath.Join(best.path, "database.sqlite-wal"), c.files.DBPath+"-wal"); err != nil {
				return Files{}, err
			}
		}
	}
	for _, s := range c.slots {
		if err := os.RemoveAll(s.path); err != nil {
			return Files{}, err
		}
	}
	if best == nil {
		if err := os.Remove(c.tmp); err != nil {
			return Files{}, err
		}
	} else {
		c.files.dir = c.tmp
	}

	// Per NPM id: the shortest directory (then the first seen) with a complete pair; in archive/ the highest K.
	pick := func(k kind) map[int]PEMPair {
		type choice struct {
			key pemKey
			p   *pemParts
		}
		chosen := map[int]choice{}
		for key, p := range c.pems {
			if key.kind != k || p.chain == "" || p.key == "" {
				continue
			}
			cur, ok := chosen[p.n]
			if !ok || len(key.dir) < len(cur.key.dir) ||
				len(key.dir) == len(cur.key.dir) && (p.order < cur.p.order || p.order == cur.p.order && key.k > cur.key.k) {
				chosen[p.n] = choice{key, p}
			}
		}
		out := make(map[int]PEMPair, len(chosen))
		for n, ch := range chosen {
			out[n] = PEMPair{Chain: ch.p.chain, Key: ch.p.key}
		}
		return out
	}
	c.files.LetsEncrypt = pick(kindArchive)
	for n, p := range pick(kindLive) {
		if _, ok := c.files.LetsEncrypt[n]; !ok {
			c.files.LetsEncrypt[n] = p
		}
	}
	c.files.CustomSSL = pick(kindCustom)
	return c.files, nil
}

func short(s string) string {
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}
