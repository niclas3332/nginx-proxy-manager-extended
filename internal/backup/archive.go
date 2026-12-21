// Package backup holds the encrypted backup archive format and, later, the
// backup service built on it.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"filippo.io/age"
)

const (
	FormatName    = "npme-backup"
	FormatVersion = 1
	Ext           = ".npmebak"
)

var (
	ErrKeyMismatch = errors.New("backup: the master key does not open this backup")
	ErrInvalid     = errors.New("backup: invalid backup file")
	ErrStorageFull = errors.New("backup: not enough free disk space")
)

// scryptWorkFactor is the age scrypt work factor used when writing (about
// 256 MiB of memory at 18). The package tests lower it.
var scryptWorkFactor = 18

const (
	manifestName   = "manifest.json"
	maxManifest    = 16 << 20
	maxNameLen     = 4096
	maxSegmentLen  = 255
	minFreeBytes   = 256 << 20
	freeCheckEvery = 64 << 20
)

var (
	tableRe  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	siteIDRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Manifest is the last entry of every archive.
type Manifest struct {
	Format          string           `json:"format"`
	FormatVersion   int              `json:"format_version"`
	Kind            string           `json:"kind"`
	CreatedAt       time.Time        `json:"created_at"`
	NPMEVersion     string           `json:"npme_version"`
	Dialect         string           `json:"dialect"`
	ConfigSchema    int64            `json:"config_schema"`
	AnalyticsSchema int64            `json:"analytics_schema"` // 0 = not included
	Tables          map[string]int64 `json:"tables"`           // "config/<t>" | "analytics/<t>" -> rows
	Sites           SitesInfo        `json:"sites"`
	// Apps counts the app files (P18); zero when the backup has none.
	Apps    AppsInfo `json:"apps,omitzero"`
	Missing []string `json:"missing,omitempty"`
	// InstallationIDs are the installation ID of the backed-up installation and its previous IDs (the kv keys are not
	// in the dump): a restore adds them to the previous IDs of the restoring installation, so it takes over the DNS
	// records the old installation keeps for its hosts.
	InstallationIDs []string `json:"installation_ids,omitempty"`
}

// AppsInfo counts the archived app files: apps with files, versions (active and previous) and data folders.
type AppsInfo struct {
	Apps     int   `json:"apps"`
	Versions int   `json:"versions"`
	Data     int   `json:"data"`
	Files    int   `json:"files"`
	Bytes    int64 `json:"bytes"`
}

// SitesInfo counts the archived static site files.
type SitesInfo struct {
	Sites int   `json:"sites"`
	Files int   `json:"files"`
	Bytes int64 `json:"bytes"`
}

// Writer writes age(scrypt) -> gzip -> tar.
type Writer struct {
	age io.WriteCloser
	gz  *gzip.Writer
	tw  *tar.Writer
	tmp string
}

// NewWriter encrypts with the master key text as scrypt passphrase. tmpDir is
// where Stream spools tables of unknown size.
func NewWriter(dst io.Writer, masterKey, tmpDir string) (*Writer, error) {
	rcp, err := age.NewScryptRecipient(masterKey)
	if err != nil {
		return nil, fmt.Errorf("backup: key: %w", err)
	}
	rcp.SetWorkFactor(scryptWorkFactor)
	aw, err := age.Encrypt(dst, rcp)
	if err != nil {
		return nil, fmt.Errorf("backup: encrypt: %w", err)
	}
	gz := gzip.NewWriter(aw)
	return &Writer{age: aw, gz: gz, tw: tar.NewWriter(gz), tmp: tmpDir}, nil
}

// File writes a regular file (0644) of exactly size bytes.
func (w *Writer) File(name string, size int64, r io.Reader) error {
	return w.FileMode(name, size, 0o644, r)
}

// FileMode is File with mode 0755 (exec) or 0644 (app files keep their exec bit).
func (w *Writer) FileMode(name string, size int64, mode int64, r io.Reader) error {
	hdr := &tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: mode, Size: size}
	if err := w.tw.WriteHeader(hdr); err != nil {
		return err
	}
	n, err := io.Copy(w.tw, r)
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("backup: %s: wrote %d of %d bytes", name, n, size)
	}
	return nil
}

// Stream writes a file whose size is unknown: fn writes into a temp file in
// the writer's tmp dir, which is then added with File.
func (w *Writer) Stream(name string, fn func(io.Writer) error) error {
	f, err := os.CreateTemp(w.tmp, "stream-*")
	if err != nil {
		return err
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()
	if err := fn(f); err != nil {
		return err
	}
	size, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return w.File(name, size, f)
}

// Dir writes a directory entry (0755).
func (w *Writer) Dir(name string) error {
	return w.tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: strings.TrimSuffix(name, "/") + "/", Mode: 0o755})
}

// Symlink writes a symbolic link.
func (w *Writer) Symlink(name, target string) error {
	return w.tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: name, Linkname: target, Mode: 0o777})
}

// Close writes manifest.json last, then closes tar, gzip and age.
func (w *Writer) Close(m Manifest) error {
	m.Format, m.FormatVersion = FormatName, FormatVersion
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	err = w.File(manifestName, int64(len(b)), strings.NewReader(string(b)))
	for _, c := range []func() error{w.tw.Close, w.gz.Close, w.age.Close} {
		if cerr := c(); err == nil {
			err = cerr
		}
	}
	return err
}

// Entry describes one archive entry.
type Entry struct {
	Name   string // without a trailing slash
	Type   byte   // tar.TypeReg, tar.TypeDir or tar.TypeSymlink
	Size   int64
	Target string // symlinks only
	Exec   bool   // a regular file with an x bit (app files)
}

type nameKind int

const (
	kFile nameKind = iota + 1
	kDir
	kImplicit
)

// Reader reads and checks an archive entry by entry.
type Reader struct {
	gz       *gzip.Reader
	tr       *tar.Reader
	seen     map[string]nameKind
	manifest Manifest
	done     bool
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// NewReader opens the age layer. A wrong key gives ErrKeyMismatch.
func NewReader(src io.Reader, masterKey string) (*Reader, error) {
	id, err := age.NewScryptIdentity(masterKey)
	if err != nil {
		return nil, fmt.Errorf("backup: key: %w", err)
	}
	id.SetMaxWorkFactor(20)
	ar, err := age.Decrypt(src, id)
	if err != nil {
		var nm *age.NoIdentityMatchError
		if errors.As(err, &nm) || errors.Is(err, age.ErrIncorrectIdentity) {
			return nil, ErrKeyMismatch
		}
		return nil, invalid("%v", err)
	}
	gz, err := gzip.NewReader(ar)
	if err != nil {
		return nil, invalid("%v", err)
	}
	return &Reader{gz: gz, tr: tar.NewReader(gz), seen: map[string]nameKind{}}, nil
}

type entryReader struct{ r io.Reader }

func (e entryReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF {
		err = invalid("%v", err)
	}
	return n, err
}

// Next returns the next entry and its content. After manifest.json it drains
// the stream and returns io.EOF. The content is valid until the next call.
func (r *Reader) Next() (Entry, io.Reader, error) {
	if r.done {
		return Entry{}, nil, io.EOF
	}
	hdr, err := r.tr.Next()
	if err == io.EOF {
		return Entry{}, nil, invalid("manifest.json is missing (truncated archive)")
	}
	if err != nil {
		return Entry{}, nil, invalid("%v", err)
	}
	e, err := r.checkEntry(hdr)
	if err != nil {
		return Entry{}, nil, err
	}
	if e.Name != manifestName {
		return e, entryReader{r.tr}, nil
	}
	b, err := io.ReadAll(io.LimitReader(r.tr, maxManifest+1))
	if err != nil {
		return Entry{}, nil, invalid("%v", err)
	}
	if len(b) > maxManifest {
		return Entry{}, nil, invalid("manifest.json is too large")
	}
	if err := json.Unmarshal(b, &r.manifest); err != nil {
		return Entry{}, nil, invalid("manifest.json: %v", err)
	}
	if r.manifest.Format != FormatName {
		return Entry{}, nil, invalid("unknown format %q", r.manifest.Format)
	}
	if r.manifest.FormatVersion > FormatVersion {
		return Entry{}, nil, fmt.Errorf("%w: format version %d", ErrVersionUnsupported, r.manifest.FormatVersion)
	}
	if r.manifest.FormatVersion < 1 {
		return Entry{}, nil, invalid("unsupported format version %d", r.manifest.FormatVersion)
	}
	if _, err := r.tr.Next(); err != io.EOF {
		return Entry{}, nil, invalid("data after manifest.json")
	}
	// Read to the end so age verifies its last chunk.
	if _, err := io.Copy(io.Discard, r.gz); err != nil {
		return Entry{}, nil, invalid("%v", err)
	}
	r.done = true
	return Entry{}, nil, io.EOF
}

// Manifest returns the manifest once Next returned io.EOF.
func (r *Reader) Manifest() (Manifest, bool) { return r.manifest, r.done }

// checkEntry applies the archive entry safety rules.
func (r *Reader) checkEntry(hdr *tar.Header) (Entry, error) {
	e := Entry{Type: hdr.Typeflag, Size: hdr.Size, Exec: hdr.Mode&0o111 != 0}
	switch hdr.Typeflag {
	case tar.TypeReg:
	case tar.TypeDir:
		e.Name = strings.TrimSuffix(hdr.Name, "/")
	case tar.TypeSymlink:
		e.Target = hdr.Linkname
	default:
		return e, invalid("entry %q has a forbidden type", hdr.Name)
	}
	if e.Name == "" {
		e.Name = hdr.Name
	}
	if hdr.Typeflag != tar.TypeReg && hdr.Size != 0 {
		return e, invalid("entry %q has data", e.Name)
	}
	name := e.Name
	if name == "" || len(name) > maxNameLen || strings.ContainsAny(name, "\x00\\") ||
		!filepath.IsLocal(name) || path.Clean(name) != name {
		return e, invalid("entry name %q is not allowed", name)
	}
	parts := strings.Split(name, "/")
	for _, p := range parts {
		if len(p) > maxSegmentLen {
			return e, invalid("entry name %q is not allowed", name)
		}
	}
	isDir := hdr.Typeflag == tar.TypeDir
	isReg := hdr.Typeflag == tar.TypeReg
	switch {
	case name == manifestName:
		if !isReg {
			return e, invalid("manifest.json must be a file")
		}
	case len(parts) == 2 && (parts[0] == "config" || parts[0] == "analytics"):
		t, ok := strings.CutSuffix(parts[1], ".jsonl")
		if !ok || !tableRe.MatchString(t) || !isReg {
			return e, invalid("entry name %q is not allowed", name)
		}
	case parts[0] == "files" && (len(parts) == 1 || len(parts) == 2 && parts[1] == "sites"):
		if !isDir {
			return e, invalid("entry name %q is not allowed", name)
		}
	case len(parts) >= 3 && parts[0] == "files" && parts[1] == "sites" && siteIDRe.MatchString(parts[2]):
		if len(parts) == 3 && !isDir {
			return e, invalid("entry name %q is not allowed", name)
		}
		if hdr.Typeflag == tar.TypeSymlink && len(parts) >= 4 {
			switch err := checkLink(nil, strings.Join(parts[3:], "/"), hdr.Linkname); {
			case errors.Is(err, errLinkTarget):
				return e, invalid("symlink %q has a forbidden target", name)
			case err != nil:
				return e, invalid("symlink %q points outside its site", name)
			}
		}
	case len(parts) >= 2 && parts[0] == "files" && parts[1] == "apps":
		base, ok := appBase(parts)
		switch {
		case !ok:
			return e, invalid("entry name %q is not allowed", name)
		case len(parts) <= base && !isDir:
			return e, invalid("entry name %q is not allowed", name)
		case hdr.Typeflag == tar.TypeSymlink:
			switch err := checkLink(nil, strings.Join(parts[base:], "/"), hdr.Linkname); {
			case errors.Is(err, errLinkTarget):
				return e, invalid("symlink %q has a forbidden target", name)
			case err != nil:
				return e, invalid("symlink %q points outside its folder", name)
			}
		}
	default:
		return e, invalid("entry name %q is not allowed", name)
	}
	if hdr.Typeflag == tar.TypeSymlink && !(len(parts) >= 4 && parts[0] == "files") {
		return e, invalid("symlink %q is not allowed here", name)
	}
	if err := r.track(name, parts, isDir); err != nil {
		return e, err
	}
	return e, nil
}

// appBase checks the folder part of an app entry name and returns the number of parts of its root folder:
// files/apps/<app id>/data (4) or files/apps/<app id>/versions/<version id>/app (6). Entries above a root are folders
// (len(parts) <= base). ok is false for any other name.
func appBase(parts []string) (base int, ok bool) {
	n := len(parts)
	if n == 2 {
		return 3, true // files/apps
	}
	if !siteIDRe.MatchString(parts[2]) {
		return 0, false
	}
	if n == 3 {
		return 4, true
	}
	switch parts[3] {
	case "data":
		return 4, true
	case "versions":
		if n == 4 {
			return 5, true
		}
		if !siteIDRe.MatchString(parts[4]) {
			return 0, false
		}
		if n >= 6 && parts[5] != "app" {
			return 0, false
		}
		return 6, true
	}
	return 0, false
}

// Link refusals of checkLink (the writer and the reader use the same rules, so a backup npme writes restores).
var (
	errLinkTarget = errors.New("link target not supported")
	errLinkLeaves = errors.New("link leaves the site")
)

// maxLinkHops bounds the links checkLink follows for one link (also against loops).
const maxLinkHops = 40

// checkLink checks a symlink of a site: name is its path below the site folder, target its text. The target must be
// relative (no NUL, no backslash, at most maxNameLen) and resolve strictly inside the site (not to the site folder
// itself). With root (the site folder) the links on the way are followed too, so a chain cannot leave the site; with
// nil only the text counts (a component that does not exist yet is taken as a folder).
func checkLink(root *os.Root, name, target string) error {
	if target == "" || len(target) > maxNameLen || strings.ContainsAny(target, "\x00\\") || path.IsAbs(target) {
		return errLinkTarget
	}
	var dir []string
	if d := path.Dir(name); d != "." {
		dir = strings.Split(d, "/")
	}
	hops := maxLinkHops
	res, err := walkLink(root, dir, target, &hops)
	if err != nil {
		return err
	}
	if len(res) == 0 {
		return errLinkLeaves // the site folder itself
	}
	return nil
}

// walkLink resolves target from the folder cur (components below the site folder). A component that is a link in
// root is replaced by its own resolution. Going above the site folder is errLinkLeaves.
func walkLink(root *os.Root, cur []string, target string, hops *int) ([]string, error) {
	for _, c := range strings.Split(target, "/") {
		switch c {
		case "", ".":
			continue
		case "..":
			if len(cur) == 0 {
				return nil, errLinkLeaves
			}
			cur = cur[:len(cur)-1]
			continue
		}
		next := append(cur[:len(cur):len(cur)], c)
		if root != nil {
			p := strings.Join(next, "/")
			if fi, err := root.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				if *hops--; *hops < 0 {
					return nil, errLinkLeaves
				}
				t, err := root.Readlink(p)
				if err != nil || t == "" || path.IsAbs(t) || strings.ContainsAny(t, "\x00\\") {
					return nil, errLinkLeaves
				}
				if next, err = walkLink(root, cur, t, hops); err != nil {
					return nil, err
				}
			}
		}
		cur = next
	}
	return cur, nil
}

// track rejects duplicates and a name used both as file and directory.
func (r *Reader) track(name string, parts []string, isDir bool) error {
	for i := 1; i < len(parts); i++ {
		p := strings.Join(parts[:i], "/")
		switch r.seen[p] {
		case kFile:
			return invalid("%q is both a file and a directory", p)
		case 0:
			r.seen[p] = kImplicit
		}
	}
	switch k := r.seen[name]; {
	case k == 0:
	case k == kImplicit && isDir:
	default:
		return invalid("duplicate entry %q", name)
	}
	if isDir {
		r.seen[name] = kDir
	} else {
		r.seen[name] = kFile
	}
	return nil
}

// Extract unpacks the archive into dst (which must exist) through os.Root.
// free reports the free bytes of dst's volume; it is checked at the start and
// every 64 MiB.
func Extract(src io.Reader, masterKey, dst string, free func() (int64, error)) (Manifest, error) {
	r, err := NewReader(src, masterKey)
	if err != nil {
		return Manifest{}, err
	}
	root, err := os.OpenRoot(dst)
	if err != nil {
		return Manifest{}, err
	}
	defer root.Close()
	var sinceCheck int64 = freeCheckEvery // forces the first check
	check := func(n int64) error {
		sinceCheck += n
		if sinceCheck < freeCheckEvery {
			return nil
		}
		sinceCheck = 0
		f, err := free()
		if err != nil {
			return err
		}
		if f < minFreeBytes {
			return ErrStorageFull
		}
		return nil
	}
	var links []Entry
	spools := newAppSpools(root)
	defer spools.close()
	for {
		e, content, err := r.Next()
		if err == io.EOF {
			if err := checkExtractedLinks(root, links); err != nil {
				return Manifest{}, err
			}
			if err := spools.finish(); err != nil {
				return Manifest{}, storageErr(err)
			}
			m, _ := r.Manifest()
			return m, nil
		}
		if err != nil {
			return Manifest{}, err
		}
		if err := check(0); err != nil {
			return Manifest{}, err
		}
		if strings.HasPrefix(e.Name, "files/apps/") || e.Name == "files/apps" {
			// app files are not unpacked by npme: they go into one tar per folder, which the apps service extracts as
			// the app uid after the restore (P18)
			if err := spools.add(e, content, check); err != nil {
				return Manifest{}, storageErr(err)
			}
			continue
		}
		switch e.Type {
		case tar.TypeDir:
			err = root.MkdirAll(e.Name, 0o755)
		case tar.TypeSymlink:
			if err = root.MkdirAll(path.Dir(e.Name), 0o755); err == nil {
				err = root.Symlink(e.Target, e.Name)
				links = append(links, e)
			}
		default:
			err = extractFile(root, e, content, check)
		}
		if err != nil {
			return Manifest{}, err
		}
	}
}

// checkExtractedLinks checks every extracted site link again with all links of its site in place (a chain of links
// can leave the site although each link alone stays inside).
func checkExtractedLinks(root *os.Root, links []Entry) error {
	for _, e := range links {
		parts := strings.Split(e.Name, "/") // files/sites/<id>/<rel>, checked by checkEntry
		site, err := root.OpenRoot(strings.Join(parts[:3], "/"))
		if err != nil {
			return err
		}
		err = checkLink(site, strings.Join(parts[3:], "/"), e.Target)
		_ = site.Close()
		if err != nil {
			return invalid("symlink %q points outside its site", e.Name)
		}
	}
	return nil
}

func extractFile(root *os.Root, e Entry, content io.Reader, check func(int64) error) error {
	if err := root.MkdirAll(path.Dir(e.Name), 0o755); err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if !strings.HasPrefix(e.Name, "files/") {
		mode = 0o600
	}
	f, err := root.OpenFile(e.Name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	buf := make([]byte, 256<<10)
	for {
		n, rerr := content.Read(buf)
		if n > 0 {
			if err := check(int64(n)); err != nil {
				_ = f.Close()
				return err
			}
			if _, err := f.Write(buf[:n]); err != nil {
				_ = f.Close()
				return err
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = f.Close()
			return rerr
		}
	}
	return f.Close()
}

// Validate reads the whole archive without writing anything.
func Validate(src io.Reader, masterKey string) (Manifest, error) {
	r, err := NewReader(src, masterKey)
	if err != nil {
		return Manifest{}, err
	}
	for {
		_, content, err := r.Next()
		if err == io.EOF {
			m, _ := r.Manifest()
			return m, nil
		}
		if err != nil {
			return Manifest{}, err
		}
		if _, err := io.Copy(io.Discard, content); err != nil {
			return Manifest{}, err
		}
	}
}
