// Package runtimes downloads, verifies and manages the Node.js and PHP runtimes of apps (P13 Ruling 15). The
// runtimes table is the truth; files live in <Dir>/<kind>/<version>, temporary files in <Dir>/.tmp. npme never
// runs a runtime binary itself.
package runtimes

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// Kind is the language of a runtime.
type Kind string

const (
	KindNode Kind = "node"
	KindPHP  Kind = "php"
)

// Status values of an installed runtime. StatusWrongArch is never stored: List reports it for an installed
// runtime of another architecture (a data volume moved to another machine).
const (
	StatusInstalling = "installing"
	StatusInstalled  = "installed"
	StatusFailed     = "failed"
	StatusWrongArch  = "wrong_arch"
)

// DefaultNodeBaseURL is the Node.js download site.
const DefaultNodeBaseURL = "https://nodejs.org/dist"

const (
	downloadTimeout = 10 * time.Minute
	maxRedirects    = 3
	maxErrorLen     = 200
)

var (
	ErrBusy     = errors.New("another runtime install or delete is running")
	ErrNotFound = errors.New("runtime version not found")
	ErrInUse    = errors.New("the runtime is used by apps")
	ErrChecksum = errors.New("checksum mismatch")
)

// archiveLimits apply to every runtime archive.
var archiveLimits = sites.Limits{RootFile: "", Symlinks: true, KeepExec: true, MaxFiles: 50000, MaxBytes: 1 << 30}

// Installed is a runtime row as the UI shows it. UsedBy is filled by the caller (the apps that use it).
type Installed struct {
	Kind        Kind
	Version     string
	Arch        string
	Status      string
	Error       string
	SizeBytes   int64
	InstalledAt time.Time // time of the last status change
	Dir         string    // set only for an installed runtime of this architecture
	UsedBy      []string
}

// Available is a version that can be installed. LTS is the Node.js LTS codename or "".
type Available struct {
	Kind    Kind
	Version string
	LTS     string
}

type Options struct {
	Dir         string
	Store       *store.Store
	HTTP        *http.Client       // nil = own client; it honours HTTP(S)_PROXY (Ruling 15)
	NodeBaseURL string             // "" = DefaultNodeBaseURL
	Catalog     []byte             // php_catalog.json; nil = DefaultCatalog
	NodeKeys    openpgp.EntityList // keys that sign Node.js SHASUMS256.txt; nil = DefaultNodeKeys
	Arch        string             // runtime.GOARCH
	Version     string             // npme version for the User-Agent
	Now         func() time.Time
	Log         *slog.Logger
}

type key struct {
	kind    Kind
	version string
}

// Manager installs and deletes runtimes. One install or delete runs at a time in the instance.
type Manager struct {
	dir      string
	arch     string
	ua       string
	nodeBase string
	repo     repo
	hc       *http.Client
	catalog  Catalog
	nodeKeys openpgp.EntityList
	now      func() time.Time
	log      *slog.Logger
	wg       sync.WaitGroup
	stopCtx  context.Context // cancelled by Shutdown: a running install ends as failed
	stop     context.CancelFunc

	mu          sync.Mutex
	rows        map[key]row // nil until loaded from the database
	busy        bool
	nodeIndex   []Available
	nodeFetched time.Time
	nodeFetch   chan struct{} // closed when the running fetch of the Node.js index ends; nil = none runs
}

// New creates the manager and loads the runtimes table (a failed load is retried by the next call).
// It creates no directory: Install creates <Dir> and <Dir>/.tmp.
func New(o Options) *Manager {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.NodeBaseURL == "" {
		o.NodeBaseURL = DefaultNodeBaseURL
	}
	if o.Catalog == nil {
		o.Catalog = DefaultCatalog
	}
	if o.Version == "" {
		o.Version = "dev"
	}
	var c http.Client
	if o.HTTP != nil {
		c = *o.HTTP
	} else {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = http.ProxyFromEnvironment
		c.Transport = tr
	}
	c.CheckRedirect = checkRedirect
	m := &Manager{
		dir: o.Dir, arch: o.Arch, ua: "npme/" + o.Version, nodeBase: strings.TrimRight(o.NodeBaseURL, "/"),
		repo: repo{s: o.Store}, hc: &c, now: o.Now, log: o.Log,
	}
	m.stopCtx, m.stop = context.WithCancel(context.Background())
	cat, err := parseCatalog(o.Catalog)
	if err != nil {
		m.log.Error("the PHP runtime catalog is invalid; no PHP version can be installed", "error", err)
	}
	m.catalog = cat
	m.nodeKeys = o.NodeKeys
	if m.nodeKeys == nil {
		if m.nodeKeys, err = DefaultNodeKeys(); err != nil {
			m.log.Error("the Node.js release keys are invalid; no Node.js version can be installed", "error", err)
		}
	}
	m.mu.Lock()
	if err := m.loadLocked(context.Background()); err != nil {
		m.log.Error("load runtimes", "error", err)
	}
	m.mu.Unlock()
	return m
}

// loadLocked reads the table once. A row still "installing" belongs to an install that npme did not finish.
func (m *Manager) loadLocked(ctx context.Context) error {
	if m.rows != nil {
		return nil
	}
	rows, err := m.repo.List(ctx)
	if err != nil {
		return fmt.Errorf("runtimes: load: %w", err)
	}
	m.rows = make(map[key]row, len(rows))
	for _, w := range rows {
		if w.Status == StatusInstalling {
			w.Status, w.Error, w.At = StatusFailed, "the install was interrupted (npme stopped)", m.now().UTC()
			if err := m.repo.Put(ctx, w); err != nil {
				m.rows = nil
				return fmt.Errorf("runtimes: load: %w", err)
			}
		}
		m.rows[key{w.Kind, w.Version}] = w
	}
	return nil
}

func (m *Manager) tmpDir() string { return filepath.Join(m.dir, ".tmp") }

func (m *Manager) finalDir(kind Kind, version string) string {
	return filepath.Join(m.dir, string(kind), version)
}

func (m *Manager) toInstalled(w row) Installed {
	in := Installed{Kind: w.Kind, Version: w.Version, Arch: w.Arch, Status: w.Status, Error: w.Error, SizeBytes: w.SizeBytes, InstalledAt: w.At}
	if w.Status == StatusInstalled {
		if w.Arch != m.arch {
			in.Status = StatusWrongArch
		} else {
			in.Dir = m.finalDir(w.Kind, w.Version)
		}
	}
	return in
}

// List returns every runtime row, by kind and newest version first.
func (m *Manager) List(ctx context.Context) ([]Installed, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.loadLocked(ctx); err != nil {
		return nil, err
	}
	out := make([]Installed, 0, len(m.rows))
	for _, w := range m.rows {
		out = append(out, m.toInstalled(w))
	}
	slices.SortFunc(out, func(a, b Installed) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), compareVersions(b.Version, a.Version))
	})
	return out, nil
}

// Dir returns the directory of an installed runtime of this architecture. It reads only memory once the table
// was loaded (New loads it), so it is safe while a database transaction is open.
func (m *Manager) Dir(kind Kind, version string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.loadLocked(context.Background()); err != nil {
		m.log.Error("load runtimes", "error", err)
		return "", false
	}
	w, ok := m.rows[key{kind, version}]
	if !ok || w.Status != StatusInstalled || w.Arch != m.arch {
		return "", false
	}
	return m.finalDir(kind, version), true
}

// Available lists the Node.js versions of the index (cached 24 h, refresh fetches it again) and the PHP versions
// of the catalog for this architecture, newest first. An error means the Node.js index could not be fetched.
func (m *Manager) Available(ctx context.Context, refresh bool) ([]Available, error) {
	node, err := m.nodeReleases(ctx, refresh)
	if err != nil {
		return nil, err
	}
	out := slices.Clone(node)
	for _, p := range m.catalog.PHP {
		if _, ok := p.Files[m.arch]; ok {
			out = append(out, Available{Kind: KindPHP, Version: p.Version})
		}
	}
	slices.SortStableFunc(out, func(a, b Available) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), compareVersions(b.Version, a.Version))
	})
	return out, nil
}

// Install starts the download of a runtime in the background and returns at once; the row shows "installing",
// then "installed" or "failed". An installed runtime of this architecture is left alone (nil).
// ErrNotFound: the version is not in the Node.js index or the PHP catalog for this architecture. ErrBusy: another
// install or delete runs.
func (m *Manager) Install(ctx context.Context, kind Kind, version string) error {
	m.mu.Lock()
	busy := m.busy
	m.mu.Unlock()
	if busy {
		return ErrBusy
	}
	var job func(context.Context) (row, error)
	switch kind {
	case KindNode:
		if err := m.findNode(ctx, version); err != nil {
			return err
		}
		job = func(ctx context.Context) (row, error) { return m.installNode(ctx, version) }
	case KindPHP:
		rel, files, err := m.findPHP(version)
		if err != nil {
			return err
		}
		job = func(ctx context.Context) (row, error) { return m.installPHP(ctx, rel, files) }
	default:
		return ErrNotFound
	}

	m.mu.Lock()
	if m.busy {
		m.mu.Unlock()
		return ErrBusy
	}
	if err := m.loadLocked(ctx); err != nil {
		m.mu.Unlock()
		return err
	}
	k := key{kind, version}
	if w, ok := m.rows[k]; ok && w.Status == StatusInstalled && w.Arch == m.arch {
		m.mu.Unlock()
		return nil
	}
	m.busy = true
	m.mu.Unlock()

	start := row{Kind: kind, Version: version, Arch: m.arch, Status: StatusInstalling, At: m.now().UTC()}
	if err := m.put(ctx, start); err != nil {
		m.setIdle()
		return err
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer m.setIdle()
		bg := context.WithoutCancel(ctx)
		w, err := m.runJob(m.stopCtx, job)
		if err != nil {
			m.log.Error("runtime install failed", "kind", kind, "version", version, "error", err)
			msg := shortError(err)
			if m.stopCtx.Err() != nil {
				msg = "the install was interrupted (npme stopped)"
			}
			w = row{Kind: kind, Version: version, Arch: m.arch, Status: StatusFailed, Error: msg}
		} else {
			m.log.Info("runtime installed", "kind", kind, "version", version, "bytes", w.SizeBytes)
		}
		w.At = m.now().UTC()
		if err := m.put(bg, w); err != nil {
			m.log.Error("store runtime status", "kind", kind, "version", version, "error", err)
		}
	}()
	return nil
}

// runJob gives the job an empty <Dir>/.tmp and empties it again afterwards (spool files, unpacked parts and a
// replaced old directory).
func (m *Manager) runJob(ctx context.Context, job func(context.Context) (row, error)) (row, error) {
	if err := os.MkdirAll(m.dir, 0o755); err != nil {
		return row{}, fmt.Errorf("runtimes: %w", err)
	}
	if err := os.MkdirAll(m.tmpDir(), 0o700); err != nil {
		return row{}, fmt.Errorf("runtimes: %w", err)
	}
	if err := m.clearTmp(); err != nil {
		return row{}, err
	}
	defer func() {
		if err := m.clearTmp(); err != nil {
			m.log.Error("clean runtime temp dir", "error", err)
		}
	}()
	return job(ctx)
}

func (m *Manager) clearTmp() error {
	ents, err := os.ReadDir(m.tmpDir())
	if err != nil {
		return fmt.Errorf("runtimes: %w", err)
	}
	for _, e := range ents {
		if err := os.RemoveAll(filepath.Join(m.tmpDir(), e.Name())); err != nil {
			return fmt.Errorf("runtimes: %w", err)
		}
	}
	return nil
}

func (m *Manager) setIdle() {
	m.mu.Lock()
	m.busy = false
	m.mu.Unlock()
}

// put stores a row and mirrors it in memory.
func (m *Manager) put(ctx context.Context, w row) error {
	if err := m.repo.Put(ctx, w); err != nil {
		return fmt.Errorf("runtimes: store: %w", err)
	}
	m.mu.Lock()
	if m.rows != nil {
		m.rows[key{w.Kind, w.Version}] = w
	}
	m.mu.Unlock()
	return nil
}

// Delete removes a runtime row and its directory. inUse (called before any lock is taken) returns the apps that
// use the runtime: any → ErrInUse. ErrNotFound: no row. ErrBusy: an install or delete runs.
func (m *Manager) Delete(ctx context.Context, kind Kind, version string, inUse func(Kind, string) []string) error {
	if inUse != nil {
		if names := inUse(kind, version); len(names) > 0 {
			return fmt.Errorf("%w: %s", ErrInUse, strings.Join(names, ", "))
		}
	}
	m.mu.Lock()
	if m.busy {
		m.mu.Unlock()
		return ErrBusy
	}
	if err := m.loadLocked(ctx); err != nil {
		m.mu.Unlock()
		return err
	}
	if _, ok := m.rows[key{kind, version}]; !ok {
		m.mu.Unlock()
		return ErrNotFound
	}
	m.busy = true
	m.mu.Unlock()
	defer m.setIdle()

	// the row goes first: the table is the truth, a directory left behind is replaced by the next install
	if err := m.repo.Delete(ctx, kind, version); err != nil {
		return fmt.Errorf("runtimes: delete: %w", err)
	}
	m.mu.Lock()
	delete(m.rows, key{kind, version})
	m.mu.Unlock()
	final := m.finalDir(kind, version)
	if _, err := os.Lstat(final); err != nil {
		return nil
	}
	if err := os.MkdirAll(m.tmpDir(), 0o700); err != nil {
		m.log.Error("remove runtime dir", "dir", final, "error", err)
		return nil
	}
	gone := filepath.Join(m.tmpDir(), "delete-"+rand.Text())
	if err := os.Rename(final, gone); err != nil {
		m.log.Error("remove runtime dir", "dir", final, "error", err)
		return nil
	}
	if err := os.RemoveAll(gone); err != nil {
		m.log.Error("remove runtime dir", "dir", gone, "error", err)
	}
	return nil
}

// Wait blocks until a running install has finished (tests).
func (m *Manager) Wait() { m.wg.Wait() }

// Shutdown cancels a running install (its row becomes failed "interrupted") and waits until it has stored that
// row, at most until ctx ends.
func (m *Manager) Shutdown(ctx context.Context) {
	m.stop()
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		m.log.Warn("the runtime install did not end before the shutdown deadline")
	}
}

// place moves the finished stage directory to <Dir>/<kind>/<version>; a directory already there (left by a
// deleted or failed runtime, or of another architecture) is moved into .tmp first.
func (m *Manager) place(kind Kind, version, stage string) error {
	parent := filepath.Join(m.dir, string(kind))
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return fmt.Errorf("runtimes: %w", err)
	}
	final := filepath.Join(parent, version)
	if _, err := os.Lstat(final); err == nil {
		if err := os.Rename(final, filepath.Join(m.tmpDir(), "replaced-"+rand.Text())); err != nil {
			return fmt.Errorf("runtimes: %w", err)
		}
	}
	if err := os.Rename(stage, final); err != nil {
		return fmt.Errorf("runtimes: %w", err)
	}
	return nil
}

// downloadError is a failed download. Its text is safe to store and show.
type downloadError struct{ msg string }

func (e *downloadError) Error() string { return e.msg }

// IsDownloadError reports whether err is a failed download of the Node.js index (Available, Install): its text is
// safe to show.
func IsDownloadError(err error) bool {
	var de *downloadError
	return errors.As(err, &de)
}

// checkRedirect follows at most 3 redirects, only to https.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects {
		return &downloadError{"the download was redirected too often"}
	}
	if req.URL.Scheme != "https" {
		return &downloadError{"the download was redirected to an address without https"}
	}
	return nil
}

// get sends one GET and returns a 200 response.
func (m *Manager) get(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, &downloadError{"invalid download address"}
	}
	req.Header.Set("User-Agent", m.ua)
	resp, err := m.hc.Do(req)
	if err != nil {
		var de *downloadError
		switch {
		case errors.As(err, &de):
			return nil, de
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			return nil, &downloadError{req.URL.Host + " did not answer in time"}
		case ctx.Err() != nil:
			return nil, ctx.Err()
		}
		return nil, &downloadError{req.URL.Host + " is not reachable"}
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, &downloadError{fmt.Sprintf("%s answered HTTP %d", req.URL.Host, resp.StatusCode)}
	}
	return resp, nil
}

// fetchSmall reads a small document (index, checksum list) of at most max bytes.
func (m *Manager) fetchSmall(ctx context.Context, url string, max int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	resp, err := m.get(ctx, url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, &downloadError{"the download of " + filepath.Base(resp.Request.URL.Path) + " was interrupted"}
	}
	if int64(len(b)) > max {
		return nil, &downloadError{filepath.Base(resp.Request.URL.Path) + " is too large"}
	}
	return b, nil
}

// readErrReader remembers the last read error that is not io.EOF.
type readErrReader struct {
	r   io.Reader
	err error
}

func (r *readErrReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if err != nil && err != io.EOF {
		r.err = err
	}
	return n, err
}

// fetchVerified downloads url into a spool file in .tmp (at most sites.MaxUploadBytes, 10 min) and checks its
// SHA-256 against want before anything reads it. The caller closes the file; .tmp is emptied after the job.
func (m *Manager) fetchVerified(ctx context.Context, url, want, name, source string) (*os.File, int64, error) {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	resp, err := m.get(ctx, url)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body := &readErrReader{r: resp.Body}
	f, size, got, err := sites.Spool(body, m.tmpDir())
	if err != nil {
		var mbe *http.MaxBytesError
		switch {
		case errors.As(err, &mbe):
			return nil, 0, &downloadError{name + " is larger than 256 MiB"}
		case body.err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
			return nil, 0, &downloadError{"the download took longer than 10 minutes"}
		case body.err != nil:
			return nil, 0, &downloadError{"the download of " + name + " was interrupted"}
		}
		return nil, 0, err
	}
	if got != strings.ToLower(want) {
		f.Close()
		return nil, 0, fmt.Errorf("%w: %s does not match %s", ErrChecksum, name, source)
	}
	return f, size, nil
}

// extract unpacks a verified archive into dst (which must not exist).
func (m *Manager) extract(ctx context.Context, f *os.File, size int64, dst string) (sites.Stats, error) {
	return sites.Extract(ctx, f, size, dst, archiveLimits, m.now())
}

// shortError is the text stored in a failed row: fixed texts for known errors, never a path of the data dir.
func shortError(err error) string {
	var (
		de *downloadError
		ae *sites.ArchiveError
	)
	msg := "internal error (see the npme log)"
	switch {
	case errors.Is(err, ErrChecksum):
		msg = err.Error()
	case errors.As(err, &de):
		msg = de.msg
	case errors.As(err, &ae):
		msg = "the archive is invalid: " + ae.Reason
	case errors.Is(err, sites.ErrStorageFull):
		msg = "not enough disk space"
	case errors.Is(err, errContent):
		msg = err.Error()
	}
	if len(msg) > maxErrorLen {
		msg = msg[:maxErrorLen]
	}
	return msg
}

// errContent marks an archive that unpacked but lacks an expected file.
var errContent = errors.New("unexpected archive content")

// compareVersions compares dotted numeric versions ("26.15.0").
func compareVersions(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(as), len(bs)) {
		var x, y int
		if i < len(as) {
			x, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			y, _ = strconv.Atoi(bs[i])
		}
		if c := cmp.Compare(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// parseCatalog decodes and checks the PHP catalog: plain versions, https URLs and 64-character hex digests.
func parseCatalog(b []byte) (Catalog, error) {
	var c Catalog
	if err := json.Unmarshal(b, &c); err != nil {
		return Catalog{}, err
	}
	okFile := func(url, sha string) bool {
		return strings.HasPrefix(url, "https://") && isHex64(sha)
	}
	for _, p := range c.PHP {
		if !versionRe.MatchString(p.Version) {
			return Catalog{}, fmt.Errorf("invalid PHP version %q", p.Version)
		}
		for arch, f := range p.Files {
			if !okFile(f.CLI.URL, f.CLI.SHA256) || !okFile(f.FPM.URL, f.FPM.SHA256) {
				return Catalog{}, fmt.Errorf("PHP %s %s: invalid file entry", p.Version, arch)
			}
		}
	}
	if len(c.PHP) > 0 && (!versionRe.MatchString(c.Composer.Version) || !okFile(c.Composer.URL, c.Composer.SHA256)) {
		return Catalog{}, errors.New("invalid composer entry")
	}
	return c, nil
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return true
}
