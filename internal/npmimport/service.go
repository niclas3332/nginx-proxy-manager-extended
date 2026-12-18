package npmimport

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

const (
	sessionTTL      = time.Hour
	maxCheckRounds  = 5
	maxNginxExcerpt = 2 << 10
	// dbReadTimeout bounds reading the NPM database (the MySQL/Postgres reader has no own deadline per query).
	dbReadTimeout = 60 * time.Second
)

// Session sources.
const (
	SourceUpload   = "upload"
	SourcePath     = "path"
	SourceDatabase = "database"
	SourceAPI      = "api"
)

// Deps are the services the importer writes through.
type Deps struct {
	Proxy      *proxy.Service
	Certs      *certs.Service
	Audit      *audit.Logger
	WorkDir    string // <data>/import
	ImportPath string // NPME_IMPORT_PATH
	Now        func() time.Time
	Log        *slog.Logger
}

// Found says what the source contained.
type Found struct {
	Database               string // sqlite | mysql | postgres | ""
	LetsEncrypt, CustomSSL bool
}

// Check is the result of the preview dry run.
type Check struct {
	OK   bool
	Diff string
	Err  error // the error that stopped the dry run (nil when OK)
}

// Session is a copy of the current session. Plan.Items still carry the mapped objects (plain-text passwords,
// keys, DNS values): callers copy only the item fields listed in Task 7's importItemBody, never the objects.
type Session struct {
	ID                   string
	Source               string // upload | path | database | api
	CreatedAt, ExpiresAt time.Time
	Found                Found
	NeedsDatabase        bool
	Plan                 Plan
	Check                Check
}

var (
	ErrNoSession       = errors.New("no import session")
	ErrBusy            = errors.New("an import is running")
	ErrPathUnavailable = errors.New("import path unavailable")
)

// ItemFailure is a run error caused by one item. Unwrap gives the service error (for the API's code mapping).
type ItemFailure struct {
	Key string
	Err error
}

func (e *ItemFailure) Error() string { return e.Key + ": " + e.Err.Error() }

func (e *ItemFailure) Unwrap() error { return e.Err }

type RunInput struct {
	SessionID string
	Selection []string
}

type RunItem struct{ Key, ID string }

type RunResult struct {
	DryRun       bool
	Items        []RunItem // every resolved item in dependency order, ID = the npme ID
	AutoIncluded []string
	Diff         string
	Counts       map[string]int // hosts, access_lists, certificates, dns_credentials
}

// Service holds at most one import session (in memory only, Ruling 3).
type Service struct {
	d   Deps
	log *slog.Logger
	now func() time.Time

	busy sync.Mutex // held by every open and run (TryLock → ErrBusy); serializes all work on a plan

	mu    sync.Mutex // guards cur, files and timer
	cur   *Session
	files Files       // PEMs of the current session (no DB copy), reused by OpenDatabase
	timer *time.Timer // drops the session (and its secrets) when the TTL ends
}

// ErrCheckIncomplete is wrapped when the preview dry run still failed after the last round.
var ErrCheckIncomplete = errors.New("the preview check did not finish")

// dropLocked removes the session and stops its timer. The caller holds s.mu.
func (s *Service) dropLocked() {
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.cur, s.files = nil, Files{}
}

// expire drops the session id when its TTL ends, unless another session replaced it.
func (s *Service) expire(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil && s.cur.ID == id {
		s.dropLocked()
	}
}

// New creates the service. Leftovers in the work dir (a crash during an upload can leave a plain-text NPM
// database copy) are removed.
func New(d Deps) *Service {
	s := &Service{d: d, log: d.Log, now: d.Now}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	if clean := filepath.Clean(d.WorkDir); d.WorkDir != "" && (clean == "/" || clean == "." || filepath.Base(clean) != "import") {
		s.log.Error("NPM import work dir must be a folder named import; not cleaned", "dir", d.WorkDir)
	} else if d.WorkDir != "" && within(d.ImportPath, d.WorkDir) {
		// NPM's data mounted there would be deleted.
		s.log.Warn("NPME_IMPORT_PATH is the NPM import work dir or inside it; the work dir is not cleaned", "dir", d.WorkDir, "import_path", d.ImportPath)
	} else if d.WorkDir != "" {
		if err := os.RemoveAll(d.WorkDir); err != nil {
			s.log.Error("cleaning the NPM import work dir failed", "dir", d.WorkDir, "error", err)
		}
		if err := os.MkdirAll(d.WorkDir, 0o700); err != nil {
			s.log.Error("creating the NPM import work dir failed", "dir", d.WorkDir, "error", err)
		}
	}
	return s
}

// within reports whether path is dir or inside it, compared as given (cleaned, absolute) and with symlinks resolved.
func within(path, dir string) bool {
	if path == "" || dir == "" {
		return false
	}
	real := func(p string) string {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return r
		}
		return p
	}
	inside := func(p, d string) bool {
		r, err := filepath.Rel(d, p)
		return err == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator))
	}
	absPath, errP := filepath.Abs(path)
	absDir, errD := filepath.Abs(dir)
	return (errP == nil && errD == nil && inside(absPath, absDir)) || inside(real(path), real(dir))
}

// OpenUpload reads an uploaded NPM archive and builds a new session.
func (s *Service) OpenUpload(ctx context.Context, a proxy.Actor, r io.Reader) (Session, error) {
	if !s.busy.TryLock() {
		return Session{}, ErrBusy
	}
	defer s.busy.Unlock()
	files, err := ReadArchive(r, s.d.WorkDir)
	if err != nil {
		return Session{}, err
	}
	defer files.Cleanup()
	return s.open(ctx, a, SourceUpload, files, nil, nil)
}

// OpenPath reads a folder below ImportPath (rel "" = ImportPath itself) and builds a new session.
func (s *Service) OpenPath(ctx context.Context, a proxy.Actor, rel string) (Session, error) {
	if !s.busy.TryLock() {
		return Session{}, ErrBusy
	}
	defer s.busy.Unlock()
	dir, err := s.resolvePath(rel)
	if err != nil {
		return Session{}, err
	}
	files, err := ReadDir(dir, s.d.WorkDir)
	if err != nil {
		return Session{}, err
	}
	defer files.Cleanup()
	return s.open(ctx, a, SourcePath, files, nil, nil)
}

// resolvePath returns the real directory of rel, which must stay inside the real ImportPath.
func (s *Service) resolvePath(rel string) (string, error) {
	clean := filepath.Clean(rel)
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: the folder must be inside the import path", ErrPathUnavailable)
	}
	root, ok := s.realImportPath()
	if !ok {
		return "", fmt.Errorf("%w: the import path does not exist or is not a folder", ErrPathUnavailable)
	}
	dir, err := filepath.EvalSymlinks(filepath.Join(root, clean))
	if err != nil {
		return "", fmt.Errorf("%w: the folder does not exist", ErrPathUnavailable)
	}
	if r, err := filepath.Rel(root, dir); err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: the folder must be inside the import path", ErrPathUnavailable)
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return "", fmt.Errorf("%w: not a folder", ErrPathUnavailable)
	}
	return dir, nil
}

func (s *Service) realImportPath() (string, bool) {
	if s.d.ImportPath == "" {
		return "", false
	}
	root, err := filepath.EvalSymlinks(s.d.ImportPath)
	if err != nil {
		return "", false
	}
	fi, err := os.Stat(root)
	if err != nil || !fi.IsDir() {
		return "", false
	}
	return root, true
}

// PathSource returns ImportPath and whether it exists and is a directory.
func (s *Service) PathSource() (path string, available bool) {
	_, ok := s.realImportPath()
	return s.d.ImportPath, ok
}

// OpenDatabase reads an NPM MySQL/MariaDB or PostgreSQL database. The certificate files of the current session
// (upload or path) are reused. The password is used for the connection only.
func (s *Service) OpenDatabase(ctx context.Context, a proxy.Actor, c DBConn) (Session, error) {
	if !s.busy.TryLock() {
		return Session{}, ErrBusy
	}
	defer s.busy.Unlock()
	var files Files
	if _, ok := s.Current(); ok {
		s.mu.Lock()
		files = s.files
		s.mu.Unlock()
	}
	return s.open(ctx, a, SourceDatabase, files, &c, nil)
}

// OpenAPI reads a running NPM through its HTTP API. The password and the 2FA code are used for this call only.
func (s *Service) OpenAPI(ctx context.Context, a proxy.Actor, c APIConn) (Session, error) {
	if !s.busy.TryLock() {
		return Session{}, ErrBusy
	}
	defer s.busy.Unlock()
	rctx, cancel := context.WithTimeout(ctx, apiOpenTimeout)
	defer cancel()
	snap, files, err := ReadAPI(rctx, newAPIClient(), c)
	c.Password, c.TOTPCode = "", ""
	if err != nil {
		return Session{}, err
	}
	return s.open(ctx, a, SourceAPI, files, nil, &snap)
}

// open reads the database (files.DBPath, else conn) or takes snap (the API source), builds the plan, runs the
// check loop and installs the session. The caller holds s.busy and removes the files' temporary copy.
func (s *Service) open(ctx context.Context, a proxy.Actor, source string, files Files, conn *DBConn, snap *Snapshot) (Session, error) {
	found := Found{LetsEncrypt: files.FoundLetsEncrypt, CustomSSL: files.FoundCustomSSL}
	var db *sql.DB
	var err error
	switch {
	case snap != nil:
	case files.DBPath != "":
		found.Database = "sqlite"
		db, err = OpenSQLite(files.DBPath)
	case conn != nil:
		found.Database = conn.Engine
		db, err = OpenServer(ctx, *conn)
		conn.Password = ""
	}
	if err != nil {
		return Session{}, err
	}

	sess := Session{Source: source, Found: found, NeedsDatabase: db == nil && snap == nil, Check: Check{OK: true}}
	if db != nil {
		read, err := func() (Snapshot, error) {
			defer db.Close()
			rctx, cancel := context.WithTimeout(ctx, dbReadTimeout)
			defer cancel()
			return ReadDB(rctx, db, found.Database)
		}()
		if err != nil {
			return Session{}, err
		}
		snap = &read
	}
	if snap != nil {
		var err error
		if sess.Plan, err = s.buildPlan(ctx, *snap, files); err != nil {
			return Session{}, err
		}
		sess.Check = s.check(ctx, a, &sess.Plan)
	}

	id, err := uuid.NewV7()
	if err != nil {
		return Session{}, err
	}
	sess.ID = id.String()
	sess.CreatedAt = s.now().UTC()
	sess.ExpiresAt = sess.CreatedAt.Add(sessionTTL)
	kept := Files{LetsEncrypt: files.LetsEncrypt, CustomSSL: files.CustomSSL,
		FoundLetsEncrypt: files.FoundLetsEncrypt, FoundCustomSSL: files.FoundCustomSSL, Unreadable: files.Unreadable, FromAPI: files.FromAPI,
		TooLarge: files.TooLarge}

	s.mu.Lock()
	s.dropLocked()
	cur := sess
	s.cur, s.files = &cur, kept
	s.timer = time.AfterFunc(sessionTTL, func() { s.expire(cur.ID) })
	s.mu.Unlock()

	n := map[string]int{}
	for _, it := range sess.Plan.Items {
		n[it.Status]++
	}
	s.log.Info("npm import opened", "source", source, "database", found.Database, "new", n[StatusNew], "exists", n[StatusExists],
		"merged", n[StatusMerged], "blocked", n[StatusBlocked], "check_ok", sess.Check.OK)
	return copySession(sess), nil
}

// buildPlan loads the existing npme state and runs BuildPlan with the service checks. A check that fails for a
// transient reason (ACME lock busy, cancelled) fails the open instead of blocking an item.
func (s *Service) buildPlan(ctx context.Context, snap Snapshot, files Files) (Plan, error) {
	var ex Existing
	var err error
	if ex.Hosts, err = s.d.Proxy.ListHosts(ctx); err != nil {
		return Plan{}, err
	}
	if ex.AccessLists, err = s.d.Proxy.ListAccessLists(ctx); err != nil {
		return Plan{}, err
	}
	if ex.Certificates, err = s.d.Certs.ListCertificates(ctx); err != nil {
		return Plan{}, err
	}
	if ex.Credentials, err = s.d.Certs.ListDNSCredentials(ctx); err != nil {
		return Plan{}, err
	}
	var transient error
	keep := func(err error) error {
		if err != nil && !blockable(err) {
			if transient == nil {
				transient = err
			}
			return nil
		}
		return err
	}
	ck := Checkers{
		Host: func(h hosts.Host) (hosts.Host, error) {
			out, err := s.d.Proxy.CheckHost(ctx, h)
			if err != nil && keep(err) == nil {
				return h, nil // transient: the open fails below
			}
			return out, err
		},
		DNS: func(provider string, values map[string]string) error {
			if transient != nil {
				return transient // the open fails anyway: no further DNS checks
			}
			err := s.d.Certs.CheckDNSCredential(ctx, certs.DNSCredential{Name: "NPM import check", Provider: provider, Values: values})
			_ = keep(err) // records a transient error; the open fails below
			return err
		},
		Now: s.now(),
	}
	plan, err := BuildPlan(snap, files, ex, ck)
	if err != nil {
		return Plan{}, err
	}
	if transient != nil {
		return Plan{}, transient
	}
	return plan, nil
}

// blockable reports whether err is caused by the item itself (validation, conflict, nginx, port) and not by a
// transient condition (ACME lock busy, cancelled, database trouble).
func blockable(err error) bool {
	if errors.Is(err, certs.ErrIssuanceBusy) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var te *nginx.TestError
	var pe *proxy.PortUnavailableError
	return errors.As(err, &te) || errors.As(err, &pe) ||
		errors.Is(err, hosts.ErrInvalid) || errors.Is(err, hosts.ErrNameTaken) || errors.Is(err, hosts.ErrConflict) ||
		errors.Is(err, certs.ErrCredentialsInvalid)
}

// check is the preview loop (Ruling 10): dry runs of the default selection; an item that makes the dry run fail is
// blocked together with its dependants, at most maxCheckRounds times.
func (s *Service) check(ctx context.Context, a proxy.Actor, p *Plan) Check {
	var last error
	for range maxCheckRounds {
		sel := p.DefaultSelection()
		if len(sel) == 0 {
			return Check{OK: true}
		}
		res, err := s.run(ctx, a, *p, sel, true)
		if err == nil {
			return Check{OK: true, Diff: res.Diff}
		}
		var f *ItemFailure
		if !errors.As(err, &f) || !blockable(f.Err) {
			return Check{Err: err}
		}
		block(p, f)
		last = err
	}
	if len(p.DefaultSelection()) == 0 {
		return Check{OK: true}
	}
	return Check{Err: fmt.Errorf("%w: the dry run still failed after %d rounds (import fewer items or fix the blocked ones first); last error: %w",
		ErrCheckIncomplete, maxCheckRounds, last)}
}

// block marks the failed item blocked and every new item that depends on it (directly or not) dependency_blocked.
func block(p *Plan, f *ItemFailure) {
	idx := map[string]int{}
	for i, it := range p.Items {
		idx[it.Key] = i
	}
	i, ok := idx[f.Key]
	if !ok {
		return
	}
	it := &p.Items[i]
	var te *nginx.TestError
	var pe *proxy.PortUnavailableError
	switch {
	case errors.As(f.Err, &te):
		it.Issues = append(it.Issues, Issue{Severity: SeverityBlocking, Code: "nginx_rejected",
			Message: "nginx rejected the configuration of this item: " + nginxExcerpt(te.Output, maxNginxExcerpt)})
	case errors.As(f.Err, &pe):
		it.add(SeverityBlocking, "port_unavailable", "Port %d/%s cannot be opened (is NPM still running?): %v", pe.Port, pe.Proto, pe.Err)
	default:
		msg := itemErr(f.Err).Error()
		if it.Credential != nil {
			msg = scrubValues(msg, it.Credential.Values)
		}
		it.add(SeverityBlocking, "invalid", "%s", msg)
	}
	it.settle()

	blocked := map[string]bool{f.Key: true}
	for changed := true; changed; {
		changed = false
		for j := range p.Items {
			d := &p.Items[j]
			if d.Status != StatusNew {
				continue
			}
			for _, dep := range d.DependsOn {
				if blocked[dep] {
					d.add(SeverityBlocking, "dependency_blocked", "Needs %s, which cannot be imported.", dep)
					d.settle()
					blocked[d.Key], changed = true, true
					break
				}
			}
		}
	}
}

// itemErr strips the batch position from a service item error (the key already names the item).
func itemErr(err error) error {
	var pe *proxy.ItemError
	if errors.As(err, &pe) {
		return pe.Err
	}
	var ce *certs.ItemError
	if errors.As(err, &ce) {
		return ce.Err
	}
	return err
}

// severeLines returns the lines of nginx output with level emerg, crit or alert (the error itself), then the others.
func severeLines(out string) (severe, rest []string) {
	for line := range strings.Lines(out) {
		line = strings.TrimRight(line, "\r\n")
		if strings.Contains(line, "[emerg]") || strings.Contains(line, "[crit]") || strings.Contains(line, "[alert]") {
			severe = append(severe, line)
		} else if strings.TrimSpace(line) != "" {
			rest = append(rest, line)
		}
	}
	return severe, rest
}

// nginxExcerpt is the nginx output with the severe lines first, cut to n bytes.
func nginxExcerpt(out string, n int) string {
	severe, rest := severeLines(out)
	return excerpt(strings.Join(append(severe, rest...), "\n"), n)
}

// excerpt cuts s to at most n bytes of valid UTF-8.
func excerpt(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "") + " …"
	}
	return strings.ToValidUTF8(s, "")
}

// run imports the selection of p in one atomic change (dry run or not). Errors caused by one item → *ItemFailure.
func (s *Service) run(ctx context.Context, a proxy.Actor, p Plan, selection []string, dryRun bool) (RunResult, error) {
	sel, err := p.Resolve(selection)
	if err != nil {
		return RunResult{}, err
	}
	var br proxy.BatchResult
	err = s.d.Certs.Import(ctx, a, sel.Set, dryRun, func(insert func(context.Context, *sql.Tx) error) error {
		var err error
		br, err = s.d.Proxy.ImportBatch(ctx, a, proxy.Batch{AccessLists: sel.AccessLists, Hosts: sel.Hosts, Pre: insert}, dryRun)
		return err
	})
	if err != nil && !errors.Is(err, proxy.ErrActivateFailed) {
		return RunResult{}, failure(sel, err)
	}
	res := RunResult{DryRun: dryRun, AutoIncluded: sel.AutoIncluded, Diff: br.Diff, Counts: map[string]int{
		"dns_credentials": len(sel.Set.Credentials), "certificates": len(sel.Set.Certificates),
		"access_lists": len(sel.AccessLists), "hosts": len(sel.Hosts),
	}}
	for i, d := range sel.Set.Credentials {
		res.Items = append(res.Items, RunItem{Key: sel.CredentialKeys[i], ID: d.ID})
	}
	for i, c := range sel.Set.Certificates {
		res.Items = append(res.Items, RunItem{Key: sel.CertificateKeys[i], ID: c.ID})
	}
	for i, al := range sel.AccessLists {
		res.Items = append(res.Items, RunItem{Key: sel.AccessListKeys[i], ID: al.ID})
	}
	for i, h := range sel.Hosts {
		res.Items = append(res.Items, RunItem{Key: sel.HostKeys[i], ID: h.ID})
	}
	return res, err
}

// failure maps a run error to the item that caused it; other errors are returned as they are.
func failure(sel Selected, err error) error {
	at := func(keys []string, i int) error {
		if i >= 0 && i < len(keys) {
			return &ItemFailure{Key: keys[i], Err: err}
		}
		return err
	}
	var pie *proxy.ItemError
	if errors.As(err, &pie) {
		if pie.Kind == "access_list" {
			return at(sel.AccessListKeys, pie.Index)
		}
		return at(sel.HostKeys, pie.Index)
	}
	var cie *certs.ItemError
	if errors.As(err, &cie) {
		if cie.Kind == "dns_credential" {
			return at(sel.CredentialKeys, cie.Index)
		}
		return at(sel.CertificateKeys, cie.Index)
	}
	var te *nginx.TestError
	if errors.As(err, &te) {
		// The error line names the host; [warn] lines before it may name other hosts, so the whole output is searched
		// only when it has no severe line at all.
		text := te.Output
		if severe, _ := severeLines(te.Output); len(severe) > 0 {
			text = strings.Join(severe, "\n")
		}
		for i, h := range sel.Hosts {
			if strings.Contains(text, "/http/"+h.ID+".conf") || strings.Contains(text, "/stream/"+h.ID+".conf") {
				return at(sel.HostKeys, i)
			}
		}
		return err
	}
	var pe *proxy.PortUnavailableError
	if errors.As(err, &pe) {
		for i, h := range sel.Hosts {
			if h.Kind == hosts.KindStream && h.Stream != nil && h.Stream.Port == pe.Port && protoOverlap(h.Stream.Protocol, pe.Proto) {
				return at(sel.HostKeys, i)
			}
		}
	}
	return err
}

// Current returns a copy of the session, unless there is none or it expired.
func (s *Service) Current() (Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return Session{}, false
	}
	if !s.now().Before(s.cur.ExpiresAt) {
		s.dropLocked()
		return Session{}, false
	}
	return copySession(*s.cur), true
}

func copySession(sess Session) Session {
	sess.Plan.Items = slices.Clone(sess.Plan.Items)
	return sess
}

// Discard drops the session. ErrBusy while an open or run is in progress.
func (s *Service) Discard() error {
	if !s.busy.TryLock() {
		return ErrBusy
	}
	defer s.busy.Unlock()
	s.mu.Lock()
	s.dropLocked()
	s.mu.Unlock()
	return nil
}

// Run imports the selected items of the session (or checks them when dryRun). After a committed import (also when
// activating nginx failed) the session is dropped and npm_import.completed is audited.
func (s *Service) Run(ctx context.Context, a proxy.Actor, in RunInput, dryRun bool) (RunResult, error) {
	if !s.busy.TryLock() {
		return RunResult{}, ErrBusy
	}
	defer s.busy.Unlock()
	sess, ok := s.Current()
	if !ok || sess.ID != in.SessionID || in.SessionID == "" {
		return RunResult{}, ErrNoSession
	}
	if len(in.Selection) == 0 {
		return RunResult{}, &hosts.ValidationError{Field: "selection", Reason: "select at least one item"}
	}
	res, err := s.run(ctx, a, sess.Plan, in.Selection, dryRun)
	if dryRun || (err != nil && !errors.Is(err, proxy.ErrActivateFailed)) {
		return res, err
	}

	s.mu.Lock()
	if s.cur != nil && s.cur.ID == sess.ID {
		s.dropLocked()
	}
	s.mu.Unlock()
	counts := make(map[string]any, len(res.Counts))
	for k, v := range res.Counts {
		counts[k] = v
	}
	if aerr := s.d.Audit.Record(context.WithoutCancel(ctx), a.Principal, a.IP, "npm_import.completed", "npm_import", sess.ID,
		map[string]any{"source": sess.Source, "counts": counts}); aerr != nil {
		s.log.Error("writing audit entry failed", "action", "npm_import.completed", "target", sess.ID, "error", aerr)
	}
	s.log.Info("npm import completed", "source", sess.Source, "hosts", res.Counts["hosts"], "access_lists", res.Counts["access_lists"],
		"certificates", res.Counts["certificates"], "dns_credentials", res.Counts["dns_credentials"], "activated", err == nil)
	return res, err
}
