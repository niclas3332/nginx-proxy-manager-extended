package sites

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	// DefaultKeepVersions is the number of kept versions of a new site (Ruling 4).
	DefaultKeepVersions = 10
	// maxDeploys is the number of deploys that may run at the same time in the instance (Ruling 7).
	maxDeploys = 2
)

// ErrUploadInterrupted means the archive could not be read to its end (the client went away or sent a broken
// body). It is a client error: the API answers 400 invalid_input with the hint "Send the archive again."
// (never 500). Size errors stay *http.MaxBytesError (413 body_too_large), a full disk stays ErrStorageFull (507).
var ErrUploadInterrupted = errors.New("the upload was interrupted")

// errSiteInUse matches both ErrInUse and hosts.ErrInUse (409 in_use).
var errSiteInUse = fmt.Errorf("%w: %w", ErrInUse, hosts.ErrInUse)

// ResponseInUseError: the site answers blocked addresses, limited requests or a honeypot's requests (a host's block
// or limit response, a honeypot, this instance's setting); Uses names them. It matches ErrInUse and hosts.ErrInUse.
type ResponseInUseError struct{ Uses []string }

func (e *ResponseInUseError) Error() string {
	return "the site is used as a response: " + strings.Join(e.Uses, ", ")
}

func (e *ResponseInUseError) Unwrap() []error { return []error{ErrInUse, hosts.ErrInUse} }

// errDryRun rolls back the GuardSites transaction of a dry run.
var errDryRun = errors.New("dry run")

// HostSource is the part of proxy.Service the sites service needs.
type HostSource interface {
	ListHosts(ctx context.Context) ([]hosts.Host, error)
	GuardSites(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx, st hosts.State) error) error
}

// Actor is who made a change, for the audit log.
type Actor struct {
	Principal authz.Principal
	IP        string
}

type Options struct {
	Store   *store.Store
	Box     *secretbox.Box
	Audit   *audit.Logger
	Events  events.Publisher // nil = events.Nop{}
	Metrics *metrics.Metrics // nil in tests
	Hosts   HostSource
	Dir     string // <data>/sites

	GitHubBaseURL string
	HTTPClient    *http.Client
	Version       string

	Now func() time.Time
	Log *slog.Logger
}

type DeployOptions struct {
	Source           Source
	SourceRef, Label string
	Activate, DryRun bool
	// PreviewSlug stores the version as a preview of that branch: it is never activated, raises no site.deployed
	// event and resolves no site.deploy_failed. SetPreview links it afterwards.
	PreviewSlug string
	// Lockfiles are the lockfiles of a git build's commit tree (P15 Ruling 2b): non-nil (also empty) means the
	// security scan uses them instead of the version's files.
	Lockfiles []lockfile.File
	// BeforeRead (Deploy only) runs once the deploy holds the site and a deploy slot, before the body is read; its
	// error ends the deploy. A one-time upload URL is used up there, so a busy site or instance does not burn it.
	BeforeRead func() error
}

// DeployResult is the stored version. With DryRun only the size fields and SHA256 are set and Activated says
// whether the deploy would have made it live.
type DeployResult struct {
	Version           Version
	Activated, DryRun bool
}

// SiteInput creates or changes a site. Zero values mean the default (create) or no change (update).
type SiteInput struct {
	Name         string
	KeepVersions int
}

// SiteView is a site with its live version, storage use, the hosts that serve it and its release source.
type SiteView struct {
	Site
	Active        *Version
	VersionsCount int
	StorageBytes  int64
	HostIDs       []string
	Domains       []string
	Release       *ReleaseSource
}

// Service owns the sites, their version files and the `current` links.
//
// Locking (Ruling 7): a site is claimed for a whole deploy or delete (s.busy; a second claim gets
// ErrDeployInProgress). Each site also has a short mutex (siteLock) around every change of its active version,
// its version rows or its files: activation, rollback, the end of a deploy, pruning, DeleteVersion and Delete.
// Order: s.mu (held only briefly, never while waiting) → a site's short mutex → proxy.Service.mu (inside
// Hosts.GuardSites). proxy never calls the sites service while it holds its mutex (Ruling 27).
// With SQLite (one connection) no audit entry is written and s.st.DB is not used while a transaction is open.
type Service struct {
	st      *store.Store
	repo    *Repo
	box     *secretbox.Box
	audit   *audit.Logger
	events  events.Publisher
	metrics *metrics.Metrics
	hosts   HostSource
	files   layout
	limits  Limits
	now     func() time.Time
	log     *slog.Logger

	gh      *githubClient
	uploads *UploadURLs

	slots chan struct{}

	relMu    sync.Mutex      // release source writes (PUT, DELETE, the state after a check)
	checking map[string]bool // site ID → a release check runs
	checks   []time.Time     // manual release checks of the last minute

	runCtx      context.Context          // ctx of Run: async release checks end with it (set under mu)
	asyncChecks map[string]*ReleaseCheck // check ID → async "Check now" (under mu)
	asyncWG     sync.WaitGroup

	mu    sync.Mutex
	busy  map[string]bool        // site ID → a deploy or delete runs
	locks map[string]*sync.Mutex // site ID → short mutex

	storage atomic.Int64
	quotaMu sync.Mutex // quota check → version row → storage gauge of a deploy (taken under a site's short mutex)

	beforeDelete func(ctx context.Context, kind, id string) error // set once before serving (SetBeforeDelete)
	lockHook     lockfile.Hook                                    // set once before serving (SetLockfileHook)
}

// SetLockfileHook sets the hook that hears of new production versions and of changes of the active version (P15).
// nil means no hook. The hook never blocks, so it may be called while the site's short mutex is held. Call it
// before the service is used.
func (s *Service) SetLockfileHook(h lockfile.Hook) {
	if h == nil {
		h = lockfile.NopHook{}
	}
	s.lockHook = h
}

// SetBeforeDelete sets the function Delete calls (kind "site", the site ID) after resolving the site and before it
// claims it, never on a dry run. The builds service cancels the site's builds there. An error stops the delete.
// Call it before the service is used.
func (s *Service) SetBeforeDelete(f func(ctx context.Context, kind, id string) error) {
	s.beforeDelete = f
}

func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Events == nil {
		o.Events = events.Nop{}
	}
	return &Service{
		st: o.Store, repo: NewRepo(o.Store, o.Now), box: o.Box, audit: o.Audit, events: o.Events, metrics: o.Metrics,
		hosts: o.Hosts, files: layout{dir: o.Dir}, limits: DefaultLimits, now: o.Now, log: o.Log,
		gh:      newGitHubClient(o.GitHubBaseURL, o.HTTPClient, o.Version, o.Now),
		uploads: NewUploadURLs(o.Now),
		slots:   make(chan struct{}, maxDeploys), busy: map[string]bool{}, locks: map[string]*sync.Mutex{},
		checking: map[string]bool{}, lockHook: lockfile.NopHook{}, asyncChecks: map[string]*ReleaseCheck{},
	}
}

// Run runs the background work of the sites until ctx ends: the GitHub release poller (every 30 s) and the sweeper
// of expired upload URLs (every minute). A release download in flight (also of an async "Check now") is cancelled
// with ctx and its temporary files are removed; Run returns after the async checks ended.
func (s *Service) Run(ctx context.Context) {
	s.mu.Lock()
	s.runCtx = ctx
	s.mu.Unlock()
	defer s.asyncWG.Wait() // async release checks end with ctx
	t := time.NewTicker(pollInterval)
	defer t.Stop()
	sweep := time.NewTicker(time.Minute)
	defer sweep.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.pollDue(ctx)
		case <-sweep.C:
			s.uploads.Sweep()
		}
	}
}

// StorageBytes is the extracted size of all stored versions.
func (s *Service) StorageBytes() int64 { return s.storage.Load() }

// ---- start-up ----

// Load makes the files match the database (Ruling 3): it empties .tmp, removes the directories of deleted sites
// and of versions without a row, points every `current` link at the active version (or removes it) and logs
// versions whose files are missing. It sets the storage gauge. Run it before nginx starts.
func (s *Service) Load(ctx context.Context) error {
	if err := os.MkdirAll(s.files.dir, 0o755); err != nil {
		return fmt.Errorf("sites: create %s: %w", s.files.dir, err)
	}
	if err := os.Mkdir(s.files.tmp(), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("sites: create %s: %w", s.files.tmp(), err)
	}
	if err := clearDir(s.files.tmp()); err != nil {
		s.log.Warn("removing old site upload files failed", "error", err)
	}
	list, err := s.repo.List(ctx, s.st.DB)
	if err != nil {
		return err
	}
	all, err := s.repo.AllVersions(ctx, s.st.DB)
	if err != nil {
		return err
	}
	pl, err := s.repo.AllPreviews(ctx, s.st.DB)
	if err != nil {
		return err
	}
	previews := map[string]map[string]Preview{}
	for _, p := range pl {
		if previews[p.SiteID] == nil {
			previews[p.SiteID] = map[string]Preview{}
		}
		previews[p.SiteID][p.Slug] = p
	}
	all = s.dropOrphanPreviewVersions(ctx, list, all, pl)
	rows := map[string]map[string]bool{}
	var total int64
	for _, v := range all {
		if rows[v.SiteID] == nil {
			rows[v.SiteID] = map[string]bool{}
		}
		rows[v.SiteID][v.ID] = true
		total += v.SizeBytes
	}
	known := map[string]bool{}
	for _, site := range list {
		known[site.ID] = true
	}
	ents, err := os.ReadDir(s.files.dir)
	if err != nil {
		return fmt.Errorf("sites: read %s: %w", s.files.dir, err)
	}
	// A folder without a row is removed only when Delete marked it (deletedName): a folder without the mark means the
	// database is new or not the one these files belong to (an empty or wrong DSN, or a restore of another
	// instance), so it is kept. Decided per folder, also when the database has other sites.
	unknown := 0
	for _, e := range ents {
		if e.Name() == tmpName || known[e.Name()] {
			continue
		}
		if _, err := os.Lstat(filepath.Join(s.files.dir, e.Name(), deletedName)); err != nil {
			unknown++
			continue
		}
		s.log.Info("removing the files of a deleted site", "site", e.Name())
		if err := os.RemoveAll(filepath.Join(s.files.dir, e.Name())); err != nil {
			s.log.Warn("removing the files of a deleted site failed", "site", e.Name(), "error", err)
		}
	}
	if unknown > 0 {
		s.log.Warn("site folders without a site in the database exist: they are kept; check the database settings, "+
			"or delete the folders by hand when they are not needed", "dir", s.files.dir, "folders", unknown)
	}
	for _, site := range list {
		s.syncSite(site, rows[site.ID], previews[site.ID])
	}
	s.storage.Store(total)
	return nil
}

// dropOrphanPreviewVersions deletes preview versions that no preview row points at (a deploy ended before
// SetPreview, or the row was replaced) unless they are active or previous. It returns the remaining versions.
func (s *Service) dropOrphanPreviewVersions(ctx context.Context, list []Site, all []Version, pl []Preview) []Version {
	used := map[string]bool{}
	for _, p := range pl {
		used[p.VersionID] = true
	}
	live := map[string]bool{}
	for _, site := range list {
		live[site.ActiveVersionID], live[site.PreviousVersionID] = true, true
	}
	out := all[:0:0]
	for _, v := range all {
		if v.PreviewSlug == "" || used[v.ID] || live[v.ID] {
			out = append(out, v)
			continue
		}
		if err := s.write(ctx, false, func(tx *sql.Tx) error { return s.repo.DeleteVersion(ctx, tx, v.ID) }); err != nil {
			s.log.Warn("removing an unused preview version failed", "site", v.SiteID, "version", v.ID, "error", err)
			out = append(out, v)
		}
	}
	return out
}

// syncSite removes version directories without a row and leftover temporary links, points `current` at the
// active version when its files exist and re-creates the preview links from the rows (stray links are removed).
func (s *Service) syncSite(site Site, rows map[string]bool, previews map[string]Preview) {
	sdir := s.files.site(site.ID)
	ents, err := os.ReadDir(sdir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.log.Warn("reading a site directory failed", "site", site.ID, "error", err)
	}
	for _, e := range ents {
		if e.Name() != versionsName && e.Name() != currentName && e.Name() != previewsName {
			os.RemoveAll(filepath.Join(sdir, e.Name()))
		}
	}
	present := map[string]bool{}
	vents, err := os.ReadDir(s.files.versions(site.ID))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// never take a site offline because its files cannot be read (for example wrong ownership after a restore)
		s.log.Error("reading the versions of a site failed; the site is left as it is", "site", site.ID, "error", err)
		return
	}
	for _, e := range vents {
		if rows[e.Name()] && e.IsDir() {
			present[e.Name()] = true
			continue
		}
		s.log.Info("removing site files without a version", "site", site.ID, "entry", e.Name())
		if err := os.RemoveAll(filepath.Join(s.files.versions(site.ID), e.Name())); err != nil {
			s.log.Warn("removing site files without a version failed", "site", site.ID, "entry", e.Name(), "error", err)
		}
	}
	for id := range rows {
		if !present[id] {
			s.log.Warn("site version files missing", "site", site.ID, "version", id)
		}
	}
	want := ""
	if present[site.ActiveVersionID] {
		want = site.ActiveVersionID
	}
	if fi, err := os.Lstat(s.files.current(site.ID)); err == nil && fi.Mode()&fs.ModeSymlink == 0 {
		os.RemoveAll(s.files.current(site.ID)) // not a link: never ours
	}
	if want != "" || len(ents) > 0 {
		if want == "" || s.files.currentTarget(site.ID) != versionsName+"/"+want {
			if err := s.files.swapCurrent(site.ID, want); err != nil {
				s.log.Error("pointing a site at its active version failed", "site", site.ID, "error", err)
			}
		}
	}
	s.syncPreviews(site.ID, present, previews)
}

// syncPreviews makes <site>/previews hold exactly one link per row whose version files exist.
func (s *Service) syncPreviews(siteID string, present map[string]bool, previews map[string]Preview) {
	pdir := s.files.previews(siteID)
	ents, err := os.ReadDir(pdir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.log.Warn("reading the previews of a site failed", "site", siteID, "error", err)
		return
	}
	for _, e := range ents {
		if p, ok := previews[e.Name()]; ok && present[p.VersionID] {
			continue
		}
		os.RemoveAll(filepath.Join(pdir, e.Name()))
	}
	for slug, p := range previews {
		if !present[p.VersionID] {
			s.log.Warn("preview version files missing", "site", siteID, "slug", slug)
			continue
		}
		if s.files.previewTarget(siteID, slug) == "../"+versionsName+"/"+p.VersionID {
			continue
		}
		if err := s.files.swapPreview(siteID, slug, p.VersionID); err != nil {
			s.log.Error("pointing a preview at its version failed", "site", siteID, "slug", slug, "error", err)
		}
	}
}

// ---- sites ----

// Resolve finds a site by its ID or its name. A ref that is neither gives ErrNotFound without a query (no NUL or
// invalid UTF-8 reaches Postgres).
func (s *Service) Resolve(ctx context.Context, ref string) (Site, error) {
	if _, err := uuid.Parse(ref); err == nil {
		return s.repo.Get(ctx, s.st.DB, ref)
	}
	if ValidateName(ref) != nil {
		return Site{}, ErrNotFound
	}
	return s.repo.GetByName(ctx, s.st.DB, ref)
}

func (s *Service) List(ctx context.Context) ([]SiteView, error) {
	list, err := s.repo.List(ctx, s.st.DB)
	if err != nil {
		return nil, err
	}
	all, err := s.repo.AllVersions(ctx, s.st.DB)
	if err != nil {
		return nil, err
	}
	hl, err := s.hosts.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]SiteView, 0, len(list))
	for _, site := range list {
		v, err := s.view(ctx, site, all, hl)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (s *Service) Get(ctx context.Context, ref string) (SiteView, error) {
	site, err := s.Resolve(ctx, ref)
	if err != nil {
		return SiteView{}, err
	}
	vs, err := s.repo.Versions(ctx, s.st.DB, site.ID)
	if err != nil {
		return SiteView{}, err
	}
	hl, err := s.hosts.ListHosts(ctx)
	if err != nil {
		return SiteView{}, err
	}
	return s.view(ctx, site, vs, hl)
}

// serves reports whether h is a site host of the site.
func serves(h hosts.Host, siteID string) bool {
	return h.Kind == hosts.KindSite && h.Site != nil && h.Site.SiteID == siteID
}

func (s *Service) view(ctx context.Context, site Site, vs []Version, hl []hosts.Host) (SiteView, error) {
	out := SiteView{Site: site}
	for _, v := range vs {
		if v.SiteID != site.ID {
			continue
		}
		out.VersionsCount++
		out.StorageBytes += v.SizeBytes
		if v.ID == site.ActiveVersionID {
			out.Active = &v
		}
	}
	for _, h := range hl {
		if !serves(h, site.ID) {
			continue
		}
		out.HostIDs = append(out.HostIDs, h.ID)
		for _, d := range h.Domains {
			if !slices.Contains(out.Domains, d) {
				out.Domains = append(out.Domains, d)
			}
		}
	}
	rs, ok, err := s.repo.ReleaseSource(ctx, s.st.DB, site.ID)
	if err != nil {
		return SiteView{}, err
	}
	if ok {
		out.Release = &rs
	}
	return out, nil
}

func siteDetails(site Site) map[string]any {
	return map[string]any{"name": site.Name, "keep_versions": site.KeepVersions}
}

// Create adds a site. KeepVersions 0 means DefaultKeepVersions. Its directory is created by the first deploy.
func (s *Service) Create(ctx context.Context, a Actor, in SiteInput, dryRun bool) (Site, error) {
	if in.KeepVersions == 0 {
		in.KeepVersions = DefaultKeepVersions
	}
	if err := ValidateName(in.Name); err != nil {
		return Site{}, err
	}
	if err := ValidateKeep(in.KeepVersions); err != nil {
		return Site{}, err
	}
	site := Site{Name: in.Name, KeepVersions: in.KeepVersions}
	if err := s.write(ctx, dryRun, func(tx *sql.Tx) error { return s.repo.Insert(ctx, tx, &site) }); err != nil {
		return Site{}, err
	}
	if !dryRun {
		s.auditLog(ctx, a, "site.created", site.ID, map[string]any{"after": siteDetails(site)})
		s.namesChanged()
	}
	return site, nil
}

// Update renames a site or changes its number of kept versions (zero values keep the current value). A smaller
// number takes effect with the next deploy.
func (s *Service) Update(ctx context.Context, a Actor, ref string, in SiteInput, dryRun bool) (Site, error) {
	old, err := s.Resolve(ctx, ref)
	if err != nil {
		return Site{}, err
	}
	site := old
	if in.Name != "" {
		site.Name = in.Name
	}
	if in.KeepVersions != 0 {
		site.KeepVersions = in.KeepVersions
	}
	if err := ValidateName(site.Name); err != nil {
		return Site{}, err
	}
	if err := ValidateKeep(site.KeepVersions); err != nil {
		return Site{}, err
	}
	if err := s.write(ctx, dryRun, func(tx *sql.Tx) error { return s.repo.Update(ctx, tx, site) }); err != nil {
		return Site{}, err
	}
	if dryRun {
		return site, nil
	}
	s.auditLog(ctx, a, "site.updated", site.ID, map[string]any{"before": siteDetails(old), "after": siteDetails(site)})
	if site.Name != old.Name {
		s.namesChanged()
	}
	return s.repo.Get(ctx, s.st.DB, site.ID)
}

// Delete removes a site with its versions and files. A running deploy gives ErrDeployInProgress, a host that
// serves the site gives an error that matches ErrInUse and hosts.ErrInUse (Ruling 25).
func (s *Service) Delete(ctx context.Context, a Actor, ref string, dryRun bool) (Site, error) {
	site, err := s.Resolve(ctx, ref)
	if err != nil {
		return Site{}, err
	}
	// Before the claim: a running build holds it while it deploys, so the hook must be able to cancel it first. A
	// site a host serves is refused before the hook stops anything; the guard below decides.
	if s.beforeDelete != nil && !dryRun {
		hl, err := s.hosts.ListHosts(ctx)
		if err != nil {
			return Site{}, err
		}
		for _, h := range hl {
			if serves(h, site.ID) {
				return Site{}, errSiteInUse
			}
		}
		if uses := hosts.ResponseUses(hosts.State{Hosts: hl}, site.ID); len(uses) > 0 {
			return Site{}, &ResponseInUseError{Uses: uses}
		}
		if err := s.beforeDelete(ctx, "site", site.ID); err != nil {
			return Site{}, err
		}
	}
	release, err := s.claim(site.ID)
	if err != nil {
		return Site{}, err
	}
	defer release()
	lk := s.siteLock(site.ID)
	lk.Lock()
	defer lk.Unlock()
	// Mark the folder before the row goes, so Load removes it after a crash or a failed removal and keeps every
	// unmarked folder (a wrong database). A marker next to a row (the delete failed) is removed by syncSite.
	marker := filepath.Join(s.files.site(site.ID), deletedName)
	if !dryRun {
		if err := os.WriteFile(marker, nil, 0o600); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return Site{}, storageErr(fmt.Errorf("sites: mark the folder of a deleted site: %w", err))
		}
	}
	var freed int64
	err = s.hosts.GuardSites(ctx, func(ctx context.Context, tx *sql.Tx, st hosts.State) error {
		for _, h := range st.Hosts {
			if serves(h, site.ID) {
				return errSiteInUse
			}
		}
		if uses := hosts.ResponseUses(st, site.ID); len(uses) > 0 {
			return &ResponseInUseError{Uses: uses}
		}
		vs, err := s.repo.Versions(ctx, tx, site.ID)
		if err != nil {
			return err
		}
		for _, v := range vs {
			freed += v.SizeBytes
		}
		// The Git source of the site; its builds and branches cascade, the preview rows cascade from the site.
		if _, err := tx.ExecContext(ctx, s.st.Rebind("DELETE FROM git_sources WHERE target_kind = 'site' AND target_id = ?"), site.ID); err != nil {
			return err
		}
		if err := s.repo.Delete(ctx, tx, site.ID); err != nil {
			return err
		}
		if dryRun {
			return errDryRun
		}
		return nil
	})
	if errors.Is(err, errDryRun) {
		return site, nil
	}
	if err != nil {
		if !dryRun {
			os.Remove(marker) // the site stays: never leave the mark next to its row
		}
		return Site{}, err
	}
	s.storage.Add(-freed)
	if err := os.RemoveAll(s.files.site(site.ID)); err != nil {
		s.log.Error("removing the files of a deleted site failed (removed at the next start)", "site", site.ID, "error", err)
	}
	s.lockHook.TargetChanged(lockfile.KindSite, site.ID)
	s.auditLog(ctx, a, "site.deleted", site.ID, map[string]any{"before": siteDetails(site)})
	s.namesChanged()
	return site, nil
}

// namesChanged tells the host source (the proxy service) that the site names changed: the fleet default of the block
// responses names its sites, so nginx may answer with another site now.
func (s *Service) namesChanged() {
	if n, ok := s.hosts.(interface{ SitesChanged() }); ok {
		n.SitesChanged()
	}
}

// ---- versions ----

func (s *Service) Versions(ctx context.Context, ref string) ([]Version, error) {
	site, err := s.Resolve(ctx, ref)
	if err != nil {
		return nil, err
	}
	return s.repo.Versions(ctx, s.st.DB, site.ID)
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

// spoolErr maps a Spool error: size and disk errors stay, a read error of the body becomes ErrUploadInterrupted.
func spoolErr(err, readErr error) error {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) || errors.Is(err, ErrStorageFull) || readErr == nil {
		return err
	}
	return fmt.Errorf("%w: %v", ErrUploadInterrupted, readErr)
}

func validSource(src Source) bool {
	switch src {
	case SourceUpload, SourceUploadURL, SourcePush, SourceRelease, SourceGit:
		return true
	}
	return false
}

func createdBy(p authz.Principal) string {
	if p.Label != "" {
		return p.Label
	}
	return string(p.Kind)
}

// Deploy reads body (already limited by the caller), extracts, stores and optionally activates. It takes the
// per-site claim (ErrDeployInProgress) and an instance slot (ErrBusy) before reading body. Every temporary file is
// removed on every path. Errors: *ArchiveError (422), *http.MaxBytesError (413), ErrStorageFull (507),
// ErrUploadInterrupted (400), *hosts.ValidationError for the label.
func (s *Service) Deploy(ctx context.Context, a Actor, ref string, body io.Reader, o DeployOptions) (res DeployResult, err error) {
	if !validSource(o.Source) {
		return DeployResult{}, fmt.Errorf("sites: unknown source %q", o.Source)
	}
	if err := validateDeployOptions(o); err != nil {
		return DeployResult{}, err
	}
	site, err := s.Resolve(ctx, ref)
	if err != nil {
		return DeployResult{}, err
	}
	release, err := s.claim(site.ID)
	if err != nil {
		return DeployResult{}, err
	}
	defer release()
	if !s.takeSlot() {
		return DeployResult{}, ErrBusy
	}
	defer s.freeSlot()
	if o.BeforeRead != nil {
		if err := o.BeforeRead(); err != nil {
			return DeployResult{}, err
		}
	}
	if !o.DryRun {
		defer func() { s.countDeploy(o.Source, err) }()
	}
	// A delete may have finished between Resolve and the claim; none can start now.
	if site, err = s.repo.Get(ctx, s.st.DB, site.ID); err != nil {
		return DeployResult{}, err
	}

	if err := os.MkdirAll(s.files.tmp(), 0o700); err != nil {
		return DeployResult{}, storageErr(fmt.Errorf("sites: create %s: %w", s.files.tmp(), err))
	}
	rr := &readErrReader{r: body}
	f, size, sum, err := Spool(rr, s.files.tmp())
	if err != nil {
		return DeployResult{}, spoolErr(err, rr.err)
	}
	defer func() {
		f.Close()
		os.Remove(f.Name())
	}()
	res, _, err = s.storeVersion(ctx, a, site, f, size, sum, o)
	return res, err
}

func validateDeployOptions(o DeployOptions) error {
	if err := ValidateLabel(o.Label); err != nil {
		return err
	}
	if o.PreviewSlug != "" {
		return ValidatePreviewSlug(o.PreviewSlug)
	}
	return nil
}

// DeployFile is Deploy for an archive the caller has spooled itself (the Git build pipeline: its export may be
// as large as AppLimits, which is more than the upload spool takes). f is positioned at its start, size and sum
// are its length and SHA-256 hex; the caller closes and removes it. The returned stage ("extract" or "activate")
// says where an error happened. The extraction limits are the site limits.
func (s *Service) DeployFile(ctx context.Context, a Actor, ref string, f *os.File, size int64, sum string, o DeployOptions) (res DeployResult, stage string, err error) {
	stage = stageExtract
	if !validSource(o.Source) {
		return DeployResult{}, stage, fmt.Errorf("sites: unknown source %q", o.Source)
	}
	if err := validateDeployOptions(o); err != nil {
		return DeployResult{}, stage, err
	}
	site, err := s.Resolve(ctx, ref)
	if err != nil {
		return DeployResult{}, stage, err
	}
	release, err := s.claim(site.ID)
	if err != nil {
		return DeployResult{}, stage, err
	}
	defer release()
	if !s.takeSlot() {
		return DeployResult{}, stage, ErrBusy
	}
	defer s.freeSlot()
	if !o.DryRun {
		defer func() { s.countDeploy(o.Source, err) }()
	}
	if site, err = s.repo.Get(ctx, s.st.DB, site.ID); err != nil {
		return DeployResult{}, stage, err
	}
	if err := os.MkdirAll(s.files.tmp(), 0o700); err != nil {
		return DeployResult{}, stage, storageErr(fmt.Errorf("sites: create %s: %w", s.files.tmp(), err))
	}
	return s.storeVersion(ctx, a, site, f, size, sum, o)
}

// Deploy stages for site.deploy_failed.
const (
	stageDownload = "download"
	stageExtract  = "extract"
	stageActivate = "activate"
)

// storeVersion extracts the spooled archive f, stores it as a new version and activates it when asked. The caller
// holds the site's claim and a slot and removes f. stage says where an error happened (extract or activate). After
// a failed `current` switch the version is stored: res is set and err is the switch error.
func (s *Service) storeVersion(ctx context.Context, a Actor, site Site, f *os.File, size int64, sum string, o DeployOptions) (res DeployResult, stage string, err error) {
	stage = stageExtract
	if o.PreviewSlug != "" {
		o.Activate = false
	}
	vid, err := newID()
	if err != nil {
		return DeployResult{}, stage, err
	}
	work := filepath.Join(s.files.tmp(), vid)
	stats, err := Extract(ctx, f, size, work, s.limits, s.now())
	if err != nil {
		return DeployResult{}, stage, err
	}
	v := Version{
		ID: vid, SiteID: site.ID, Source: o.Source, SourceRef: o.SourceRef, Label: o.Label,
		Files: stats.Files, SizeBytes: stats.Bytes, SHA256: sum, CreatedBy: createdBy(a.Principal), PreviewSlug: o.PreviewSlug,
	}
	if o.DryRun {
		os.RemoveAll(work)
		if err := s.checkQuota(ctx, site, v, o.Activate); err != nil {
			return DeployResult{}, stage, err
		}
		v.ID = ""
		return DeployResult{Version: v, Activated: o.Activate, DryRun: true}, stage, nil
	}
	if err := os.MkdirAll(s.files.versions(site.ID), 0o755); err != nil {
		os.RemoveAll(work)
		return DeployResult{}, stage, storageErr(fmt.Errorf("sites: create %s: %w", s.files.versions(site.ID), err))
	}
	final := s.files.version(site.ID, vid)
	if err := os.Rename(work, final); err != nil {
		os.RemoveAll(work)
		return DeployResult{}, stage, fmt.Errorf("sites: move version: %w", err)
	}
	stage = stageActivate

	lk := s.siteLock(site.ID)
	lk.Lock()
	s.quotaMu.Lock()
	if cur, err := s.repo.Get(ctx, s.st.DB, site.ID); err != nil {
		err = fmt.Errorf("sites: read site: %w", err)
		s.quotaMu.Unlock()
		lk.Unlock()
		os.RemoveAll(final)
		return DeployResult{}, stageExtract, err
	} else if err := s.checkQuota(ctx, cur, v, o.Activate); err != nil {
		s.quotaMu.Unlock()
		lk.Unlock()
		os.RemoveAll(final)
		return DeployResult{}, stageExtract, err
	}
	err = s.write(ctx, false, func(tx *sql.Tx) error {
		cur, err := s.repo.Get(ctx, tx, site.ID)
		if err != nil {
			return err
		}
		site = cur
		if err := s.repo.InsertVersion(ctx, tx, &v); err != nil {
			return err
		}
		if !o.Activate {
			return nil
		}
		v.ActivatedAt = s.stamp()
		return s.repo.SetActive(ctx, tx, site.ID, v.ID, cur.ActiveVersionID, v.ActivatedAt)
	})
	if err != nil {
		s.quotaMu.Unlock()
		lk.Unlock()
		os.RemoveAll(final)
		return DeployResult{}, stage, err
	}
	// The version is stored: prune and the event's host list must not stop when the request ends now.
	ctx = context.WithoutCancel(ctx)
	s.storage.Add(v.SizeBytes)
	s.quotaMu.Unlock()
	// Production and preview versions (P17b); Dir only when the deploy brought no lockfiles of its own. Queued right
	// after the commit (the hooks only enqueue), so a scan pass never sees the new live version without its
	// inventory while current is swapped and old versions are pruned.
	info := lockfile.VersionInfo{TargetKind: lockfile.KindSite, TargetID: site.ID, VersionID: v.ID, Preview: v.PreviewSlug, Files: o.Lockfiles}
	if o.Lockfiles == nil {
		info.Dir = final
	}
	s.lockHook.VersionReady(info)
	if o.Activate {
		s.lockHook.TargetChanged(lockfile.KindSite, site.ID)
	}
	var swapErr error
	if o.Activate {
		swapErr = s.files.swapCurrent(site.ID, v.ID)
	}
	s.prune(ctx, site.ID)
	lk.Unlock()

	s.auditLog(ctx, a, "site.version_deployed", site.ID, map[string]any{
		"version_id": v.ID, "number": v.Number, "source": string(v.Source), "source_ref": v.SourceRef, "label": v.Label,
		"files": v.Files, "size_bytes": v.SizeBytes, "sha256": v.SHA256, "activated": o.Activate, "preview_slug": v.PreviewSlug,
	})
	if v.PreviewSlug == "" {
		s.publishDeployed(ctx, site, v, o.Activate)
	}
	res = DeployResult{Version: v, Activated: o.Activate}
	if swapErr != nil {
		s.log.Error("switching a site to its new version failed (fixed at the next start)", "site", site.ID, "version", v.ID, "error", swapErr)
		return res, stage, swapErr
	}
	return res, stage, nil
}

func (s *Service) publishDeployed(ctx context.Context, site Site, v Version, activated bool) {
	var hostIDs []string
	hl, err := s.hosts.ListHosts(ctx)
	if err != nil {
		s.log.Warn("listing the hosts of a site failed", "site", site.ID, "error", err)
	}
	for _, h := range hl {
		if serves(h, site.ID) {
			hostIDs = append(hostIDs, h.ID)
		}
	}
	state, label := "stored, not active", ""
	if activated {
		state = "live"
	}
	if v.Label != "" {
		label = " (" + v.Label + ")"
	}
	s.events.Publish(events.Event{
		Type: events.SiteDeployed, Key: site.ID + ":" + v.ID, HostIDs: hostIDs,
		Title:   fmt.Sprintf("Site deployed: %s #%d", site.Name, v.Number),
		Message: fmt.Sprintf("Version %d%s of %s was deployed from %s and is %s.", v.Number, label, site.Name, v.Source, state),
		Fields: map[string]string{
			"site_id": site.ID, "site_name": site.Name, "version_id": v.ID, "version_number": strconv.Itoa(v.Number),
			"label": v.Label, "source": string(v.Source), "source_ref": v.SourceRef, "activated": strconv.FormatBool(activated),
			"files": strconv.Itoa(v.Files), "size_bytes": strconv.FormatInt(v.SizeBytes, 10),
		},
		Path: "/sites/" + site.ID,
		Time: s.now(),
	})
	s.events.Resolve(events.SiteDeployFailed, site.ID)
}

// prune deletes the oldest versions beyond the newest keep_versions, never the active or the previous one.
// The caller holds the site's short mutex. Errors are only logged: the new version is stored already.
func (s *Service) prune(ctx context.Context, siteID string) {
	site, err := s.repo.Get(ctx, s.st.DB, siteID)
	if err != nil {
		s.log.Error("pruning site versions failed", "site", siteID, "error", err)
		return
	}
	vs, err := s.repo.Versions(ctx, s.st.DB, siteID)
	if err != nil {
		s.log.Error("pruning site versions failed", "site", siteID, "error", err)
		return
	}
	// Only regular versions count: preview versions go with SetPreview and DeletePreview.
	var drop []Version
	kept := 0
	for _, v := range vs {
		if v.PreviewSlug != "" {
			continue
		}
		kept++
		if kept > site.KeepVersions && v.ID != site.ActiveVersionID && v.ID != site.PreviousVersionID {
			drop = append(drop, v)
		}
	}
	if len(drop) == 0 {
		return
	}
	var links []string // preview links of promoted versions that are pruned now
	err = s.write(ctx, false, func(tx *sql.Tx) error {
		links = nil
		for _, v := range drop {
			if err := s.repo.DeleteVersion(ctx, tx, v.ID); err != nil {
				return err
			}
			slugs, err := s.repo.DeletePreviewsOfVersion(ctx, tx, siteID, v.ID)
			if err != nil {
				return err
			}
			links = append(links, slugs...)
		}
		return nil
	})
	if err != nil {
		s.log.Error("pruning site versions failed", "site", siteID, "error", err)
		return
	}
	for _, slug := range links {
		s.removePreviewLink(siteID, slug)
	}
	for _, v := range drop {
		s.storage.Add(-v.SizeBytes)
		if err := os.RemoveAll(s.files.version(siteID, v.ID)); err != nil {
			s.log.Warn("removing the files of a pruned version failed (removed at the next start)", "site", siteID, "version", v.ID, "error", err)
		}
	}
}

func (s *Service) removePreviewLink(siteID, slug string) {
	if err := s.files.swapPreview(siteID, slug, ""); err != nil {
		s.log.Warn("removing a preview link failed (fixed at the next start)", "site", siteID, "slug", slug, "error", err)
	}
}

// Activate makes a version (ID or number) live. Activating the live version changes nothing.
func (s *Service) Activate(ctx context.Context, a Actor, ref, versionRef string, dryRun bool) (Version, error) {
	site, err := s.Resolve(ctx, ref)
	if err != nil {
		return Version{}, err
	}
	return s.activate(ctx, a, site.ID, versionRef, false, dryRun)
}

// Rollback activates the previous version (ErrNoPrevious without one).
func (s *Service) Rollback(ctx context.Context, a Actor, ref string, dryRun bool) (Version, error) {
	site, err := s.Resolve(ctx, ref)
	if err != nil {
		return Version{}, err
	}
	return s.activate(ctx, a, site.ID, "", true, dryRun)
}

func (s *Service) activate(ctx context.Context, a Actor, siteID, versionRef string, rollback, dryRun bool) (Version, error) {
	lk := s.siteLock(siteID)
	lk.Lock()
	site, err := s.repo.Get(ctx, s.st.DB, siteID)
	if err != nil {
		lk.Unlock()
		return Version{}, err
	}
	if rollback {
		if site.PreviousVersionID == "" {
			lk.Unlock()
			return Version{}, ErrNoPrevious
		}
		versionRef = site.PreviousVersionID
	}
	v, err := s.repo.Version(ctx, s.st.DB, site.ID, versionRef)
	if err != nil {
		lk.Unlock()
		return Version{}, err
	}
	if v.ID == site.ActiveVersionID || (dryRun && s.files.hasVersion(site.ID, v.ID)) {
		lk.Unlock()
		return v, nil
	}
	if !s.files.hasVersion(site.ID, v.ID) {
		lk.Unlock()
		return Version{}, &hosts.ValidationError{Field: "version", Reason: "files are missing"}
	}
	at := s.stamp()
	err = s.write(ctx, false, func(tx *sql.Tx) error {
		if err := s.repo.SetActive(ctx, tx, site.ID, v.ID, site.ActiveVersionID, at); err != nil {
			return err
		}
		return s.repo.ClearPreviewSlug(ctx, tx, v.ID) // a promoted preview version is a regular version from now on
	})
	if err != nil {
		lk.Unlock()
		return Version{}, err
	}
	v.ActivatedAt = at
	swapErr := s.files.swapCurrent(site.ID, v.ID)
	lk.Unlock()
	s.lockHook.TargetChanged(lockfile.KindSite, site.ID)
	s.auditLog(ctx, a, "site.version_activated", site.ID, map[string]any{
		"version_id": v.ID, "from_version_id": site.ActiveVersionID, "rollback": rollback,
	})
	if swapErr != nil {
		s.log.Error("switching a site to another version failed (fixed at the next start)", "site", site.ID, "version", v.ID, "error", swapErr)
		return v, swapErr
	}
	return v, nil
}

// DeleteVersion deletes a version that is not live (ErrVersionActive). Deleting the previous version leaves the
// site without one (Rollback then gives ErrNoPrevious).
func (s *Service) DeleteVersion(ctx context.Context, a Actor, ref, versionRef string, dryRun bool) (Version, error) {
	site, err := s.Resolve(ctx, ref)
	if err != nil {
		return Version{}, err
	}
	lk := s.siteLock(site.ID)
	lk.Lock()
	defer lk.Unlock()
	if site, err = s.repo.Get(ctx, s.st.DB, site.ID); err != nil {
		return Version{}, err
	}
	v, err := s.repo.Version(ctx, s.st.DB, site.ID, versionRef)
	if err != nil {
		return Version{}, err
	}
	if v.ID == site.ActiveVersionID {
		return Version{}, ErrVersionActive
	}
	if dryRun {
		return v, nil
	}
	var links []string
	err = s.write(ctx, false, func(tx *sql.Tx) error {
		links = nil
		if err := s.repo.DeleteVersion(ctx, tx, v.ID); err != nil {
			return err
		}
		var err error
		if links, err = s.repo.DeletePreviewsOfVersion(ctx, tx, site.ID, v.ID); err != nil {
			return err
		}
		if site.PreviousVersionID != v.ID {
			return nil
		}
		at := s.stamp()
		if site.ActiveVersionID != "" {
			av, err := s.repo.Version(ctx, tx, site.ID, site.ActiveVersionID)
			if err != nil {
				return err
			}
			if !av.ActivatedAt.IsZero() {
				at = av.ActivatedAt // keep the live version's activation time
			}
		}
		return s.repo.SetActive(ctx, tx, site.ID, site.ActiveVersionID, "", at)
	})
	if err != nil {
		return Version{}, err
	}
	for _, slug := range links {
		s.removePreviewLink(site.ID, slug)
	}
	s.storage.Add(-v.SizeBytes)
	if err := os.RemoveAll(s.files.version(site.ID, v.ID)); err != nil {
		s.log.Warn("removing the files of a deleted version failed (removed at the next start)", "site", site.ID, "version", v.ID, "error", err)
	}
	s.auditLog(ctx, a, "site.version_deleted", site.ID, map[string]any{"version_id": v.ID, "number": v.Number})
	return v, nil
}

// ---- previews ----

// Previews lists the previews of a site by slug.
func (s *Service) Previews(ctx context.Context, ref string) ([]Preview, error) {
	site, err := s.Resolve(ctx, ref)
	if err != nil {
		return nil, err
	}
	return s.repo.Previews(ctx, s.st.DB, site.ID)
}

// PreviewVersion is the version a preview of a site or app shows (the security scan lists them).
type PreviewVersion struct {
	TargetID, Slug, VersionID, VersionLabel string // VersionLabel "#<number> <label>"
}

// ListPreviewVersions lists the previews of every site that show a version.
func (s *Service) ListPreviewVersions(ctx context.Context) ([]PreviewVersion, error) {
	pl, err := s.repo.AllPreviews(ctx, s.st.DB)
	if err != nil {
		return nil, err
	}
	all, err := s.repo.AllVersions(ctx, s.st.DB)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]Version, len(all))
	for _, v := range all {
		byID[v.ID] = v
	}
	out := make([]PreviewVersion, 0, len(pl))
	for _, p := range pl {
		v, ok := byID[p.VersionID]
		if !ok || v.SiteID != p.SiteID {
			continue
		}
		out = append(out, PreviewVersion{TargetID: p.SiteID, Slug: p.Slug, VersionID: v.ID,
			VersionLabel: strings.TrimSpace(fmt.Sprintf("#%d %s", v.Number, v.Label))})
	}
	return out, nil
}

// SetPreview points <site>/previews/<slug> at the version (a link swap like `current`) and replaces the row. The
// version that the slug showed before is deleted unless it was promoted (no longer a preview version) or is the
// active or previous version. The version must be a preview version of that slug.
func (s *Service) SetPreview(ctx context.Context, siteID, slug, branch, versionID string) error {
	if err := ValidatePreviewSlug(slug); err != nil {
		return err
	}
	lk := s.siteLock(siteID)
	lk.Lock()
	defer lk.Unlock()
	site, err := s.repo.Get(ctx, s.st.DB, siteID)
	if err != nil {
		return err
	}
	v, err := s.repo.Version(ctx, s.st.DB, siteID, versionID)
	if err != nil {
		return err
	}
	if v.PreviewSlug != slug {
		return &hosts.ValidationError{Field: "version", Reason: "is not a preview version of this slug"}
	}
	if !s.files.hasVersion(siteID, v.ID) {
		return &hosts.ValidationError{Field: "version", Reason: "files are missing"}
	}
	var old Version
	var drop bool
	err = s.write(ctx, false, func(tx *sql.Tx) error {
		drop = false
		prev, ok, err := s.repo.Preview(ctx, tx, siteID, slug)
		if err != nil {
			return err
		}
		if err := s.repo.PutPreview(ctx, tx, &Preview{SiteID: siteID, Slug: slug, Branch: branch, VersionID: v.ID}); err != nil {
			return err
		}
		if !ok || prev.VersionID == v.ID {
			return nil
		}
		if old, drop, err = s.droppablePreviewVersion(ctx, tx, site, slug, prev.VersionID); err != nil || !drop {
			return err
		}
		return s.repo.DeleteVersion(ctx, tx, old.ID)
	})
	if err != nil {
		return err
	}
	linkErr := s.files.swapPreview(siteID, slug, v.ID)
	if drop {
		s.dropVersionFiles(siteID, old)
	}
	return linkErr
}

// droppablePreviewVersion finds the version a preview showed before. drop is true when it may be deleted: it still
// is a preview version of the slug (not promoted) and is neither active nor previous.
func (s *Service) droppablePreviewVersion(ctx context.Context, tx *sql.Tx, site Site, slug, versionID string) (Version, bool, error) {
	old, err := s.repo.Version(ctx, tx, site.ID, versionID)
	if errors.Is(err, ErrVersionNotFound) {
		return Version{}, false, nil
	}
	if err != nil {
		return Version{}, false, err
	}
	drop := old.PreviewSlug == slug && old.ID != site.ActiveVersionID && old.ID != site.PreviousVersionID
	return old, drop, nil
}

func (s *Service) dropVersionFiles(siteID string, v Version) {
	s.storage.Add(-v.SizeBytes)
	if err := os.RemoveAll(s.files.version(siteID, v.ID)); err != nil {
		s.log.Warn("removing the files of a preview version failed (removed at the next start)", "site", siteID, "version", v.ID, "error", err)
	}
}

// DeletePreview removes the link and the row of a preview and its version, unless the version was promoted or is
// the active or previous version. ErrPreviewNotFound when the slug has no preview.
func (s *Service) DeletePreview(ctx context.Context, siteID, slug string) error {
	if ValidatePreviewSlug(slug) != nil {
		return ErrPreviewNotFound
	}
	lk := s.siteLock(siteID)
	lk.Lock()
	defer lk.Unlock()
	site, err := s.repo.Get(ctx, s.st.DB, siteID)
	if err != nil {
		return err
	}
	var old Version
	var drop bool
	err = s.write(ctx, false, func(tx *sql.Tx) error {
		drop = false
		prev, ok, err := s.repo.Preview(ctx, tx, siteID, slug)
		if err != nil {
			return err
		}
		if !ok {
			return ErrPreviewNotFound
		}
		if err := s.repo.DeletePreview(ctx, tx, siteID, slug); err != nil {
			return err
		}
		if old, drop, err = s.droppablePreviewVersion(ctx, tx, site, slug, prev.VersionID); err != nil || !drop {
			return err
		}
		return s.repo.DeleteVersion(ctx, tx, old.ID)
	})
	if err != nil {
		return err
	}
	s.removePreviewLink(siteID, slug)
	if drop {
		s.dropVersionFiles(siteID, old)
	}
	return nil
}

// ---- helpers ----

func (s *Service) stamp() time.Time { return time.UnixMilli(s.now().UnixMilli()).UTC() }

// claim marks a site as busy for a deploy or a delete; ErrDeployInProgress when it is busy already.
func (s *Service) claim(siteID string) (release func(), err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy[siteID] {
		return nil, ErrDeployInProgress
	}
	s.busy[siteID] = true
	return func() {
		s.mu.Lock()
		delete(s.busy, siteID)
		s.mu.Unlock()
	}, nil
}

// siteLock returns the short mutex of a site.
func (s *Service) siteLock(siteID string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.locks[siteID]
	if !ok {
		l = new(sync.Mutex)
		s.locks[siteID] = l
	}
	return l
}

func (s *Service) takeSlot() bool {
	select {
	case s.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *Service) freeSlot() { <-s.slots }

func (s *Service) countDeploy(src Source, err error) {
	if s.metrics == nil {
		return
	}
	result := "ok"
	if err != nil {
		result = "failed"
	}
	s.metrics.SiteDeploy(string(src), result)
}

// write runs fn in a transaction and commits unless dryRun. With SQLite (one connection) fn must only use tx.
func (s *Service) write(ctx context.Context, dryRun bool, fn func(tx *sql.Tx) error) error {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	if err := fn(tx); err != nil {
		return err
	}
	if dryRun {
		return nil
	}
	return tx.Commit()
}

// auditLog writes the audit entry after the commit. A failure is only logged.
func (s *Service) auditLog(ctx context.Context, a Actor, action, siteID string, details map[string]any) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Record(context.WithoutCancel(ctx), a.Principal, a.IP, action, "site", siteID, details); err != nil {
		s.log.Error("writing audit entry failed", "action", action, "target", siteID, "error", err)
	}
}
