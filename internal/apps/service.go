package apps

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/buildq"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginxuser"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/runtimes"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// Desired states and stop reasons (apps.desired_state, apps.stop_reason).
const (
	DesiredRunning  = "running"
	DesiredStopped  = "stopped"
	StopMemoryGuard = "memory_guard" // the container guard stopped the app: no automatic start until start, restart or deploy
)

const (
	maxStarting     = 4  // instances started at the same time (Ruling 30)
	maxQueuedBuilds = 20 // builds waiting or running in the instance (Ruling 16)
	healthTimeout   = 5 * time.Second
)

var (
	// ErrRuntimeNotInstalled: the app's runtime version is not installed for this architecture (422).
	ErrRuntimeNotInstalled = errors.New("the runtime version is not installed")
	// ErrMemoryGuard ends a build or extraction that the container memory guard cancelled (the version fails with it).
	ErrMemoryGuard = errors.New("stopped by the memory guard: the container was near its memory limit and this app's build or extraction used the most memory")
	// ErrUploadInterrupted means the archive could not be read to its end (the client went away or sent a broken
	// body): the API answers 400 invalid_input "Send the archive again.". Size errors stay *http.MaxBytesError, a full
	// disk wraps sites.ErrStorageFull.
	ErrUploadInterrupted = errors.New("the upload was interrupted")
	// errAppInUse matches ErrInUse and hosts.ErrInUse (409 in_use).
	errAppInUse = fmt.Errorf("%w: %w", ErrInUse, hosts.ErrInUse)
	errDryRun   = errors.New("dry run")
	// ErrShuttingDown: npme is stopping, nothing new starts (503 shutting_down).
	ErrShuttingDown = errors.New("apps: npme is shutting down")
)

// ArchiveError is an upload the launcher refused to extract (422 app_archive_invalid); Reason is safe to show.
type ArchiveError struct{ Reason string }

func (e *ArchiveError) Error() string { return e.Reason }

// HostSource is the part of proxy.Service the apps service needs.
type HostSource interface {
	ListHosts(ctx context.Context) ([]hosts.Host, error)
	ChangeApps(ctx context.Context, action string, fn func(ctx context.Context, tx *sql.Tx, st hosts.State) error) error
}

// Actor is who made a change, for the audit log.
type Actor struct {
	Principal authz.Principal
	IP        string
}

type Options struct {
	Store    *store.Store
	Box      *secretbox.Box
	Audit    *audit.Logger
	Events   events.Publisher // nil = events.Nop{}
	Metrics  *metrics.Metrics // nil in tests
	Hosts    HostSource
	Runtimes *runtimes.Manager
	Layout   Layout
	Self     string // the npme binary (npme sandbox-exec)
	// AdminPort is refused in connect_ports and never handed out as an app port; ReservedPorts (nginx's HTTP and
	// HTTPS ports) are never handed out either.
	AdminPort     int
	ReservedPorts []int
	// Available is false outside apps mode or when a check failed (Reason says why, Ruling 2): every mutation then
	// returns ErrDisabled.
	Available   bool
	Reason      string
	Protections sandbox.Protections
	// Exec starts instances and runs the sandboxed modes; nil = a Runner. Tests (also internal/api) pass appstest.Exec.
	Exec Executor
	// Checker returns the health check of an app; nil = HTTP (Node) or the FastCGI ping (PHP). Tests pass a fake.
	Checker func(App) Checker
	// BuildSlot is the instance-wide build slot shared with git builds (Ruling 12); nil = a slot of its own (tests).
	BuildSlot *buildq.Slot
	// RestoredDir is where a backup restore leaves app files (<data>/restore/apps-pending, P18); Load extracts them.
	RestoredDir string
	Now         func() time.Time
	Log         *slog.Logger
}

// AppInput creates or changes an app. On update an empty Name, Runtime or RuntimeVersion keeps the stored value and a
// zero Config keeps the stored config (a zero Config on create, or with a new runtime, means DefaultConfig).
type AppInput struct {
	Name           string
	Runtime        RuntimeKind
	RuntimeVersion string
	Config         Config
	// StartCommand, when set on update, changes only the start command of the stored config (under the service
	// mutex: a config change stored meanwhile stays). Git sources use it (apply_start_command).
	StartCommand *string
}

// EnvInput is one variable of PutEnv. A nil Value on a secret keeps the stored secret value of that name. Preview
// also gives the variable to preview builds and instances (EnvVar.Preview).
type EnvInput struct {
	Name    string
	Value   *string
	Secret  bool
	Preview bool
}

// DeployOptions of Upload, UploadFile and DeployPreview. Prebuilt (a Git build's packed output, always set by
// DeployPreview) skips the build even when the app has a build command and keeps the archive's layout.
type DeployOptions struct {
	Source           sites.Source
	SourceRef, Label string
	Activate, DryRun bool
	Prebuilt         bool
	// Lockfiles are the lockfiles of a git build's commit tree (P15 Ruling 2b): non-nil (also empty) means the
	// security scan uses them instead of the version's files. Only Prebuilt uploads carry them (ready at once).
	Lockfiles []lockfile.File
	// BeforeRead (Upload only) runs once the upload holds the app and its build reservation, before the body is
	// read; its error ends the upload. A one-time upload URL is used up there, so a busy app does not burn it.
	BeforeRead func() error
}

// Deploy is the progress of the last upload, build, activation or restart of an app (Ruling 19). Stage is queued,
// building, starting, health, switching, done or failed (Error says why); FinishedAt is zero while it runs.
type Deploy struct {
	VersionID, Stage, Error string
	StartedAt, FinishedAt   time.Time
	// EventSent: app.deploy_failed was published for this failed deploy.
	EventSent bool
	// Stopped: a done deploy whose new instance the owner (or the memory guard) stopped while it started: the version
	// is active, the app does not run.
	Stopped bool
}

// Deploy stages.
const (
	DeployQueued    = "queued"
	DeployBuilding  = "building"
	DeployStarting  = "starting"
	DeployHealth    = "health"
	DeploySwitching = "switching"
	DeployDone      = "done"
	DeployFailed    = "failed"
)

// Sample is one measurement of an app's resource use by the monitor: RSS in bytes, CPU in cores, live processes.
type Sample struct {
	Time      time.Time
	RSS       int64
	CPURatio  float64
	Processes int
}

// AppView is an app for the API: secret env values are empty, State is the supervisor's, Active the live version,
// HostIDs and Domains the hosts serving it. RestartRequired: the start command, environment or limits changed while an
// instance ran (a restart applies them).
type AppView struct {
	App
	State           Snapshot
	Deploy          *Deploy
	Active          *Version
	HostIDs         []string
	Domains         []string
	Resources       *Sample
	RestartRequired bool
}

// appRun is the supervisor of one app and the cancel of its Run goroutine.
type appRun struct {
	sup    *Supervisor
	cancel context.CancelFunc
	done   chan struct{}
}

// liveInst is a port taken by an instance of an app (inst is nil while the instance starts).
type liveInst struct {
	appID   string
	inst    *Instance
	runtime string // "<kind> <version>" the instance runs with (DeleteRuntime)
}

// uidSweeper is implemented by the Runner (real processes); the in-process test executor has none.
type uidSweeper interface {
	SweepUID(uid int) (int, error)
	SweepUIDExcept(uid int, keep []int) (int, error)
}

// Service owns the apps: their rows, files, supervisors, builds and deploys.
//
// Locking: s.mu is short (maps, the port allocator, inserts and the read-modify-write of app rows); it is never held
// while waiting for a supervisor, an instance or a build. An app is claimed (s.busy, ErrBusy) for an upload, build,
// activation, restart or delete until the operation and the work it queued have ended. Lock order: s.mu → proxy
// (Hosts.ChangeApps); nothing under proxy's mutex calls the apps service, and no ChangeApps fn takes s.mu. With SQLite
// (one connection) no audit entry is written and s.st.DB is not used while a transaction is open. Supervisor hooks run
// on supervisor goroutines and take s.mu only briefly.
type Service struct {
	st        *store.Store
	repo      *Repo
	audit     *audit.Logger
	events    events.Publisher
	metrics   *metrics.Metrics
	hosts     HostSource
	runtimes  *runtimes.Manager
	layout    Layout
	adminPort int
	reserved  []int
	available bool
	reason    string
	prot      sandbox.Protections
	exec      Executor
	checker   func(App) Checker
	now       func() time.Time
	log       *slog.Logger
	logs      *LogStore
	mon       *Monitor
	slot      *buildq.Slot
	// restoredDir holds the app files of a restore (Options.RestoredDir).
	restoredDir string

	// Timings (Ruling 19); export_test.go shortens them.
	poll         time.Duration // health poll of a new instance
	drain        time.Duration // old nginx workers drain before the old instance stops
	startTimeout time.Duration // 0 = the app's start_timeout_seconds
	supTimings   *timings      // nil = the supervisor defaults

	opCtx      context.Context // cancelled by Shutdown: builds, extractions and deploys end
	opCancel   context.CancelFunc
	wg         sync.WaitGroup // deploys, restarts and the build worker's activations
	startSlots chan struct{}
	buildWake  chan struct{}

	mu              sync.Mutex
	closed          bool
	runCtx          context.Context // set by Run; nil before
	runWG           sync.WaitGroup  // supervisor goroutines and the build worker
	runs            map[string]*appRun
	live            map[int]*liveInst // port → instance
	deploys         map[string]*Deploy
	pastDeploys     map[string][]Deploy      // finished deploys a newer deploy replaced, per app (newest last, at most maxPastDeploys)
	deployCh        map[string]chan struct{} // closed and replaced at every change of deploys[app]
	restartRequired map[string]bool
	builds          []buildJob
	buildCount      int                                        // waiting and running builds
	modes           map[string]int                             // running sandboxed mode runs (extract, build, clean) per app
	heavy           map[string]map[int]context.CancelCauseFunc // running builds and extractions per app (the guard cancels them)
	heavySeq        int
	appLocks        map[string]*sync.Mutex // see appLock
	lingering       map[string]*Instance   // old instances kept after a switch whose nginx reload failed
	// deployFailedOpen holds the apps with an app.deploy_failed this service published and nobody resolved yet: the
	// supervisor's first healthy start resolves it, later starts do not (in memory only).
	deployFailedOpen map[string]bool
	buildGuard       func() bool        // SetBuildGuard
	previewRuns      map[string]*appRun // previewKey → the supervisor of a preview

	beforeDelete func(ctx context.Context, kind, id string) error // set once before serving (SetBeforeDelete)
	lockHook     lockfile.Hook                                    // set once before serving (SetLockfileHook)

	// busy maps an app ID to its claimed operation (claim). Own mutex, taken alone or inside s.mu: finishDeploy ends a
	// deploy and its claim in one s.mu section, and claim checks s.closed and busy in one.
	busyMu sync.Mutex
	busy   map[string]string

	// heldUIDs are uid slots of deleted apps and previews whose processes or files are not gone yet: Create and new
	// previews never pick them (Repo.held). Own mutex: freeUID asks with s.mu held.
	uidMu    sync.Mutex
	heldUIDs map[int]bool
}

// SetBeforeDelete sets the function Delete calls (kind "app", the app ID) after resolving the app and before it
// claims it, never on a dry run. The builds service cancels the app's builds there. An error stops the delete.
// Call it before the service is used.
func (s *Service) SetBeforeDelete(f func(ctx context.Context, kind, id string) error) {
	s.beforeDelete = f
}

// SetLockfileHook sets the hook that hears of new production versions that are ready and of changes of the active
// version (P15). nil means no hook. The hook never blocks. Call it before the service is used.
func (s *Service) SetLockfileHook(h lockfile.Hook) {
	if h == nil {
		h = lockfile.NopHook{}
	}
	s.lockHook = h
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
	if o.Checker == nil {
		o.Checker = defaultChecker
	}
	logs := NewLogStore(o.Layout.LogsDir, o.Now)
	if o.Exec == nil {
		o.Exec = &Runner{Self: o.Self, Layout: o.Layout, Logs: logs, Log: o.Log}
	}
	if o.BuildSlot == nil {
		o.BuildSlot = buildq.New()
	}
	s := &Service{
		st: o.Store, repo: NewRepo(o.Store, o.Box, o.Now), audit: o.Audit, events: o.Events, metrics: o.Metrics,
		hosts: o.Hosts, runtimes: o.Runtimes, layout: o.Layout, adminPort: o.AdminPort, reserved: slices.Clone(o.ReservedPorts),
		available: o.Available, reason: o.Reason, prot: o.Protections, exec: o.Exec, checker: o.Checker,
		now: o.Now, log: o.Log, logs: logs, slot: o.BuildSlot, restoredDir: o.RestoredDir,
		poll: time.Second, drain: 10 * time.Second,
		startSlots: make(chan struct{}, maxStarting), buildWake: make(chan struct{}, 1),
		runs: map[string]*appRun{}, busy: map[string]string{}, live: map[int]*liveInst{},
		deploys: map[string]*Deploy{}, pastDeploys: map[string][]Deploy{}, deployCh: map[string]chan struct{}{}, restartRequired: map[string]bool{},
		modes: map[string]int{}, heavy: map[string]map[int]context.CancelCauseFunc{}, appLocks: map[string]*sync.Mutex{}, lingering: map[string]*Instance{},
		deployFailedOpen: map[string]bool{},
		previewRuns:      map[string]*appRun{}, heldUIDs: map[int]bool{}, lockHook: lockfile.NopHook{},
	}
	s.repo.held = s.uidHeld
	s.opCtx, s.opCancel = context.WithCancel(context.Background())
	s.mon = newMonitor("/proc", "/sys/fs/cgroup", s)
	return s
}

// Status says whether apps can be used, why not, and which sandbox protections the kernel offers.
func (s *Service) Status() (available bool, reason string, p sandbox.Protections) {
	return s.available, s.reason, s.prot
}

// Logs is the output of every app.
func (s *Service) Logs() *LogStore { return s.logs }

// ---- start-up and shutdown ----

// Load prepares the files before nginx starts (Ruling 30): the apps, .tmp and marker folders, an empty .tmp, no stale
// health markers, the folders of every app and preview, versions left extracting or building by a restart marked
// failed, unfinished previews removed (loadPreviews), and the files of deleted apps and versions removed. Outside apps
// mode it does nothing (no folder is created).
func (s *Service) Load(ctx context.Context) error {
	if !s.available {
		if s.restoredDir != "" && !gone(s.restoredDir) {
			s.log.Warn("a restore left app files; they are extracted once apps mode is on (NPME_APPS=on)", "dir", s.restoredDir)
		}
		return nil
	}
	tmp := filepath.Join(s.layout.AppsDir, ".tmp")
	markers := filepath.Join(s.layout.RunDir, "apps")
	for _, d := range []struct {
		path string
		mode fs.FileMode
	}{{s.layout.AppsDir, 0o711}, {tmp, 0o700}, {markers, 0o700}} {
		if err := os.MkdirAll(d.path, d.mode); err != nil {
			return fmt.Errorf("apps: create %s: %w", d.path, err)
		}
		if err := os.Chmod(d.path, d.mode); err != nil {
			return fmt.Errorf("apps: %w", err)
		}
	}
	// P18: nginx as its own user checks the markers through the nginx group (0710)
	if err := nginxuser.Grant(markers, nginxuser.Traverse); err != nil {
		return fmt.Errorf("apps: %w", err)
	}
	for _, dir := range []string{tmp, markers} {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return fmt.Errorf("apps: read %s: %w", dir, err)
		}
		for _, e := range ents {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				s.log.Warn("removing an old apps file failed", "path", filepath.Join(dir, e.Name()), "error", err)
			}
		}
	}
	list, err := s.repo.List(ctx, s.st.DB)
	if err != nil {
		return err
	}
	known := map[string]bool{}
	for _, a := range list {
		known[a.ID] = true
		if err := s.layout.Ensure(a); err != nil {
			s.log.Error("creating the folders of an app failed", "app", a.Name, "error", err)
			continue
		}
		if err := s.layout.MigrateGroup(a.ID); err != nil {
			s.log.Error("giving the version folders of an app to group G failed; nginx may not serve its static files",
				"app", a.Name, "gid", s.layout.GID, "error", err)
		}
		s.logs.LoadTail(a.ID)
		vs, err := s.repo.Versions(ctx, s.st.DB, a.ID)
		if err != nil {
			return err
		}
		rows := map[string]bool{}
		for _, v := range vs {
			rows[v.ID] = true
			if v.Status != VersionExtracting && v.Status != VersionBuilding {
				continue
			}
			v.Stage = StageBuild
			if v.Status == VersionExtracting {
				v.Stage = StageExtract
			}
			v.Status, v.Error = VersionFailed, "interrupted by a restart of npme"
			if err := s.repo.UpdateVersion(ctx, s.st.DB, v); err != nil {
				return err
			}
		}
		if err := s.loadPreviews(ctx, a); err != nil {
			return err
		}
		ents, err := os.ReadDir(filepath.Join(s.layout.AppDir(a.ID), "versions"))
		if err != nil {
			s.log.Warn("reading the versions of an app failed", "app", a.Name, "error", err)
			continue
		}
		for _, e := range ents {
			if !rows[e.Name()] {
				s.log.Info("removing app files without a version", "app", a.Name, "entry", e.Name())
				s.removeVersionFiles(ctx, a, e.Name())
			}
		}
	}
	s.loadRestored(ctx, list) // P18: app files of a restore, after the folders exist and before anything starts
	ents, err := os.ReadDir(s.layout.AppsDir)
	if err != nil {
		return fmt.Errorf("apps: read %s: %w", s.layout.AppsDir, err)
	}
	for _, e := range ents {
		if e.Name() == ".tmp" || known[e.Name()] {
			continue
		}
		s.log.Info("removing the files of a deleted app", "app", e.Name())
		a := App{ID: e.Name(), UID: dirUID(filepath.Join(s.layout.AppsDir, e.Name()))}
		previews := s.previewDirUIDs(a.ID)
		s.holdUID(a.UID)
		for _, uid := range previews {
			s.holdUID(uid)
		}
		s.purgeApp(ctx, a, previews)
	}
	return nil
}

// Run starts a supervisor for every app, starts the apps whose desired state is running (except those the memory
// guard stopped) with their previews, registers the app and container gauges and runs the build queue and the memory monitor until ctx
// ends. Then the supervisors stop what still runs (Shutdown has normally stopped everything before).
func (s *Service) Run(ctx context.Context) {
	if !s.available {
		<-ctx.Done()
		return
	}
	if s.metrics != nil {
		s.metrics.RegisterApps(s.mon.appMetrics)
		s.metrics.RegisterContainerMemory(func() metrics.ContainerMemory {
			c := s.mon.Container()
			return metrics.ContainerMemory{WorkingSet: c.WorkingSet, Limit: c.Limit, Known: c.V2, HasLimit: c.HasLimit}
		})
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.mu.Lock()
	s.runCtx = rctx
	s.mu.Unlock()
	list, err := s.repo.List(ctx, s.st.DB)
	if err != nil {
		s.log.Error("listing apps failed; no app is started", "error", err)
	}
	// P18: a runtime an app uses that is not installed (a restore: runtimes are not in backups) is installed first;
	// its apps start once it is ready.
	missing := s.missingRuntimes(list)
	waiting := map[string]bool{}
	for _, as := range missing {
		for _, a := range as {
			waiting[a.ID] = true
		}
	}
	for _, a := range list {
		run := s.ensureRun(a)
		if waiting[a.ID] {
			continue
		}
		if run != nil && a.DesiredState == DesiredRunning && a.ActiveVersionID != "" && a.StopReason == "" {
			run.sup.Start()
		}
		if run != nil && a.DesiredState == DesiredRunning && a.StopReason == "" {
			s.startPreviews(ctx, a)
		}
	}
	s.mu.Lock()
	if !s.closed && len(missing) > 0 {
		s.runWG.Go(func() { s.reinstallRuntimes(rctx, missing) })
	}
	if !s.closed {
		s.runWG.Add(2)
		go func() {
			defer s.runWG.Done()
			s.buildWorker(rctx)
		}()
		go func() {
			defer s.runWG.Done()
			s.mon.Run(rctx)
		}()
	}
	s.mu.Unlock()
	<-ctx.Done()
	cancel()
	s.runWG.Wait()
}

// Shutdown stops everything (Ruling 30): no instance, build or deploy starts afterwards; running builds, extractions
// and deploys are cancelled; every app and preview is stopped in parallel with its stop timeout; then each app and
// preview uid is swept.
func (s *Service) Shutdown(ctx context.Context) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	if !s.available {
		// Apps mode is off: nothing runs, and without the capabilities there is no uid to sweep.
		s.mu.Unlock()
		s.opCancel()
		return
	}
	runs := make([]*appRun, 0, len(s.runs)+len(s.previewRuns))
	for _, r := range s.runs {
		runs = append(runs, r)
	}
	for _, r := range s.previewRuns {
		runs = append(runs, r)
	}
	lingering := s.lingering
	s.lingering = map[string]*Instance{}
	s.mu.Unlock()
	s.opCancel()

	var wg sync.WaitGroup
	for _, r := range runs {
		wg.Go(func() {
			select {
			case <-r.sup.Stop(0):
			case <-ctx.Done():
			}
		})
	}
	for appID, inst := range lingering {
		timeout := 10 * time.Second
		if a, err := s.repo.Get(context.WithoutCancel(ctx), s.st.DB, appID); err == nil {
			timeout = stopTimeoutOf(a)
		}
		wg.Go(func() { inst.Stop(timeout) })
	}
	wg.Wait()
	ops := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(ops)
	}()
	select {
	case <-ops:
	case <-ctx.Done():
		s.log.Warn("app operations did not end before the shutdown deadline")
	}
	if sw, ok := s.exec.(uidSweeper); ok {
		list, err := s.repo.List(context.WithoutCancel(ctx), s.st.DB)
		if err != nil {
			s.log.Error("listing apps for the final uid sweep failed", "error", err)
		}
		for _, a := range list {
			if n, err := sw.SweepUID(a.UID); err != nil || n > 0 {
				s.log.Info("app uid swept at shutdown", "app", a.Name, "killed", n, "error", err)
			}
		}
		ps, err := s.repo.AllPreviews(context.WithoutCancel(ctx), s.st.DB)
		if err != nil {
			s.log.Error("listing app previews for the final uid sweep failed", "error", err)
		}
		for _, p := range ps {
			if n, err := sw.SweepUID(p.UID); err != nil || n > 0 {
				s.log.Info("app preview uid swept at shutdown", "app_id", p.AppID, "preview", p.Slug, "killed", n, "error", err)
			}
		}
	}
}

// supervisorResolve resolves an event for a supervisor: app.crashed and app.crash_loop always, app.deploy_failed only
// when this service published one that is still open (a healthy start ends a failed deploy once, not at every start).
func (s *Service) supervisorResolve(typ, key string) {
	if typ == events.AppDeployFailed {
		s.mu.Lock()
		open := s.deployFailedOpen[key]
		delete(s.deployFailedOpen, key)
		s.mu.Unlock()
		if !open {
			return
		}
	}
	s.events.Resolve(typ, key)
}

// resolveDeployFailed resolves app.deploy_failed of an app after a successful deploy.
func (s *Service) resolveDeployFailed(appID string) {
	s.mu.Lock()
	delete(s.deployFailedOpen, appID)
	s.mu.Unlock()
	s.events.Resolve(events.AppDeployFailed, appID)
}

// ensureRun creates and starts the supervisor of a (once Run has started; nil before or after Shutdown).
func (s *Service) ensureRun(a App) *appRun {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runCtx == nil || s.closed {
		return nil
	}
	if r := s.runs[a.ID]; r != nil {
		return r
	}
	id, uid := a.ID, a.UID
	sup := NewSupervisor(id, a.Config.RestartPolicy, s.layout.MarkerPath(id), s.checker(a), Hooks{
		Start:    func(ctx context.Context) (*Instance, error) { return s.startHook(ctx, id) },
		Publish:  func(e events.Event) { s.publish(id, e) },
		Resolve:  func(typ, key string) { s.supervisorResolve(typ, key) },
		Restarts: func(reason string) { s.countRestart(id, reason) },
		Sweep:    func() { s.sweepIfAlone(id, uid) },
		Exited:   func() { s.exitedHook(id) },
	}, nil, s.log)
	if s.supTimings != nil {
		sup.m.timings = *s.supTimings
	}
	sup.Configure("", nil, s.startTimeoutOf(a), time.Duration(a.Config.StopTimeoutSeconds)*time.Second)
	ctx, cancel := context.WithCancel(s.runCtx)
	r := &appRun{sup: sup, cancel: cancel, done: make(chan struct{})}
	s.runs[id] = r
	s.runWG.Add(1)
	go func() {
		defer s.runWG.Done()
		defer close(r.done)
		sup.Run(ctx)
	}()
	return r
}

func (s *Service) runOf(appID string) *appRun {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.runs[appID]
}

func (s *Service) snapshot(appID string) Snapshot {
	if r := s.runOf(appID); r != nil {
		return r.sup.Snapshot()
	}
	return Snapshot{State: StateStopped}
}

func (s *Service) startTimeoutOf(a App) time.Duration {
	if s.startTimeout > 0 {
		return s.startTimeout
	}
	return time.Duration(a.Config.StartTimeoutSeconds) * time.Second
}

func stopTimeoutOf(a App) time.Duration {
	return time.Duration(a.Config.StopTimeoutSeconds) * time.Second
}

// ---- supervisor hooks ----

// startHook starts an instance of the app's active version for its supervisor, on the stored port when it is free.
// A failure is also written to the app's log.
func (s *Service) startHook(ctx context.Context, appID string) (*Instance, error) {
	inst, err := s.startActive(ctx, appID)
	if err != nil {
		s.npmeLine(appID, "start failed: "+err.Error())
	}
	return inst, err
}

func (s *Service) startActive(ctx context.Context, appID string) (*Instance, error) {
	if s.isClosed() {
		return nil, ErrShuttingDown
	}
	a, err := s.repo.Get(ctx, s.st.DB, appID)
	if err != nil {
		return nil, err
	}
	if a.ActiveVersionID == "" {
		return nil, errors.New("the app has no active version")
	}
	v, err := s.repo.Version(ctx, s.st.DB, a.ID, a.ActiveVersionID)
	if err != nil {
		return nil, err
	}
	if v.Status != VersionReady {
		return nil, fmt.Errorf("version %d is %s", v.Number, v.Status)
	}
	rt, err := s.runtimeDir(a)
	if err != nil {
		return nil, err
	}
	select {
	case s.startSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-s.startSlots }()
	inst, err := s.launch(ctx, a, v, rt, a.Port, true)
	if err == nil {
		s.clearRestartRequired(a.ID)
	}
	return inst, err
}

// clearRestartRequired drops the restart hint: an instance with the current settings serves (a supervisor start, or
// a zero-downtime switch that succeeded).
func (s *Service) clearRestartRequired(appID string) {
	s.mu.Lock()
	delete(s.restartRequired, appID)
	s.mu.Unlock()
}

// launch takes a port (prefer when it is free), stores it when store is set and it changed (nginx is switched with
// it), and starts an instance of version v on it.
func (s *Service) launch(ctx context.Context, a App, v Version, rt string, prefer int, store bool) (*Instance, error) {
	if err := s.layout.Ensure(a); err != nil {
		return nil, err
	}
	port, err := s.allocPort(ctx, a.ID, prefer)
	if err != nil {
		return nil, err
	}
	if store && port != a.Port {
		err := s.hosts.ChangeApps(ctx, "app "+a.Name+" port", func(ctx context.Context, tx *sql.Tx, _ hosts.State) error {
			return s.repo.SetPort(ctx, tx, a.ID, port, false)
		})
		if err != nil && !s.portStored(a.ID, port) {
			s.releasePort(port, nil)
			return nil, fmt.Errorf("store the port: %w", err)
		}
		if err == nil {
			s.endLinger(a.ID)
		}
	}
	return s.startOn(ctx, a.ID, a, v, rt, port, envList(a.Env), s.layout.Dirs(a, v.ID))
}

// startOn starts an instance of version v as a.UID on port (held by allocPort for key; released on an error). key is
// the app ID for production, previewKey for a preview: everything of one key runs as one uid. The key's lock orders
// this start against other starts and the begin of builds and extractions of the key: dirs.Tmp is emptied only when
// nothing else of the key uses it (Ruling T10-2).
func (s *Service) startOn(ctx context.Context, key string, a App, v Version, rt string, port int, env []string, dirs InstanceDirs) (*Instance, error) {
	l := s.appLock(key)
	l.Lock()
	if s.alone(key, port) {
		s.modeDelta(key, 1)
		exit, err := s.exec.RunMode(ctx, a, sandbox.Spec{Mode: sandbox.ModeClean, Target: dirs.Tmp}, nil, io.Discard)
		s.modeDelta(key, -1)
		if err == nil && exit.Code != 0 {
			err = fmt.Errorf("exit code %d", exit.Code)
		}
		if err != nil {
			l.Unlock()
			s.releasePort(port, nil)
			return nil, fmt.Errorf("apps: empty the tmp folder: %w", err)
		}
	}
	inst, err := s.exec.Start(ctx, a, v, rt, port, env, dirs)
	if err != nil {
		l.Unlock()
		s.releasePort(port, nil)
		return nil, err
	}
	s.mu.Lock()
	s.live[port] = &liveInst{appID: key, inst: inst, runtime: string(a.Runtime) + " " + a.RuntimeVersion}
	s.mu.Unlock()
	l.Unlock()
	go func() {
		<-inst.Done()
		s.releasePort(port, inst)
	}()
	return inst, nil
}

// sweepIfAlone sweeps the app uid when no instance of the app runs or starts and no build, extraction or clean of
// the app runs (they run as the app uid; Ruling 18, carry T7-2 a). A skipped sweep is caught by the next one. Two
// sweeps may run at once (the supervisor's shutdown and a watch): killing a process twice is harmless. It reports
// whether the uid is swept (also true without a sweeper, the in-process test executor).
func (s *Service) sweepIfAlone(appID string, uid int) bool {
	sw, ok := s.exec.(uidSweeper)
	if !ok {
		return true
	}
	// The app lock is held across the check and the sweep: no instance start, build or extraction of the app begins
	// in between (launch and runMode take it before they spawn).
	l := s.appLock(appID)
	l.Lock()
	defer l.Unlock()
	s.mu.Lock()
	alone := s.aloneLocked(appID, 0)
	s.mu.Unlock()
	if !alone {
		return false
	}
	n, err := sw.SweepUID(uid)
	if err != nil || n > 0 {
		s.log.Info("app uid swept", "app_id", appID, "killed", n, "error", err)
	}
	return err == nil
}

// holdUID keeps uid slots out of Create and new previews until releaseUID: a deleted app's or preview's slot is used
// again only after its processes are swept and its files are gone (else the next holder could end the clean of the old
// files, or read what is left). Uids outside the app range are ignored.
func (s *Service) holdUID(uids ...int) {
	s.uidMu.Lock()
	defer s.uidMu.Unlock()
	for _, uid := range uids {
		if appUID(uid) {
			s.heldUIDs[uid] = true
		}
	}
}

func (s *Service) releaseUID(uid int) {
	s.uidMu.Lock()
	delete(s.heldUIDs, uid)
	s.uidMu.Unlock()
}

func (s *Service) uidHeld(uid int) bool {
	s.uidMu.Lock()
	defer s.uidMu.Unlock()
	return s.heldUIDs[uid]
}

func appUID(uid int) bool { return uid > UIDBase && uid <= UIDBase+maxSlot }

// gone reports whether path no longer exists.
func gone(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, fs.ErrNotExist)
}

// dirUID returns the app-range owner of the data, home or tmp folder of an app or preview folder, or of a preview's
// build workspace (0 = none).
func dirUID(dir string) int {
	for _, sub := range []string{"data", "home", "tmp", "build/src", "build/home", "build/tmp"} {
		if uid, ok := ownerUID(filepath.Join(dir, sub)); ok && appUID(uid) {
			return uid
		}
	}
	return 0
}

// previewDirUIDs returns slug → owner uid of the preview folders of an app (dirUID; also folders without a row).
func (s *Service) previewDirUIDs(appID string) map[string]int {
	out := map[string]int{}
	ents, err := os.ReadDir(filepath.Join(s.layout.AppDir(appID), "previews"))
	if err != nil {
		return out
	}
	for _, e := range ents {
		out[e.Name()] = dirUID(s.layout.PreviewDir(appID, e.Name()))
	}
	return out
}

// purgeApp sweeps the uids of a deleted app (a.UID 0 = unknown) and of its previews (slug → uid), removes their files
// and releases each held uid whose sweep ran and whose folder is gone; the rest stays held until the next start.
func (s *Service) purgeApp(ctx context.Context, a App, previews map[string]int) {
	swept := map[int]bool{}
	for slug, uid := range previews {
		swept[uid] = appUID(uid) && s.sweepDeleted(previewKey(a.ID, slug), uid)
	}
	appSwept := appUID(a.UID) && s.sweepDeleted(a.ID, a.UID)
	s.removeAppFiles(ctx, a, previews)
	for slug, uid := range previews {
		if swept[uid] && gone(s.layout.PreviewDir(a.ID, slug)) {
			s.releaseUID(uid)
		} else if appUID(uid) {
			s.log.Warn("the uid of a deleted app preview stays reserved until its files are removed (tried again at the next start)", "app_id", a.ID, "preview", slug, "uid", uid)
		}
	}
	if appSwept && gone(s.layout.AppDir(a.ID)) {
		s.releaseUID(a.UID)
	} else if appUID(a.UID) {
		s.log.Warn("the uid of a deleted app stays reserved until its files are removed (tried again at the next start)", "app_id", a.ID, "uid", a.UID)
	}
}

// sweepDeleted sweeps the uid of a deleted app or preview. Nothing of it may run any more, so unlike sweepIfAlone it
// does not wait until no instance is listed (one stopped within its stop timeout may still be). It reports whether the
// sweep ran without an error.
func (s *Service) sweepDeleted(key string, uid int) bool {
	sw, ok := s.exec.(uidSweeper)
	if !ok {
		return true
	}
	l := s.appLock(key)
	l.Lock()
	defer l.Unlock()
	n, err := sw.SweepUID(uid)
	if err != nil || n > 0 {
		s.log.Info("app uid swept", "app_id", key, "killed", n, "error", err)
	}
	return err == nil
}

// sweepOthers ends the processes of the app uid outside the trees of its running instances, after a zero-downtime
// switch stopped the old instance (carry T7-2 b). Nothing happens while an instance of the app is starting or a
// build, extraction or clean of the app runs.
func (s *Service) sweepOthers(appID string, uid int) {
	sw, ok := s.exec.(uidSweeper)
	if !ok {
		return
	}
	var keep []int
	l := s.appLock(appID)
	l.Lock()
	s.mu.Lock()
	if s.modes[appID] > 0 {
		s.mu.Unlock()
		l.Unlock()
		return
	}
	for _, li := range s.live {
		if li.appID != appID {
			continue
		}
		if li.inst == nil {
			s.mu.Unlock()
			l.Unlock()
			return
		}
		if !li.inst.Exited() {
			keep = append(keep, li.inst.PID)
		}
	}
	s.mu.Unlock()
	if len(keep) == 0 {
		l.Unlock()
		s.sweepIfAlone(appID, uid)
		return
	}
	defer l.Unlock()
	if n, err := sw.SweepUIDExcept(uid, keep); err != nil || n > 0 {
		s.log.Info("leftover processes of an old app instance ended", "app_id", appID, "killed", n, "error", err)
	}
}

// appLock returns the mutex of one app that orders instance starts (tmp clean + start) and the begin of its mode runs.
// It is held only for the clean and the process start, never while waiting for an instance or a supervisor.
func (s *Service) appLock(appID string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.appLocks[appID]
	if l == nil {
		l = &sync.Mutex{}
		s.appLocks[appID] = l
	}
	return l
}

func (s *Service) modeDelta(appID string, d int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.modes[appID] += d; s.modes[appID] <= 0 {
		delete(s.modes, appID)
	}
}

// alone reports whether nothing of the app runs except the start on port (0: none): no other live or starting
// instance and no mode run.
func (s *Service) alone(appID string, port int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.aloneLocked(appID, port)
}

func (s *Service) aloneLocked(appID string, port int) bool {
	if s.modes[appID] > 0 {
		return false
	}
	for p, l := range s.live {
		if p != port && l.appID == appID && (l.inst == nil || !l.inst.Exited()) {
			return false
		}
	}
	return true
}

// runMode runs a sandboxed extract, build or clean of app a. While it runs, the app uid is not swept and <app>/tmp
// is not emptied by an instance start. A build or extraction can be cancelled by the memory guard (cancelHeavy): it
// then returns ErrMemoryGuard.
func (s *Service) runMode(ctx context.Context, a App, spec sandbox.Spec, stdin *os.File, out io.Writer) (Exit, error) {
	return s.runModeAs(ctx, a.ID, a, spec, stdin, out)
}

// runModeAs is runMode under key (the app ID, or previewKey for a run as the preview uid in a.UID).
func (s *Service) runModeAs(ctx context.Context, key string, a App, spec sandbox.Spec, stdin *os.File, out io.Writer) (Exit, error) {
	l := s.appLock(key)
	l.Lock()
	s.modeDelta(key, 1)
	l.Unlock()
	defer s.modeDelta(key, -1)
	if spec.Mode != sandbox.ModeBuild && spec.Mode != sandbox.ModeExtract {
		return s.exec.RunMode(ctx, a, spec, stdin, out)
	}
	ctx, cancel := context.WithCancelCause(ctx)
	s.mu.Lock()
	s.heavySeq++
	id := s.heavySeq
	if s.heavy[key] == nil {
		s.heavy[key] = map[int]context.CancelCauseFunc{}
	}
	s.heavy[key][id] = cancel
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if delete(s.heavy[key], id); len(s.heavy[key]) == 0 {
			delete(s.heavy, key)
		}
		s.mu.Unlock()
		cancel(nil)
	}()
	exit, err := s.exec.RunMode(ctx, a, spec, stdin, out)
	if err != nil && errors.Is(context.Cause(ctx), ErrMemoryGuard) {
		err = ErrMemoryGuard
	}
	return exit, err
}

// RunBuild runs one sandboxed mode of a git build (P14 Ruling 6). With appID it runs as that app's uid through
// runMode, so it counts as the app's build: the memory guard cancels it (ErrMemoryGuard), uid sweeps skip the app
// while it runs; uid is not used then. Without appID it runs as the site build uid through Executor.RunUID. Shutdown
// cancels the run and waits for it before its final uid sweep. ErrDisabled outside apps mode, ErrShuttingDown after
// Shutdown began.
func (s *Service) RunBuild(ctx context.Context, appID string, uid int, spec sandbox.Spec, stdin *os.File, out io.Writer) (Exit, error) {
	if !s.available {
		return Exit{}, ErrDisabled
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return Exit{}, ErrShuttingDown
	}
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	ctx, cancel := s.opContext(ctx)
	defer cancel()
	if appID == "" {
		return s.exec.RunUID(ctx, uid, spec, stdin, out)
	}
	a, err := s.repo.Get(ctx, s.st.DB, appID)
	if err != nil {
		return Exit{}, err
	}
	return s.runMode(ctx, a, spec, stdin, out)
}

// SweepUID kills every process of a site build uid (BuildUIDFirst–BuildUIDLast; other uids are an error) and returns
// how many it killed. The caller runs it after a site build ended. The in-process test executor sweeps nothing.
func (s *Service) SweepUID(uid int) (int, error) {
	if uid < BuildUIDFirst || uid > BuildUIDLast {
		return 0, fmt.Errorf("apps: uid %d is not a site build uid", uid)
	}
	sw, ok := s.exec.(uidSweeper)
	if !ok {
		return 0, nil
	}
	return sw.SweepUID(uid)
}

// SetBuildGuard sets the function the memory guard calls before it picks an app: true means it cancelled a running
// site build, and the guard does nothing else this round. Git builds of apps count as the app's builds already.
func (s *Service) SetBuildGuard(f func() bool) {
	s.mu.Lock()
	s.buildGuard = f
	s.mu.Unlock()
}

// heavyRuns returns the number of running builds and extractions of the app.
func (s *Service) heavyRuns(appID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.heavy[appID])
}

// cancelHeavy cancels the running builds and extractions of the app with ErrMemoryGuard and returns how many.
func (s *Service) cancelHeavy(appID string) int {
	s.mu.Lock()
	cancels := make([]context.CancelCauseFunc, 0, len(s.heavy[appID]))
	for _, c := range s.heavy[appID] {
		cancels = append(cancels, c)
	}
	s.mu.Unlock()
	for _, c := range cancels {
		c(ErrMemoryGuard)
	}
	return len(cancels)
}

// linger keeps old running after a switch whose nginx reload failed: nginx still routes to it until the next
// successful nginx change of the app (endLinger). During shutdown old is stopped at once.
func (s *Service) linger(a App, old *Instance) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		old.Stop(stopTimeoutOf(a))
		return
	}
	prev := s.lingering[a.ID]
	if prev != nil && prev != old && !prev.Exited() {
		// A second switch whose reload failed: the running nginx config still routes to prev (no reload succeeded
		// since it lingers), so prev stays and old, which never served, stops.
		s.mu.Unlock()
		go old.Stop(stopTimeoutOf(a))
		return
	}
	s.lingering[a.ID] = old
	s.mu.Unlock()
}

// endLinger stops the old instance kept by linger (nginx now routes to the current one).
func (s *Service) endLinger(appID string) {
	s.mu.Lock()
	inst := s.lingering[appID]
	delete(s.lingering, appID)
	s.mu.Unlock()
	if inst == nil {
		return
	}
	timeout := 10 * time.Second
	if a, err := s.repo.Get(context.Background(), s.st.DB, appID); err == nil {
		timeout = stopTimeoutOf(a)
	}
	go func() {
		inst.Stop(timeout)
		if a, err := s.repo.Get(context.Background(), s.st.DB, appID); err == nil {
			s.sweepOthers(appID, a.UID)
		}
	}()
}

// exitedHook stores desired state stopped after the app ended by itself under restart policy on-failure.
func (s *Service) exitedHook(appID string) {
	err := s.repo.SetDesired(context.Background(), s.st.DB, appID, DesiredStopped, "")
	if err != nil && !errors.Is(err, ErrNotFound) {
		s.log.Error("storing the stopped state of an app failed", "app_id", appID, "error", err)
	}
}

// publish adds app_name and the hosts serving the app to a supervisor event.
func (s *Service) publish(appID string, e events.Event) {
	if s.isClosed() {
		return // an instance stopped by the shutdown is no crash
	}
	ctx := context.Background()
	f := make(map[string]string, len(e.Fields)+1)
	for k, v := range e.Fields {
		f[k] = v
	}
	if a, err := s.repo.Get(ctx, s.st.DB, appID); err == nil {
		f["app_name"] = a.Name
		e.Title += ": " + a.Name
	}
	e.Fields, e.HostIDs = f, s.hostIDs(ctx, appID)
	s.events.Publish(e)
}

func (s *Service) countRestart(appID, reason string) {
	if s.metrics == nil {
		return
	}
	name := appID
	if a, err := s.repo.Get(context.Background(), s.st.DB, appID); err == nil {
		name = a.Name
	}
	s.metrics.AppRestart(name, reason)
}

// npmeLine writes one line of npme's own into the app's log.
func (s *Service) npmeLine(appID, text string) {
	w := s.logs.Writer(appID, "npme", "stderr")
	_, _ = io.WriteString(w, "npme: "+strings.ReplaceAll(text, "\n", " ")+"\n")
	_ = w.Close()
}

// ---- ports ----

// allocPort takes a port of 20000–20999 for an instance of key (an app ID or a previewKey, Ruling 11): prefer when
// it is free, else the lowest free one. Free means: not the admin or a reserved port, not a stream host's port, not
// the stored port of another app or preview, not taken by a live instance, and bindable on 127.0.0.1. The port is
// held (s.live) until releasePort.
func (s *Service) allocPort(ctx context.Context, key string, prefer int) (int, error) {
	used := map[int]bool{s.adminPort: true}
	for _, p := range s.reserved {
		used[p] = true
	}
	list, err := s.repo.List(ctx, s.st.DB)
	if err != nil {
		return 0, err
	}
	for _, a := range list {
		if a.ID != key && a.Port != 0 {
			used[a.Port] = true
		}
	}
	pl, err := s.repo.AllPreviews(ctx, s.st.DB)
	if err != nil {
		return 0, err
	}
	for _, p := range pl {
		if previewKey(p.AppID, p.Slug) != key && p.Port != 0 {
			used[p.Port] = true
		}
	}
	hl, err := s.hosts.ListHosts(ctx)
	if err != nil {
		return 0, err
	}
	for _, h := range hl {
		if h.Kind == hosts.KindStream && h.Stream != nil {
			used[h.Stream.Port] = true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for p := range s.live {
		used[p] = true
	}
	try := func(p int) bool {
		if p < PortFirst || p > PortLast || used[p] || !bindable(p) {
			return false
		}
		s.live[p] = &liveInst{appID: key}
		return true
	}
	if try(prefer) {
		return prefer, nil
	}
	for p := PortFirst; p <= PortLast; p++ {
		if try(p) {
			return p, nil
		}
	}
	return 0, fmt.Errorf("no free port in %d–%d", PortFirst, PortLast)
}

// releasePort frees port when it is still held by inst (nil: by a start that did not get an instance).
func (s *Service) releasePort(port int, inst *Instance) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.live[port]; l != nil && l.inst == inst {
		delete(s.live, port)
	}
}

func bindable(port int) bool {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

// portStored reports whether the app's stored port is port (a ChangeApps whose nginx activation failed has committed).
func (s *Service) portStored(appID string, port int) bool {
	a, err := s.repo.Get(context.Background(), s.st.DB, appID)
	return err == nil && a.Port == port
}

// ---- apps ----

// Resolve finds an app by its ID or its name. Any other ref gives ErrNotFound without a query. Secret env values
// are empty (Ruling 20: write-only).
func (s *Service) Resolve(ctx context.Context, ref string) (App, error) {
	a, err := s.resolve(ctx, ref)
	a.Env = publicEnv(a.Env)
	return a, err
}

// resolve is Resolve with the secret env values (for the service itself only).
func (s *Service) resolve(ctx context.Context, ref string) (App, error) {
	if _, err := uuid.Parse(ref); err == nil {
		return s.repo.Get(ctx, s.st.DB, ref)
	}
	return s.repo.GetByName(ctx, s.st.DB, ref)
}

func (s *Service) List(ctx context.Context) ([]AppView, error) {
	list, err := s.repo.List(ctx, s.st.DB)
	if err != nil {
		return nil, err
	}
	hl, err := s.hosts.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]AppView, 0, len(list))
	for _, a := range list {
		v, err := s.view(ctx, a, hl)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (s *Service) Get(ctx context.Context, ref string) (AppView, error) {
	a, err := s.resolve(ctx, ref)
	if err != nil {
		return AppView{}, err
	}
	hl, err := s.hosts.ListHosts(ctx)
	if err != nil {
		return AppView{}, err
	}
	return s.view(ctx, a, hl)
}

// serves reports whether h is an app host of the app.
func serves(h hosts.Host, appID string) bool {
	return h.Kind == hosts.KindApp && h.App != nil && h.App.AppID == appID
}

func (s *Service) view(ctx context.Context, a App, hl []hosts.Host) (AppView, error) {
	a.Env = publicEnv(a.Env)
	out := AppView{App: a, State: s.snapshot(a.ID)}
	if a.ActiveVersionID != "" {
		v, err := s.repo.Version(ctx, s.st.DB, a.ID, a.ActiveVersionID)
		if err != nil && !errors.Is(err, ErrVersionNotFound) {
			return AppView{}, err
		}
		if err == nil {
			out.Active = &v
		}
	}
	for _, h := range hl {
		if !serves(h, a.ID) {
			continue
		}
		out.HostIDs = append(out.HostIDs, h.ID)
		for _, d := range h.Domains {
			if !slices.Contains(out.Domains, d) {
				out.Domains = append(out.Domains, d)
			}
		}
	}
	s.mu.Lock()
	if d := s.deploys[a.ID]; d != nil {
		c := *d
		out.Deploy = &c
	}
	out.RestartRequired = s.restartRequired[a.ID]
	s.mu.Unlock()
	if smp, ok := s.mon.latest(a.ID); ok {
		out.Resources = &smp
	}
	return out, nil
}

func (s *Service) hostIDs(ctx context.Context, appID string) []string {
	hl, err := s.hosts.ListHosts(ctx)
	if err != nil {
		s.log.Warn("listing the hosts of an app failed", "app_id", appID, "error", err)
		return nil
	}
	var ids []string
	for _, h := range hl {
		if serves(h, appID) {
			ids = append(ids, h.ID)
		}
	}
	return ids
}

func appDetails(a App) map[string]any {
	return map[string]any{"name": a.Name, "runtime": string(a.Runtime), "runtime_version": a.RuntimeVersion, "config": a.Config}
}

// Create adds an app (desired state running: it starts with its first activated version). A zero Config means
// DefaultConfig. The runtime version must be installed.
func (s *Service) Create(ctx context.Context, actor Actor, in AppInput, dryRun bool) (App, error) {
	if err := s.mutable(); err != nil {
		return App{}, err
	}
	if err := sites.ValidateName(in.Name); err != nil {
		return App{}, err
	}
	cfg := in.Config
	if reflect.DeepEqual(cfg, Config{}) {
		cfg = DefaultConfig(in.Runtime)
	}
	if err := cfg.Normalize(in.Runtime, s.adminPort); err != nil {
		return App{}, err
	}
	a := App{Name: in.Name, Runtime: in.Runtime, RuntimeVersion: in.RuntimeVersion, Config: cfg, DesiredState: DesiredRunning}
	// The runtime check runs under the mutex, like DeleteRuntime: no runtime is deleted between check and insert.
	s.mu.Lock()
	_, err := s.runtimeDir(a)
	if err == nil {
		err = s.write(ctx, dryRun, func(tx *sql.Tx) error { return s.repo.Insert(ctx, tx, &a) })
	}
	s.mu.Unlock()
	if err != nil {
		return App{}, err
	}
	a.Env = publicEnv(a.Env) // empty on create; scrubbed like every App the service returns
	if dryRun {
		return a, nil
	}
	if err := s.layout.Ensure(a); err != nil {
		s.log.Error("creating the folders of an app failed (tried again at its first upload)", "app", a.Name, "error", err)
	}
	s.auditLog(ctx, actor, "app.created", a.ID, map[string]any{"after": appDetails(a)})
	s.ensureRun(a)
	return a, nil
}

// Update changes name, runtime and config (see AppInput). Health check, timeouts and restart policy apply at once;
// a changed start command, runtime or limit marks RestartRequired while an instance runs.
func (s *Service) Update(ctx context.Context, actor Actor, ref string, in AppInput, dryRun bool) (App, error) {
	a, _, err := s.update(ctx, actor, ref, in, dryRun)
	return a, err
}

// PlanUpdate is the dry run of Update with the nginx config diff ("" when the change does not touch nginx or no app
// host is enabled); an nginx-relevant change is tested with nginx -t.
func (s *Service) PlanUpdate(ctx context.Context, actor Actor, ref string, in AppInput) (App, string, error) {
	return s.update(ctx, actor, ref, in, true)
}

// appPlanner is the optional part of HostSource that tests an apps change with nginx -t without storing it
// (proxy.Service.PlanApps).
type appPlanner interface {
	PlanApps(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx, st hosts.State) error) (string, error)
}

// update is Update; a change that is stored but that nginx did not load returns the app and the reload error.
func (s *Service) update(ctx context.Context, actor Actor, ref string, in AppInput, dryRun bool) (App, string, error) {
	if err := s.mutable(); err != nil {
		return App{}, "", err
	}
	var diff string
	var reloadErr error
	s.mu.Lock() // the read-modify-write of the row (PutEnv writes the same row)
	old, a, err := s.updated(ctx, ref, in)
	if err == nil && a.Runtime != old.Runtime && !s.idleLocked(a.ID) {
		err = ErrRunning
	}
	planner, canPlan := s.hosts.(appPlanner)
	switch {
	case err != nil:
	case nginxChange(old, a) && dryRun && canPlan:
		diff, err = planner.PlanApps(ctx, func(ctx context.Context, tx *sql.Tx, _ hosts.State) error {
			return s.repo.Update(ctx, tx, a)
		})
	case nginxChange(old, a):
		// nginx renders app hosts from the runtime kind, php.document_root, php.upload_max_mb and max_body_mb: store them through
		// ChangeApps, so nginx follows at once (lock order s.mu → proxy).
		err = s.hosts.ChangeApps(ctx, "app "+a.Name+" update", func(ctx context.Context, tx *sql.Tx, _ hosts.State) error {
			if err := s.repo.Update(ctx, tx, a); err != nil {
				return err
			}
			if dryRun {
				return errDryRun
			}
			return nil
		})
		if errors.Is(err, errDryRun) {
			err = nil
		}
		if err != nil && !dryRun {
			// Committed, but nginx did not load it (nginx.reload_failed is raised by the proxy service): the change
			// stands, so it is audited and applied like a stored one.
			if cur, gerr := s.repo.Get(ctx, s.st.DB, a.ID); gerr == nil && cur.Name == a.Name && cur.Runtime == a.Runtime &&
				cur.RuntimeVersion == a.RuntimeVersion && reflect.DeepEqual(cur.Config, a.Config) {
				reloadErr, err = err, nil
			}
		}
	default:
		err = s.write(ctx, dryRun, func(tx *sql.Tx) error { return s.repo.Update(ctx, tx, a) })
	}
	s.mu.Unlock()
	if err != nil {
		return App{}, "", err
	}
	if dryRun {
		a.Env = publicEnv(a.Env)
		return a, diff, nil
	}
	s.auditLog(ctx, actor, "app.updated", a.ID, map[string]any{"before": appDetails(old), "after": appDetails(a)})
	if r := s.runOf(a.ID); r != nil {
		r.sup.Configure(a.Config.RestartPolicy, s.checker(a), s.startTimeoutOf(a), stopTimeoutOf(a))
		if NeedsRestart(old, a) && r.sup.Snapshot().PID != 0 {
			s.mu.Lock()
			s.restartRequired[a.ID] = true
			s.mu.Unlock()
		}
	}
	a, err = s.repo.Get(ctx, s.st.DB, a.ID)
	a.Env = publicEnv(a.Env)
	if err == nil {
		err = reloadErr
	}
	return a, "", err
}

func (s *Service) updated(ctx context.Context, ref string, in AppInput) (old, a App, err error) {
	if old, err = s.resolve(ctx, ref); err != nil {
		return App{}, App{}, err
	}
	a = old
	if in.Name != "" {
		if err := sites.ValidateName(in.Name); err != nil {
			return App{}, App{}, err
		}
		a.Name = in.Name
	}
	if in.Runtime != "" {
		a.Runtime = in.Runtime
	}
	if in.RuntimeVersion != "" {
		a.RuntimeVersion = in.RuntimeVersion
	}
	switch {
	case !reflect.DeepEqual(in.Config, Config{}):
		a.Config = in.Config
	case a.Runtime != old.Runtime:
		a.Config = DefaultConfig(a.Runtime)
	}
	if in.StartCommand != nil {
		a.Config.StartCommand = *in.StartCommand
	}
	if err := a.Config.Normalize(a.Runtime, s.adminPort); err != nil {
		return App{}, App{}, err
	}
	if a.Runtime != old.Runtime || a.RuntimeVersion != old.RuntimeVersion {
		if _, err := s.runtimeDir(a); err != nil {
			return App{}, App{}, err
		}
	}
	if err := ValidateEnv(a.Env, a.Runtime); err != nil {
		return App{}, App{}, err
	}
	return old, a, nil
}

// nginxChange reports whether the change from old to a changes the nginx config of the app's hosts.
func nginxChange(old, a App) bool {
	return old.Runtime != a.Runtime || old.Config.PHP.DocumentRoot != a.Config.PHP.DocumentRoot ||
		old.Config.PHP.UploadMaxMB != a.Config.PHP.UploadMaxMB || old.Config.MaxBodyMB != a.Config.MaxBodyMB
}

// idleLocked reports whether no instance of the app runs, starts or lingers (supervisor stopped or crashed). s.mu is
// held; the supervisor's Snapshot takes only its own mutex.
func (s *Service) idleLocked(appID string) bool {
	if s.lingering[appID] != nil {
		return false
	}
	for _, l := range s.live {
		if l.appID == appID && (l.inst == nil || !l.inst.Exited()) {
			return false
		}
	}
	r := s.runs[appID]
	if r == nil {
		return true
	}
	snap := r.sup.Snapshot()
	return snap.PID == 0 && (snap.State == StateStopped || snap.State == StateCrashed)
}

// NeedsRestart reports whether a running instance must restart to apply the change from old to a.
func NeedsRestart(old, a App) bool {
	o, n := old.Config, a.Config
	return old.Runtime != a.Runtime || old.RuntimeVersion != a.RuntimeVersion || o.StartCommand != n.StartCommand ||
		!slices.Equal(o.ConnectPorts, n.ConnectPorts) || o.Limits != n.Limits || o.MemoryLimitMB != n.MemoryLimitMB || o.PHP != n.PHP
}

// Delete removes an app with its versions, previews, Git source and files. A host serving it gives an error matching
// ErrInUse and hosts.ErrInUse; the check runs inside ChangeApps, so no host can start to reference the app meanwhile.
func (s *Service) Delete(ctx context.Context, actor Actor, ref string, dryRun bool) (App, error) {
	if err := s.mutable(); err != nil {
		return App{}, err
	}
	a, err := s.resolve(ctx, ref)
	if err != nil {
		return App{}, err
	}
	// Refuse before anything stops (also the builds of the hook below); the guard further down decides.
	if !dryRun {
		hl, err := s.hosts.ListHosts(ctx)
		if err != nil {
			return App{}, err
		}
		for _, h := range hl {
			if serves(h, a.ID) {
				return App{}, errAppInUse
			}
		}
	}
	// Before the claim: a running git build holds it while it deploys, so the hook must be able to cancel it first.
	if s.beforeDelete != nil && !dryRun {
		if err := s.beforeDelete(ctx, "app", a.ID); err != nil {
			return App{}, err
		}
	}
	release, err := s.claim(a.ID, "delete")
	if err != nil {
		return App{}, err
	}
	defer release()
	// Again after the claim: a host may have been created while the hook waited; nothing has stopped yet.
	if !dryRun {
		hl, err := s.hosts.ListHosts(ctx)
		if err != nil {
			return App{}, err
		}
		for _, h := range hl {
			if serves(h, a.ID) {
				return App{}, errAppInUse
			}
		}
	}
	guard := func(ctx context.Context, tx *sql.Tx, st hosts.State) error {
		for _, h := range st.Hosts {
			if serves(h, a.ID) {
				return errAppInUse
			}
		}
		// The Git source of the app; its builds and branches cascade, the preview rows cascade from the app.
		if _, err := tx.ExecContext(ctx, s.st.Rebind("DELETE FROM git_sources WHERE target_kind = 'app' AND target_id = ?"), a.ID); err != nil {
			return err
		}
		if err := s.repo.Delete(ctx, tx, a.ID); err != nil {
			return err
		}
		if dryRun {
			return errDryRun
		}
		return nil
	}
	if dryRun {
		if err := s.hosts.ChangeApps(ctx, "app "+a.Name+" delete (dry run)", guard); !errors.Is(err, errDryRun) {
			return App{}, err
		}
		a.Env = publicEnv(a.Env)
		return a, nil
	}
	ctx = context.WithoutCancel(ctx)
	previews, err := s.repo.Previews(ctx, s.st.DB, a.ID) // the rows cascade with the app
	if err != nil {
		return App{}, err
	}
	r := s.runOf(a.ID)
	if r != nil {
		<-r.sup.Stop(0)
	}
	prs := s.previewRunsOf(a.ID)
	for _, pr := range prs {
		<-pr.sup.Stop(0)
	}
	// The uid slots are held before the rows go (the preview rows cascade): no new app or preview gets one of them
	// before purgeApp has swept it and removed its files.
	held := []int{a.UID}
	for _, p := range previews {
		held = append(held, p.UID)
	}
	s.holdUID(held...)
	if err := s.hosts.ChangeApps(ctx, "app "+a.Name+" delete", guard); err != nil {
		cur, gerr := s.repo.Get(ctx, s.st.DB, a.ID)
		if gerr == nil {
			for _, uid := range held {
				s.releaseUID(uid) // the rows are still there
			}
		}
		if gerr == nil && cur.DesiredState == DesiredRunning && cur.StopReason == "" {
			if r != nil && cur.ActiveVersionID != "" {
				r.sup.Start()
			}
			for _, pr := range prs {
				pr.sup.Start()
			}
		}
		return App{}, err
	}
	if r != nil {
		r.cancel()
		<-r.done
	}
	s.mu.Lock()
	for _, p := range previews {
		delete(s.previewRuns, previewKey(a.ID, p.Slug))
	}
	s.mu.Unlock()
	for _, pr := range prs {
		pr.cancel()
		<-pr.done
	}
	s.mu.Lock()
	delete(s.runs, a.ID)
	delete(s.deploys, a.ID)
	delete(s.pastDeploys, a.ID)
	delete(s.deployFailedOpen, a.ID)
	delete(s.restartRequired, a.ID)
	old := s.lingering[a.ID]
	delete(s.lingering, a.ID)
	s.mu.Unlock()
	if old != nil {
		old.Stop(stopTimeoutOf(a))
	}
	// The last watch sweeps end before the uids are swept and released: a late one must not hit the next holder.
	if r != nil {
		r.sup.WaitWatchers()
	}
	for _, pr := range prs {
		pr.sup.WaitWatchers()
	}
	purge := s.previewDirUIDs(a.ID) // also folders of earlier deleted previews whose removal failed
	for _, p := range previews {
		purge[p.Slug] = p.UID
	}
	s.purgeApp(ctx, a, purge)
	s.mu.Lock()
	delete(s.appLocks, a.ID)
	for _, p := range previews {
		delete(s.appLocks, previewKey(a.ID, p.Slug))
	}
	s.mu.Unlock()
	s.logs.Remove(a.ID)
	_ = os.Remove(s.layout.MarkerPath(a.ID))
	for _, p := range previews {
		_ = os.Remove(s.layout.PreviewMarkerPath(a.ID, p.Slug))
	}
	s.lockHook.TargetChanged(lockfile.KindApp, a.ID)
	s.auditLog(ctx, actor, "app.deleted", a.ID, map[string]any{"before": appDetails(a)})
	a.Env = publicEnv(a.Env)
	return a, nil
}

// PutEnv replaces the environment of an app. A secret with a nil Value keeps its stored value. The audit entry lists
// names only; the result has empty secret values.
func (s *Service) PutEnv(ctx context.Context, actor Actor, ref string, vars []EnvInput, dryRun bool) ([]EnvVar, error) {
	if err := s.mutable(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	a, err := s.resolve(ctx, ref)
	var env []EnvVar
	if err == nil {
		env, err = mergeEnv(a.Env, vars)
	}
	if err == nil {
		err = ValidateEnv(env, a.Runtime)
	}
	if err == nil && !dryRun {
		a.Env = env
		err = s.write(ctx, false, func(tx *sql.Tx) error { return s.repo.Update(ctx, tx, a) })
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if dryRun {
		return publicEnv(env), nil
	}
	names, secret := make([]string, 0, len(env)), []string{}
	for _, e := range env {
		names = append(names, e.Name)
		if e.Secret {
			secret = append(secret, e.Name)
		}
	}
	s.auditLog(ctx, actor, "app.env_updated", a.ID, map[string]any{"names": names, "secret_names": secret})
	if r := s.runOf(a.ID); r != nil && r.sup.Snapshot().PID != 0 {
		s.mu.Lock()
		s.restartRequired[a.ID] = true
		s.mu.Unlock()
	}
	return publicEnv(env), nil
}

func mergeEnv(stored []EnvVar, vars []EnvInput) ([]EnvVar, error) {
	old := map[string]EnvVar{}
	for _, e := range stored {
		old[e.Name] = e
	}
	env := make([]EnvVar, 0, len(vars))
	for _, in := range vars {
		e := EnvVar{Name: in.Name, Secret: in.Secret, Preview: in.Preview}
		switch {
		case in.Value != nil:
			e.Value = *in.Value
		case in.Secret && old[in.Name].Secret:
			e.Value = old[in.Name].Value
		default:
			return nil, &hosts.ValidationError{Field: "env", Reason: fmt.Sprintf("%s needs a value", truncate(in.Name, 130))}
		}
		env = append(env, e)
	}
	return env, nil
}

// publicEnv returns a copy with empty secret values.
func publicEnv(env []EnvVar) []EnvVar {
	out := make([]EnvVar, len(env))
	for i, e := range env {
		if e.Secret {
			e.Value = ""
		}
		out[i] = e
	}
	return out
}

func envList(env []EnvVar) []string {
	out := make([]string, len(env))
	for i, e := range env {
		out[i] = e.Name + "=" + e.Value
	}
	return out
}

// Start sets the desired state running and starts the active version and the previews (also after a crash loop or a
// guard stop).
func (s *Service) Start(ctx context.Context, actor Actor, ref string, dryRun bool) (AppView, error) {
	a, err := s.lifecycle(ctx, ref)
	if err != nil || dryRun {
		return s.viewOrErr(ctx, a, err)
	}
	if err := s.repo.SetDesired(ctx, s.st.DB, a.ID, DesiredRunning, ""); err != nil {
		return AppView{}, err
	}
	if r := s.ensureRun(a); r != nil && a.ActiveVersionID != "" {
		r.sup.Start()
	}
	s.startPreviews(ctx, a)
	s.auditLog(ctx, actor, "app.started", a.ID, nil)
	return s.Get(ctx, a.ID)
}

// Stop sets the desired state stopped and stops the app and its previews (SIGTERM, SIGKILL after the stop timeout;
// then the uid sweep).
func (s *Service) Stop(ctx context.Context, actor Actor, ref string, dryRun bool) (AppView, error) {
	a, err := s.lifecycle(ctx, ref)
	if err != nil || dryRun {
		return s.viewOrErr(ctx, a, err)
	}
	if err := s.repo.SetDesired(ctx, s.st.DB, a.ID, DesiredStopped, ""); err != nil {
		return AppView{}, err
	}
	if r := s.runOf(a.ID); r != nil {
		r.sup.Stop(0)
	}
	s.stopPreviews(a.ID)
	s.endLinger(a.ID)
	s.auditLog(ctx, actor, "app.stopped", a.ID, nil)
	return s.Get(ctx, a.ID)
}

// Restart restarts the active version without downtime while the app runs (a new instance takes over once healthy,
// Ruling 19), else starts it. It applies changed commands, environment and limits. Asynchronous: progress is in
// AppView.Deploy.
func (s *Service) Restart(ctx context.Context, actor Actor, ref string, dryRun bool) (AppView, error) {
	a, err := s.lifecycle(ctx, ref)
	if err != nil {
		return AppView{}, err
	}
	if a.ActiveVersionID == "" {
		return AppView{}, ErrNotReady
	}
	if dryRun {
		return s.Get(ctx, a.ID)
	}
	release, err := s.claim(a.ID, "restart")
	if err != nil {
		return AppView{}, err
	}
	if err := s.repo.SetDesired(ctx, s.st.DB, a.ID, DesiredRunning, ""); err != nil {
		release()
		return AppView{}, err
	}
	s.ensureRun(a)
	if !s.goSwitch(a.ID, a.ActiveVersionID, switchRestart, actor, release) {
		release()
		return AppView{}, ErrShuttingDown
	}
	s.auditLog(ctx, actor, "app.restarted", a.ID, nil)
	return s.Get(ctx, a.ID)
}

// lifecycle checks a start, stop or restart request: apps available, the app exists and is not being deleted.
func (s *Service) lifecycle(ctx context.Context, ref string) (App, error) {
	if err := s.mutable(); err != nil {
		return App{}, err
	}
	a, err := s.resolve(ctx, ref)
	if err != nil {
		return App{}, err
	}
	s.busyMu.Lock()
	deleting := s.busy[a.ID] == "delete"
	s.busyMu.Unlock()
	if deleting {
		return App{}, ErrBusy
	}
	return a, nil
}

func (s *Service) viewOrErr(ctx context.Context, a App, err error) (AppView, error) {
	if err != nil {
		return AppView{}, err
	}
	return s.Get(ctx, a.ID)
}

// ---- settings ----

func (s *Service) Settings(ctx context.Context) (Settings, error) { return s.repo.LoadSettings(ctx) }

// UpdateSettings validates and stores the settings (audit settings.apps_updated); dryRun only validates.
func (s *Service) UpdateSettings(ctx context.Context, actor Actor, in Settings, dryRun bool) (Settings, error) {
	if err := s.mutable(); err != nil {
		return Settings{}, err
	}
	if err := in.Validate(); err != nil {
		return Settings{}, err
	}
	if dryRun {
		return in, nil
	}
	before, err := s.repo.LoadSettings(ctx)
	if err != nil {
		before = DefaultSettings()
	}
	if err := s.repo.SaveSettings(ctx, in); err != nil {
		return Settings{}, err
	}
	if s.audit != nil {
		if err := s.audit.Record(context.WithoutCancel(ctx), actor.Principal, actor.IP, "settings.apps_updated", "apps_settings", "",
			map[string]any{"before": before, "after": in}); err != nil {
			s.log.Error("writing audit entry failed", "action", "settings.apps_updated", "error", err)
		}
	}
	return in, nil
}

// ---- helpers ----

// mutable refuses changes outside apps mode (ErrDisabled) and during shutdown.
func (s *Service) mutable() error {
	if !s.available {
		return ErrDisabled
	}
	if s.isClosed() {
		return ErrShuttingDown
	}
	return nil
}

func (s *Service) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// claim marks an app busy for one operation (ErrBusy when another runs). release may be called more than once, also
// with s.mu held (it takes only s.busyMu).
func (s *Service) claim(appID, op string) (release func(), err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrShuttingDown
	}
	s.busyMu.Lock()
	defer s.busyMu.Unlock()
	if s.busy[appID] != "" {
		return nil, ErrBusy
	}
	s.busy[appID] = op
	var once sync.Once
	return func() {
		once.Do(func() {
			s.busyMu.Lock()
			delete(s.busy, appID)
			s.busyMu.Unlock()
		})
	}, nil
}

// runtimeDir returns the folder of the app's installed runtime (ErrRuntimeNotInstalled).
func (s *Service) runtimeDir(a App) (string, error) {
	if a.Runtime != RuntimeNode && a.Runtime != RuntimePHP {
		return "", &hosts.ValidationError{Field: "runtime", Reason: "must be node or php"}
	}
	if s.runtimes != nil {
		if dir, ok := s.runtimes.Dir(runtimes.Kind(a.Runtime), a.RuntimeVersion); ok {
			return dir, nil
		}
	}
	return "", fmt.Errorf("%w: %s %s", ErrRuntimeNotInstalled, a.Runtime, a.RuntimeVersion)
}

func (s *Service) stamp() time.Time { return time.UnixMilli(s.now().UnixMilli()).UTC() }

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
func (s *Service) auditLog(ctx context.Context, a Actor, action, appID string, details map[string]any) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Record(context.WithoutCancel(ctx), a.Principal, a.IP, action, "app", appID, details); err != nil {
		s.log.Error("writing audit entry failed", "action", action, "target", appID, "error", err)
	}
}

// ownerUID returns the owner of path.
func ownerUID(path string) (int, bool) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}
