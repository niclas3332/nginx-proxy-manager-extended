package apps

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
)

// Exit is how an instance or a sandboxed run ended: Code is the exit code (-1 when a signal ended it), Signal the
// signal name ("SIGTERM") or "".
type Exit struct {
	Code   int
	Signal string
	At     time.Time
}

// Instance is one running process tree of an app (the launcher execs the app, so PID is the app's main process and
// the id of its process group).
type Instance struct {
	ID        string
	Port      int
	PID       int
	StartedAt time.Time

	stop     func(time.Duration) Exit
	stopOnce sync.Once
	stopExit Exit

	mu      sync.Mutex
	exited  bool
	exit    Exit
	waiters []chan Exit
}

// NewInstance builds an instance from a stop function and a channel that delivers the exit once. The Runner uses
// it; test executors (appstest) build their fake instances with it.
func NewInstance(id string, port, pid int, stop func(time.Duration) Exit, done <-chan Exit) *Instance {
	i := &Instance{ID: id, Port: port, PID: pid, StartedAt: time.Now(), stop: stop}
	go func() {
		e := <-done
		i.mu.Lock()
		i.exited, i.exit = true, e
		ws := i.waiters
		i.waiters = nil
		i.mu.Unlock()
		for _, w := range ws {
			w <- e
			close(w)
		}
	}()
	return i
}

// Done returns a channel that delivers the exit of the instance once (every call gets its own channel).
func (i *Instance) Done() <-chan Exit {
	ch := make(chan Exit, 1)
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.exited {
		ch <- i.exit
		close(ch)
		return ch
	}
	i.waiters = append(i.waiters, ch)
	return ch
}

// Exited reports whether the instance has ended (true before a receive from Done can see it).
func (i *Instance) Exited() bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.exited
}

// Stop ends the instance: SIGTERM to its process group, after timeout SIGKILL to the group and to every descendant
// (found by ppid), and returns the exit of the main process. Further calls wait for the first and return its result.
func (i *Instance) Stop(timeout time.Duration) Exit {
	i.stopOnce.Do(func() { i.stopExit = i.stop(timeout) })
	return i.stopExit
}

// Executor starts app instances and runs the sandboxed modes. *Runner is the real one; appstest.Exec runs everything
// in process for tests outside a real kernel (macOS, non-root CI).
type Executor interface {
	// Start starts version v of app a as a.UID (a preview passes its own uid in a) with the folders dirs.
	Start(ctx context.Context, a App, v Version, runtimeDir string, port int, env []string, dirs InstanceDirs) (*Instance, error)
	RunMode(ctx context.Context, a App, s sandbox.Spec, stdin *os.File, out io.Writer) (Exit, error)
	// RunUID runs a sandboxed mode as a site build uid (210001–219999) with read-write grants only below
	// Layout.BuildsDir (P14 site builds, Ruling 6).
	RunUID(ctx context.Context, uid int, s sandbox.Spec, stdin *os.File, out io.Writer) (Exit, error)
}

// Site build uids and gids are BuildUIDFirst–BuildUIDLast (210000 + slot, P14 Ruling 6).
const (
	BuildUIDFirst = 210001
	BuildUIDLast  = 219999
)

// PackOutput is an out of mode pack that also takes the pack notes (one line per skipped entry): stdout of mode pack
// is the tar, so the notes cannot go into out itself. A plain io.Writer drops them. Mode pack returns only after the
// whole tar was written to out: out must be read to its end or fail its writes.
type PackOutput interface {
	io.Writer
	Notes() io.Writer
}

// PackNotes returns where the notes of mode pack go for out (PackOutput), else io.Discard.
func PackNotes(out io.Writer) io.Writer {
	if p, ok := out.(PackOutput); ok {
		return p.Notes()
	}
	return io.Discard
}

var _ Executor = (*Runner)(nil)

// LaunchError is a failure of npme sandbox-exec itself, not of the program it runs: a spec, limit, Landlock,
// seccomp or exec error, or the failed Go mode (Text then says why, e.g. why an archive was refused).
type LaunchError struct {
	Code int
	Text string
}

func (e *LaunchError) Error() string { return "sandbox-exec: " + e.Text }

// Runner starts app processes through "npme sandbox-exec" (Self) as the app's uid.
type Runner struct {
	Self     string // the npme binary
	Layout   Layout
	Logs     *LogStore
	Log      *slog.Logger
	ProcRoot string // "" = /proc
	// ExtraRODirs are granted read-only in every spec. Tests only: the folder of the test binary.
	ExtraRODirs []string
}

func (r *Runner) procRoot() string {
	if r.ProcRoot == "" {
		return "/proc"
	}
	return r.ProcRoot
}

func (r *Runner) log() *slog.Logger {
	if r.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return r.Log
}

// Start starts version v of app a on port as a.UID with the folders dirs (the service empties dirs.Tmp before a start
// when no other instance, build or extraction of the same uid is alive, Ruling T10-2): Node runs "/bin/sh -c
// <start_command>" in <dirs.Version>/app, PHP runs php-fpm in the foreground with the config of phpFPMConfig
// (written by the launcher into dirs.Tmp; the shell creates <dirs.Data>/sessions first). The sandbox grants read
// access to runtimeDir and <dirs.Version>/app, write access to dirs.Data, dirs.Home and dirs.Tmp, binding port and
// connecting to the config's connect_ports, with the config's limits and oom_score_adj 800. env holds the app's own
// variables as NAME=value; Start puts the variables of Ruling 20 in front. stdout and stderr go to the LogStore. ctx
// only bounds the start; the instance runs until Stop or its exit.
func (r *Runner) Start(ctx context.Context, a App, v Version, runtimeDir string, port int, env []string, dirs InstanceDirs) (*Instance, error) {
	if a.Runtime != RuntimeNode && a.Runtime != RuntimePHP {
		return nil, fmt.Errorf("apps: unknown runtime %q", a.Runtime)
	}
	if v.ID == "" || dirs.Version == "" || dirs.Data == "" || dirs.Home == "" || dirs.Tmp == "" {
		return nil, errors.New("apps: no version to start")
	}
	tmp := dirs.Tmp

	id := strings.ToLower(rand.Text()[:8])
	appDir := filepath.Join(dirs.Version, "app")
	s := sandbox.Spec{
		Mode: sandbox.ModeRun, UID: a.UID, GID: a.UID, Dir: appDir,
		Argv:     []string{"/bin/sh", "-c", a.Config.StartCommand},
		Env:      processEnv(a, runtimeDir, dirs, port, env),
		RODirs:   append([]string{runtimeDir, appDir}, r.ExtraRODirs...),
		RWDirs:   []string{dirs.Data, dirs.Home, tmp},
		BindPort: port, ConnectPorts: a.Config.ConnectPorts,
		Limits: limitsOf(a.Config), OOMScoreAdj: 800,
	}
	if a.Runtime == RuntimePHP {
		conf := filepath.Join(tmp, "php-fpm-"+id+".conf")
		text, err := phpFPMConfig(a, dirs, port, s.Env)
		if err != nil {
			return nil, err
		}
		s.Files = []sandbox.File{{Path: conf, Content: text, Mode: 0o600}}
		s.Argv = []string{"/bin/sh", "-c", "mkdir -p " + shellQuote(filepath.Join(dirs.Data, "sessions")) + " && exec " +
			shellQuote(filepath.Join(runtimeDir, "bin", "php-fpm")) + " -F -O -p " + shellQuote(tmp) + " -y " + shellQuote(conf)}
	}
	if err := r.checkGrants(a, s); err != nil {
		return nil, err
	}

	outR, outW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		outR.Close()
		outW.Close()
		return nil, err
	}
	c, err := r.launch(s, nil, outW, errW, 0)
	// The child has its own copies; the read ends see EOF when every process holding them is gone.
	outW.Close()
	errW.Close()
	if err != nil {
		outR.Close()
		errR.Close()
		return nil, fmt.Errorf("apps: start sandbox-exec: %w", err)
	}
	go r.pump(outR, a.ID, id, "stdout")
	go r.pump(errR, a.ID, id, "stderr")

	done := make(chan Exit, 1)
	go func() {
		<-c.exited
		done <- c.exit
	}()
	inst := NewInstance(id, port, c.pid, func(timeout time.Duration) Exit { return r.stop(c, a.UID, timeout) }, done)
	r.log().Info("app instance started", "app", a.Name, "instance", id, "version", v.ID, "port", port, "pid", c.pid)
	return inst, nil
}

func (r *Runner) pump(src *os.File, appID, instance, stream string) {
	var w io.WriteCloser = nopWriteCloser{io.Discard}
	if r.Logs != nil {
		w = r.Logs.Writer(appID, instance, stream)
	}
	_, _ = io.Copy(w, src)
	src.Close()
	w.Close()
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

// RunMode runs one sandboxed extract, clean, du, build or pack of app a and waits for it. It sets the spec's uid and
// gid to the app's, the config's limits when s.Limits is zero, oom_score_adj 1000 when zero, nice 10 for builds when
// zero, and adds ExtraRODirs. stdin is the spool file of mode extract (reopened read-only, so the app uid never gets
// a writable descriptor of npme's file) or nil. Program output (stdout and stderr) goes to out; the launcher's own
// lines do not: its error line becomes a *LaunchError next to the Exit. In mode pack stdout (the tar) goes to out and
// the notes to PackNotes(out). ctx cancels the run (SIGKILL to the group).
func (r *Runner) RunMode(ctx context.Context, a App, s sandbox.Spec, stdin *os.File, out io.Writer) (Exit, error) {
	s.UID, s.GID = a.UID, a.UID
	if s.Limits == (sandbox.Limits{}) {
		s.Limits = limitsOf(a.Config)
	}
	return r.run(ctx, s, stdin, out, func(s sandbox.Spec) error { return r.checkGrants(a, s) })
}

// RunUID is RunMode for a site build uid (P14): uid must be BuildUIDFirst–BuildUIDLast, every write grant must be
// below Layout.BuildsDir, read grants below it, the runtimes or ExtraRODirs; zero limits are the P13 defaults.
func (r *Runner) RunUID(ctx context.Context, uid int, s sandbox.Spec, stdin *os.File, out io.Writer) (Exit, error) {
	if uid < BuildUIDFirst || uid > BuildUIDLast {
		return Exit{}, fmt.Errorf("apps: uid %d is not a site build uid", uid)
	}
	s.UID, s.GID = uid, uid
	if s.Limits == (sandbox.Limits{}) {
		s.Limits = limitsOf(DefaultConfig(RuntimeNode))
	}
	return r.run(ctx, s, stdin, out, r.checkBuildGrants)
}

// RunIn runs mode clean or du as app uid uid on a folder below root, a folder outside every app's own folder (the
// app folders a restore moved aside, P18): every path of the spec must be below root.
func (r *Runner) RunIn(ctx context.Context, uid int, root string, s sandbox.Spec, out io.Writer) (Exit, error) {
	if !appUID(uid) {
		return Exit{}, fmt.Errorf("apps: uid %d is not an app uid", uid)
	}
	if s.Mode != sandbox.ModeClean && s.Mode != sandbox.ModeDU {
		return Exit{}, fmt.Errorf("apps: RunIn does not run mode %q", s.Mode)
	}
	if root == "" || !filepath.IsAbs(root) {
		return Exit{}, errors.New("apps: RunIn needs an absolute root")
	}
	s.UID, s.GID = uid, uid
	s.Limits = limitsOf(DefaultConfig(RuntimeNode))
	return r.run(ctx, s, nil, out, func(s sandbox.Spec) error { return r.grantsWithin(s, root, 0) })
}

// run is RunMode after the uid and the limits are set; check refuses grants the caller may not give.
func (r *Runner) run(ctx context.Context, s sandbox.Spec, stdin *os.File, out io.Writer, check func(sandbox.Spec) error) (Exit, error) {
	switch s.Mode {
	case sandbox.ModeExtract, sandbox.ModeClean, sandbox.ModeDU, sandbox.ModeBuild, sandbox.ModePack:
	default:
		return Exit{}, fmt.Errorf("apps: RunMode does not run mode %q", s.Mode)
	}
	if s.OOMScoreAdj == 0 {
		s.OOMScoreAdj = 1000
	}
	if s.Mode == sandbox.ModeBuild && s.Nice == 0 {
		s.Nice = 10
	}
	s.RODirs = append(slices.Clone(s.RODirs), r.ExtraRODirs...)
	if err := check(s); err != nil {
		return Exit{}, err
	}
	if stdin != nil {
		ro, err := reopenReadOnly(stdin)
		if err != nil {
			return Exit{}, err
		}
		defer ro.Close()
		stdin = ro
	}

	sw := &syncWriter{w: out}
	filter := &launcherLines{out: sw, goMode: s.Mode != sandbox.ModeBuild}
	waitDelay := 5 * time.Second
	if s.Mode == sandbox.ModePack {
		// Another process of the uid can hold the launcher's stdout open (/proc/<pid>/fd/1): the copy of the tar ends
		// at the latest 30 s after the exit, and a cut copy fails the run below (a tar cut at a header boundary
		// would extract without an error).
		filter.out, waitDelay = PackNotes(out), 30*time.Second
	}
	c, err := r.launch(s, stdin, sw, filter, waitDelay)
	if err != nil {
		return Exit{}, fmt.Errorf("apps: start sandbox-exec: %w", err)
	}
	var cancelled error
	select {
	case <-c.exited:
	case <-ctx.Done():
		c.signalGroup(syscall.SIGKILL)
		<-c.exited
		cancelled = ctx.Err()
	}
	filter.flush()
	if cancelled != nil {
		return c.exit, cancelled
	}
	var exitErr *exec.ExitError
	if s.Mode == sandbox.ModePack && c.waitErr != nil && !errors.As(c.waitErr, &exitErr) {
		return c.exit, fmt.Errorf("apps: the packed output is incomplete: %w", c.waitErr)
	}
	if filter.errText == "" && c.exit.Code == sandbox.ExitExec {
		filter.errText = filter.execErr // build mode: the exec of the build command failed
	}
	if filter.errText != "" {
		return c.exit, &LaunchError{Code: c.exit.Code, Text: filter.errText}
	}
	return c.exit, nil
}

// checkGrants refuses a spec that grants anything outside the app's own folder and the git build folders (read-write)
// or outside those, the runtimes and ExtraRODirs (read-only): never /tmp, <RunDir>, <data> or another app.
func (r *Runner) checkGrants(a App, s sandbox.Spec) error {
	if r.Layout.AppsDir == "" || a.ID == "" {
		return errors.New("apps: no app folder")
	}
	return r.grantsWithin(s, r.Layout.AppDir(a.ID), a.UID)
}

// checkBuildGrants is checkGrants of a site build uid: everything it writes is inside a build workspace.
func (r *Runner) checkBuildGrants(s sandbox.Spec) error {
	if r.Layout.BuildsDir == "" {
		return errors.New("apps: no build folder")
	}
	return r.grantsWithin(s, "", 0)
}

// grantsWithin refuses write grants (also the mode's own paths) that are neither in own ("" = none) nor inside a
// build workspace (inWorkspace; with uid > 0 only a workspace folder owned by uid: the app's own git source), and read
// grants outside those, the runtimes and ExtraRODirs.
func (r *Runner) grantsWithin(s sandbox.Spec, own string, uid int) error {
	rw := slices.Concat(s.RWDirs, s.RWFiles)
	for _, p := range []string{s.ExtractDst, s.Target, s.KeepStorage} {
		if p != "" {
			rw = append(rw, p)
		}
	}
	for _, p := range rw {
		if !within(p, own) && (!r.inWorkspace(p) || (uid > 0 && r.workspaceOwner(p) != uid)) {
			return fmt.Errorf("apps: the sandbox may not write %s", p)
		}
	}
	ro := slices.Concat(s.RODirs, s.ROFiles)
	if s.Mode == sandbox.ModePack {
		ro = append(ro, s.Dir) // Landlock grants Dir read-only in mode pack
	}
	roots := append([]string{own, r.Layout.RuntimesDir}, r.ExtraRODirs...)
	for _, p := range ro {
		if !slices.ContainsFunc(roots, func(root string) bool { return within(p, root) }) && !r.inWorkspace(p) {
			return fmt.Errorf("apps: the sandbox may not read %s", p)
		}
	}
	return nil
}

// inWorkspace reports whether p is a folder of one build workspace or below it: <BuildsDir>/<source id>/<name>…,
// never BuildsDir or a workspace itself, .tmp or logs.
func (r *Runner) inWorkspace(p string) bool {
	if r.Layout.BuildsDir == "" {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(r.Layout.BuildsDir), filepath.Clean(p))
	if err != nil || !filepath.IsLocal(rel) {
		return false
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	return len(parts) >= 2 && !strings.HasPrefix(parts[0], ".") && parts[0] != "logs"
}

// workspaceOwner returns the owner of the workspace folder (<BuildsDir>/<source id>/<name>) that holds p, or -1. Call
// it only for a p that inWorkspace accepts.
func (r *Runner) workspaceOwner(p string) int {
	rel, err := filepath.Rel(filepath.Clean(r.Layout.BuildsDir), filepath.Clean(p))
	if err != nil {
		return -1
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) < 2 {
		return -1
	}
	uid, ok := ownerUID(filepath.Join(r.Layout.BuildsDir, parts[0], parts[1]))
	if !ok {
		return -1
	}
	return uid
}

// within reports whether p is dir or below it (dir "" contains nothing).
func within(p, dir string) bool {
	if dir == "" {
		return false
	}
	p, dir = filepath.Clean(p), filepath.Clean(dir)
	return p == dir || strings.HasPrefix(p, dir+string(filepath.Separator))
}

func reopenReadOnly(f *os.File) (*os.File, error) {
	ro, err := os.Open(f.Name())
	if err != nil {
		return nil, fmt.Errorf("apps: reopen the archive: %w", err)
	}
	a, err1 := f.Stat()
	b, err2 := ro.Stat()
	if err1 != nil || err2 != nil || !b.Mode().IsRegular() || !os.SameFile(a, b) {
		ro.Close()
		return nil, errors.New("apps: the archive is not the spooled file")
	}
	return ro, nil
}

// processEnv builds the environment of Ruling 20 from scratch, followed by the app's own variables.
func processEnv(a App, runtimeDir string, dirs InstanceDirs, port int, appEnv []string) []string {
	given := map[string]string{}
	for _, e := range appEnv {
		name, value, _ := strings.Cut(e, "=")
		given[name] = value
	}
	env := []string{
		"PATH=" + runtimeDir + "/bin:/usr/bin:/bin",
		"HOME=" + dirs.Home,
		"TMPDIR=" + dirs.Tmp,
		"PORT=" + strconv.Itoa(port),
		"HOST=127.0.0.1",
		"HOSTNAME=127.0.0.1", // Next.js standalone binds to HOSTNAME
	}
	// Defaults the app may set itself: each name appears once (a direct exec reads the first one through getenv).
	defaults := [][2]string{{"LANG", "C.UTF-8"}, {"TZ", os.Getenv("TZ")}}
	if a.Runtime == RuntimeNode {
		defaults = append(defaults, [2]string{"NODE_ENV", "production"})
	}
	for _, d := range defaults {
		if _, ok := given[d[0]]; !ok && d[1] != "" {
			env = append(env, d[0]+"="+d[1])
		}
	}
	nodeOptions := ""
	if opts := given["NODE_OPTIONS"]; a.Runtime == RuntimeNode && a.Config.MemoryLimitMB > 0 && !strings.Contains(opts, "--max-old-space-size") {
		nodeOptions = strings.TrimSpace(opts + " --max-old-space-size=" + strconv.Itoa(a.Config.MemoryLimitMB*3/4))
	}
	for _, e := range appEnv {
		if nodeOptions != "" && strings.HasPrefix(e, "NODE_OPTIONS=") {
			continue
		}
		env = append(env, e)
	}
	if nodeOptions != "" {
		env = append(env, "NODE_OPTIONS="+nodeOptions)
	}
	return env
}

func limitsOf(c Config) sandbox.Limits {
	return sandbox.Limits{
		NProc:      uint64(c.Limits.Processes),
		NoFile:     uint64(c.Limits.OpenFiles),
		FSizeBytes: uint64(c.Limits.FileSizeMB) << 20,
	}
}

// child is one started launcher. Its pid is also the id of its process group. kill(-pid) is only safe while the
// leader is not reaped: after the reap the number may name another group. On Linux the waiter first waits without
// reaping (waitid WNOWAIT), so groupOpen stays true until it reaps.
type child struct {
	cmd *exec.Cmd
	pid int

	mu           sync.Mutex
	leaderExited bool // the leader has exited (a zombie until it is reaped)
	groupOpen    bool // kill(-pid) still names this group
	stopping     bool // Stop runs: the waiter keeps the leader unreaped until release is closed
	release      chan struct{}

	exited  chan struct{} // closed after the reap; exit and waitErr are set then
	exit    Exit
	waitErr error // of cmd.Wait: exec.ErrWaitDelay when an output copy was cut, or a failed write to out
}

// launch starts the launcher with spec s. stdout and stderr are pipes (Start) or writers (RunMode; waitDelay bounds
// how long Wait waits for their copies after the exit).
func (r *Runner) launch(s sandbox.Spec, stdin *os.File, stdout, stderr io.Writer, waitDelay time.Duration) (*child, error) {
	cmd, start, err := sandbox.Command(context.Background(), r.Self, s)
	if err != nil {
		return nil, err
	}
	if stdin != nil {
		cmd.Stdin = stdin
	}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = waitDelay
	if err := start(); err != nil {
		return nil, err
	}
	c := &child{cmd: cmd, pid: cmd.Process.Pid, groupOpen: true, release: make(chan struct{}), exited: make(chan struct{})}
	go c.wait()
	return c, nil
}

// wait reaps the leader. When the leader ends on its own, the rest of its process group is killed with it (a build's
// background jobs, the app behind a dead shell); during Stop the waiter leaves the group to Stop until release.
// Descendants in their own session or group are out of reach here: the kernel reparents them when the leader exits,
// before waitid returns. Only SweepUID ends them (the caller runs it when no other instance of the app runs).
func (c *child) wait() {
	if waitExited(c.pid) == nil {
		c.mu.Lock()
		c.leaderExited = true
		stopping := c.stopping
		if !stopping {
			_ = syscall.Kill(-c.pid, syscall.SIGKILL)
		}
		c.mu.Unlock()
		if stopping {
			<-c.release
		}
		c.mu.Lock()
		c.groupOpen = false
		c.mu.Unlock()
		c.waitErr = c.cmd.Wait()
	} else { // no waitid (not Linux): the group is open until the reap
		c.waitErr = c.cmd.Wait()
		c.mu.Lock()
		c.leaderExited, c.groupOpen = true, false
		c.mu.Unlock()
	}
	c.exit = exitOf(c.cmd.ProcessState)
	close(c.exited)
}

// signalGroup sends sig to the process group while its id is safe to use.
func (c *child) signalGroup(sig syscall.Signal) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.groupOpen {
		_ = syscall.Kill(-c.pid, sig)
	}
}

func exitOf(ps *os.ProcessState) Exit {
	e := Exit{Code: -1, At: time.Now()}
	if ps == nil {
		return e
	}
	e.Code = ps.ExitCode()
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		if e.Signal = unix.SignalName(ws.Signal()); e.Signal == "" {
			e.Signal = ws.Signal().String()
		}
	}
	return e
}

// stop is Instance.Stop of a Runner instance (uid = the app uid). It first pins the instance's processes (its
// group and every descendant by ppid, also those in their own session): after SIGTERM the parents die and the
// kernel moves their children to PID 1, out of reach of a ppid walk. A zero-downtime deploy stops the old instance
// this way while the new one runs under the same uid, so a uid sweep is not possible there.
func (r *Runner) stop(c *child, uid int, timeout time.Duration) Exit {
	held := r.pinTree(c.pid, uid)
	defer func() {
		for _, p := range held {
			p.close()
		}
	}()
	c.mu.Lock()
	if c.leaderExited && !c.stopping { // ended on its own; wait cleaned up the group
		c.mu.Unlock()
		<-c.exited
		return c.exit
	}
	c.stopping = true
	if c.groupOpen {
		_ = syscall.Kill(-c.pid, syscall.SIGTERM)
	}
	c.mu.Unlock()
	r.signalAll(held, syscall.SIGTERM)

	if !r.waitGone(c, uid, held, timeout) {
		c.signalGroup(syscall.SIGKILL)
		held = append(held, r.pinTree(c.pid, uid)...) // forked during the grace period
		r.signalAll(held, syscall.SIGKILL)
		if !r.waitGone(c, uid, held, 5*time.Second) {
			r.log().Warn("app processes did not end after SIGKILL", "pid", c.pid, "uid", uid)
		}
	}
	close(c.release)
	select {
	case <-c.exited:
		return c.exit
	case <-time.After(10 * time.Second):
		r.log().Warn("app instance did not exit after SIGKILL", "pid", c.pid, "uid", uid)
		return Exit{Code: -1, At: time.Now()}
	}
}

func (r *Runner) signalAll(held []pinned, sig syscall.Signal) {
	for _, p := range held {
		_, _ = p.signal(r.procRoot(), sig)
	}
}

// waitGone waits up to timeout until the leader has exited, no live process of uid is left in its group and every
// held process has exited.
func (r *Runner) waitGone(c *child, uid int, held []pinned, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if !r.groupAlive(c, uid) && !slices.ContainsFunc(held, func(p pinned) bool { return p.alive(r.procRoot()) }) {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (r *Runner) groupAlive(c *child, uid int) bool {
	c.mu.Lock()
	exited := c.leaderExited
	c.mu.Unlock()
	if !exited {
		return true
	}
	procs, err := listProcs(r.procRoot())
	if err != nil {
		return false
	}
	return slices.ContainsFunc(procs, func(p procInfo) bool { return p.pgid == c.pid && p.uid == uid && !p.zombie })
}

// pinTree pins the live processes of uid in the group of leader or below it by ppid (descendants that moved to
// their own group or session), the leader itself excluded (its group is signalled through kill(-pid)).
func (r *Runner) pinTree(leader, uid int) []pinned {
	procs, err := listProcs(r.procRoot())
	if err != nil {
		return nil
	}
	children := map[int][]procInfo{}
	var pids []int
	seen := map[int]bool{leader: true}
	for _, p := range procs {
		children[p.ppid] = append(children[p.ppid], p)
		if p.pgid == leader && p.uid == uid && !p.zombie && !seen[p.pid] {
			pids = append(pids, p.pid)
			seen[p.pid] = true
		}
	}
	queue := []int{leader}
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		for _, ch := range children[pid] {
			if ch.uid != uid || seen[ch.pid] {
				continue
			}
			seen[ch.pid] = true
			queue = append(queue, ch.pid)
			if !ch.zombie {
				pids = append(pids, ch.pid)
			}
		}
	}
	var held []pinned
	for _, pid := range pids {
		if p, ok := pin(r.procRoot(), pid, uid); ok {
			held = append(held, p)
		}
	}
	return held
}

// SweepUID kills every process whose real uid is uid (an app or a site build uid; Ruling 18: also daemonized ones),
// in up to 10 rounds of scanning /proc, and returns how many processes it killed. Zombies are skipped (tini reaps
// them).
func (r *Runner) SweepUID(uid int) (int, error) {
	if (uid <= UIDBase || uid > UIDBase+maxSlot) && (uid < BuildUIDFirst || uid > BuildUIDLast) {
		return 0, fmt.Errorf("apps: uid %d is not an app or build uid", uid)
	}
	killed := map[int]bool{}
	for round := range 10 {
		procs, err := listProcs(r.procRoot())
		if err != nil {
			return len(killed), err
		}
		found := false
		for _, p := range procs {
			if p.uid != uid || p.zombie {
				continue
			}
			found = true
			if ok, err := killProc(r.procRoot(), p.pid, uid, syscall.SIGKILL); ok {
				killed[p.pid] = true
			} else if err != nil {
				r.log().Debug("uid sweep: kill failed", "pid", p.pid, "err", err)
			}
		}
		if !found {
			return len(killed), nil
		}
		time.Sleep(time.Duration(round+1) * 20 * time.Millisecond)
	}
	return len(killed), fmt.Errorf("apps: processes of uid %d are still running after 10 rounds", uid)
}

// SweepUIDExcept kills every process of uid that is neither in the process group of one of the keep leaders nor
// below one of them by ppid (Ruling 18, carry T7-2 b): after a zero-downtime switch stopped the old instance, its
// daemonized leftovers end while the new instance keeps running. It returns how many processes it killed.
func (r *Runner) SweepUIDExcept(uid int, keep []int) (int, error) {
	if uid <= UIDBase || uid > UIDBase+maxSlot {
		return 0, fmt.Errorf("apps: uid %d is not an app uid", uid)
	}
	procs, err := listProcs(r.procRoot())
	if err != nil {
		return 0, err
	}
	kept := map[int]bool{}
	children := map[int][]int{}
	var queue []int
	for _, p := range procs {
		children[p.ppid] = append(children[p.ppid], p.pid)
		if slices.Contains(keep, p.pgid) || slices.Contains(keep, p.pid) {
			kept[p.pid] = true
			queue = append(queue, p.pid)
		}
	}
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		for _, c := range children[pid] {
			if !kept[c] {
				kept[c] = true
				queue = append(queue, c)
			}
		}
	}
	killed := 0
	for _, p := range procs {
		if p.uid != uid || p.zombie || kept[p.pid] {
			continue
		}
		if ok, err := killProc(r.procRoot(), p.pid, uid, syscall.SIGKILL); ok {
			killed++
		} else if err != nil {
			r.log().Debug("uid sweep: kill failed", "pid", p.pid, "err", err)
		}
	}
	return killed, nil
}

// shellQuote quotes s for /bin/sh.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// procInfo is one process of /proc.
type procInfo struct {
	pid, ppid, pgid, uid int
	start                uint64 // start time in clock ticks after boot (stat field 22)
	zombie               bool
}

// syncWriter serializes the writes of the stdout and stderr copies into one writer.
type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// launcherLines is the stderr of a RunMode run: it drops the launcher's own lines (sandbox.StatusPrefix) and keeps
// its error text. In the Go modes every such line is the launcher's; in mode build only those before the status
// line (after it the build command writes to the same stream). A failed exec of the build command writes its error
// line right after the status line: that first line is kept as output and also remembered in execErr.
type launcherLines struct {
	out        io.Writer
	goMode     bool
	buf        []byte
	statusSeen bool
	afterFirst bool // a line after the status line was seen
	errText    string
	execErr    string
}

func (l *launcherLines) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			l.buf = append(l.buf, p...)
			if len(l.buf) > 64<<10 { // no launcher line is that long
				_, _ = l.out.Write(l.buf)
				l.buf = l.buf[:0]
			}
			break
		}
		l.buf = append(l.buf, p[:i+1]...)
		l.line()
		p = p[i+1:]
	}
	return n, nil
}

func (l *launcherLines) line() {
	text := strings.TrimSuffix(string(l.buf), "\n")
	if strings.HasPrefix(text, sandbox.StatusPrefix) && (l.goMode || !l.statusSeen) {
		if msg, ok := strings.CutPrefix(text, sandbox.StatusPrefix+"error: "); ok {
			l.errText = msg
		} else {
			l.statusSeen = true
		}
	} else {
		if l.statusSeen && !l.afterFirst {
			l.afterFirst = true
			l.execErr, _ = strings.CutPrefix(text, sandbox.StatusPrefix+"error: ")
			if l.execErr == text {
				l.execErr = ""
			}
		}
		_, _ = l.out.Write(l.buf)
	}
	l.buf = l.buf[:0]
}

// flush handles a last line without a line break; called after the copies ended.
func (l *launcherLines) flush() {
	if len(l.buf) > 0 {
		l.line()
	}
}
