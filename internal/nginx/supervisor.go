package nginx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginxuser"
)

// Status is a snapshot of the supervised nginx process.
type Status struct {
	Running    bool
	PID        int
	StartedAt  time.Time
	LastReload time.Time
	Restarts   int
	LastExit   string
	// LastReloadError is the [emerg] line of the last failed reload; cleared by the next successful reload.
	LastReloadError string
}

// Supervisor runs nginx in the foreground and restarts it when it exits.
type Supervisor struct {
	bin, runDir string
	conf        func() string
	log         *slog.Logger

	// timing, shortened by tests. reloadWatch is the fixed wait of a reload where the worker generation cannot be
	// read (no /proc); reloadTimeout bounds the wait for a new worker generation; reloadSettle is the time a new
	// generation waits for an [emerg] line that is still in the stderr pipe.
	minBackoff, maxBackoff, healthyAfter, stopTimeout, reloadWatch, readyTimeout time.Duration
	reloadTimeout, reloadSettle                                                  time.Duration

	reloadMu sync.Mutex // one Reload at a time
	mu       sync.Mutex
	active   bool
	starting bool // nginx is being started: proc is not set yet
	// pendingReload is a Reload that came while starting: the new nginx may have read the old config, so it gets
	// a reload once it is ready (reloadWhenReady).
	pendingReload bool
	proc          *os.Process
	ready         bool // proc set its signal handlers (pid file written or workers started); SIGHUP is safe
	status        Status
	emerg         chan string // receives [emerg] lines of nginx while a reload is watched; nil otherwise
}

func NewSupervisor(bin, runDir string, conf func() string, log *slog.Logger) *Supervisor {
	return &Supervisor{
		bin: bin, runDir: runDir, conf: conf, log: log.With("component", "nginx"),
		minBackoff: time.Second, maxBackoff: 30 * time.Second, healthyAfter: 60 * time.Second, stopTimeout: 10 * time.Second,
		reloadWatch: 2 * time.Second, readyTimeout: 60 * time.Second, reloadTimeout: 15 * time.Second,
		reloadSettle: 100 * time.Millisecond,
	}
}

// Status returns a copy of the current state.
func (s *Supervisor) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// ErrNotRunning is returned by Reload when nginx is not running.
var ErrNotRunning = errors.New("nginx is not running")

// Reload sends SIGHUP to the running nginx and waits for the result.
//
// A Reload while nginx starts is not sent before nginx is ready (it wrote its pid file or started its workers):
// before that nginx has no SIGHUP handler and the signal would end it. A Reload before the process exists is
// pending (ErrNotRunning) and sent by reloadWhenReady; a Reload after that waits here until nginx is ready.
//
// On Linux the master's children are read before and after the signal: a child that was not there before is the new
// worker generation, and every child of before is gone or shutting down (a worker that crashed and was respawned
// leaves the other old workers running, so it does not count), so the reload succeeded (after reloadSettle for an
// [emerg] line still in the pipe). An [emerg]
// line means nginx kept the old config (for example a port it cannot bind); no new generation within reloadTimeout
// means the same. Where the children cannot be read, Reload watches stderr for the fixed reloadWatch.
func (s *Supervisor) Reload() error {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	proc, err := s.waitReady()
	if err != nil {
		return err
	}
	before, generations := childPIDs(proc.Pid)

	s.mu.Lock()
	if s.proc != proc {
		s.mu.Unlock()
		return ErrNotRunning
	}
	ch := make(chan string, 1)
	s.emerg = ch
	if err := proc.Signal(syscall.SIGHUP); err != nil {
		s.emerg = nil
		s.mu.Unlock()
		return fmt.Errorf("reload nginx: %w", err)
	}
	s.mu.Unlock()

	line, timedOut := s.watchReload(proc.Pid, before, generations, ch)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.emerg = nil
	switch {
	case line != "":
		s.status.LastReloadError = line
		return fmt.Errorf("nginx rejected the reload: %s", line)
	case timedOut:
		s.status.LastReloadError = fmt.Sprintf("nginx did not start new workers within %s", s.reloadTimeout)
		return errors.New("nginx rejected the reload: " + s.status.LastReloadError)
	}
	s.status.LastReload, s.status.LastReloadError = time.Now(), ""
	return nil
}

// waitReady returns the running process once it is ready for a SIGHUP. ErrNotRunning when nginx is not running or
// stops while Reload waits; a Reload while the process is being started is marked pending.
func (s *Supervisor) waitReady() (*os.Process, error) {
	deadline := time.Now().Add(s.readyTimeout)
	for {
		s.mu.Lock()
		proc, ready := s.proc, s.ready
		if proc == nil && s.starting {
			s.pendingReload = true
		}
		s.mu.Unlock()
		if proc == nil {
			return nil, ErrNotRunning
		}
		if ready || s.isReady(proc.Pid) {
			s.mu.Lock()
			if s.proc == proc {
				s.ready = true
			}
			s.mu.Unlock()
			return proc, nil
		}
		if time.Now().After(deadline) {
			return nil, errors.New("reload nginx: nginx did not get ready in time")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// isReady reports whether nginx set its signal handlers: it writes its pid file (nginx.conf: pid PIDFile(<RunDir>))
// and forks its workers only after that. Where the children cannot be read (no /proc, development only) a started
// process counts as ready, as before.
func (s *Supervisor) isReady(pid int) bool {
	if b, err := os.ReadFile(PIDFile(s.runDir)); err == nil && strings.TrimSpace(string(b)) == strconv.Itoa(pid) {
		return true
	}
	children, ok := childPIDs(pid)
	return !ok || len(children) > 0
}

// watchReload waits for the outcome of a SIGHUP: an [emerg] line, a new worker generation, or the timeout.
func (s *Supervisor) watchReload(pid int, before map[int]bool, generations bool, ch <-chan string) (line string, timedOut bool) {
	if !generations {
		select {
		case line = <-ch:
		case <-time.After(s.reloadWatch):
		}
		return line, false
	}
	timeout := time.NewTimer(s.reloadTimeout)
	defer timeout.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case line = <-ch:
			return line, false
		case <-timeout.C:
			return "", true
		case <-tick.C:
		}
		after, ok := childPIDs(pid)
		if !ok || !newGeneration(before, after) {
			continue
		}
		// a new generation: give an [emerg] line still in the pipe a moment
		select {
		case line = <-ch:
		case <-time.After(s.reloadSettle):
		}
		return line, false
	}
}

// newGeneration reports whether after holds a child that before did not and every child of before is gone or
// shutting down: nginx started new workers and told the old ones to leave. A child whose state cannot be read counts
// as shutting down (the old check: a new child alone).
func newGeneration(before, after map[int]bool) bool {
	added := false
	for c := range after {
		if !before[c] {
			added = true
			break
		}
	}
	if !added {
		return false
	}
	for c := range before {
		if !after[c] {
			continue
		}
		if done, known := shuttingDown(c); known && !done {
			return false
		}
	}
	return true
}

// watchLine passes an [emerg] line of nginx to a running Reload.
func (s *Supervisor) watchLine(line string) {
	if !strings.Contains(line, "[emerg]") {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.emerg != nil {
		select {
		case s.emerg <- line:
		default: // the first line is enough
		}
	}
}

// Run starts nginx and restarts it with backoff until ctx is done. It returns after the process stopped.
func (s *Supervisor) Run(ctx context.Context) error {
	s.mu.Lock()
	if s.active {
		s.mu.Unlock()
		return errors.New("supervisor is already running")
	}
	s.active = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.active = false
		s.mu.Unlock()
	}()

	backoff := s.minBackoff
	for {
		started := time.Now()
		err := s.runOnce(ctx)
		if ctx.Err() != nil {
			return nil
		}
		s.mu.Lock()
		s.status.Restarts++
		s.status.LastExit = "exited normally"
		if err != nil {
			s.status.LastExit = err.Error()
		}
		s.mu.Unlock()
		if time.Since(started) >= s.healthyAfter {
			backoff = s.minBackoff
		}
		s.log.Error("nginx exited, restarting", "error", err, "backoff", backoff)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, s.maxBackoff)
	}
}

// runOnce starts nginx and waits until it exits or ctx is done (then it stops the process).
func (s *Supervisor) runOnce(ctx context.Context) error {
	if err := ensureRuntimeDir(s.runDir); err != nil {
		return err
	}
	// starting is set before the config path is read: a Reload from then on is pending and sent once nginx runs.
	s.mu.Lock()
	s.starting, s.pendingReload = true, false
	s.mu.Unlock()
	cmd := exec.Command(s.bin, "-e", "stderr", "-p", s.runDir+"/", "-c", s.conf(), "-g", "daemon off;")
	cmd.Env = minimalEnv()
	cmd.SysProcAttr = procAttr(true)
	cmd.Stdout = &lineLogger{log: s.log}
	bindHint := false
	cmd.Stderr = &lineLogger{log: s.log, onLine: func(line string) {
		s.watchLine(line)
		// The nginx user has no capabilities: a port below 1024 needs net.ipv4.ip_unprivileged_port_start (Docker
		// sets it to 0 for containers).
		if !bindHint && nginxuser.Enabled() && strings.Contains(line, "bind()") && strings.Contains(line, "(13: Permission denied)") {
			bindHint = true
			s.log.Error(fmt.Sprintf("nginx runs as uid %d without capabilities and may not bind this port: use NPME_HTTP_PORT and "+
				"NPME_HTTPS_PORT of 1024 or more, or set the sysctl net.ipv4.ip_unprivileged_port_start=0 (Docker sets it by default)",
				nginxuser.UID))
		}
	}}
	cmd.WaitDelay = 200 * time.Millisecond
	if err := cmd.Start(); err != nil {
		s.mu.Lock()
		s.starting, s.pendingReload = false, false
		s.mu.Unlock()
		return err
	}
	s.mu.Lock()
	s.proc, s.ready = cmd.Process, false
	s.status.Running, s.status.PID, s.status.StartedAt = true, cmd.Process.Pid, time.Now()
	pending := s.pendingReload
	s.starting, s.pendingReload = false, false
	s.mu.Unlock()
	s.log.Info("nginx started", "pid", cmd.Process.Pid)
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	if pending {
		go s.reloadWhenReady(cmd.Process.Pid, stopWatch)
	}

	done := make(chan error, 1)
	groupKilled := false // written before done is sent, read after it is received
	go func() {
		if waitExited(cmd.Process.Pid) {
			// The master has exited but is not reaped: its pid, and so the process group id, cannot be reused yet.
			// Clear workers that survived it (crash, OOM kill, stop timeout). ESRCH means none are left.
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			groupKilled = true
		}
		done <- cmd.Wait()
	}()

	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		_ = cmd.Process.Signal(syscall.SIGQUIT)
		select {
		case err = <-done:
		case <-time.After(s.stopTimeout):
			_ = cmd.Process.Kill()
			err = <-done
		}
	}
	if !groupKilled { // no wait without reaping on this system (development only): the old best effort
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	for _, w := range []any{cmd.Stdout, cmd.Stderr} {
		w.(*lineLogger).flush()
	}
	s.mu.Lock()
	s.proc, s.ready = nil, false
	s.status.Running, s.status.PID = false, 0
	s.mu.Unlock()
	return err
}

// reloadWhenReady sends the Reload that came while nginx started (it may have read the old config) once nginx
// wrote its pid file (nginx.conf: pid PIDFile(<RunDir>)). nginx sets its signal handlers before it writes the
// file; a SIGHUP before that would end nginx. It gives up when nginx exits or the file does not appear in time.
func (s *Supervisor) reloadWhenReady(pid int, stop <-chan struct{}) {
	want := strconv.Itoa(pid)
	deadline := time.NewTimer(s.readyTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		if b, err := os.ReadFile(PIDFile(s.runDir)); err == nil && strings.TrimSpace(string(b)) == want {
			break
		}
		select {
		case <-stop:
			return
		case <-deadline.C:
			s.log.Warn("nginx did not write its pid file in time; a config activated while it started is loaded with the next change")
			return
		case <-tick.C:
		}
	}
	if err := s.Reload(); err != nil && !errors.Is(err, ErrNotRunning) {
		s.log.Warn("reload nginx after start", "error", err)
	}
}

// lineLogger logs every complete line written to it at INFO and passes it to onLine (if set).
type lineLogger struct {
	log    *slog.Logger
	onLine func(string)
	buf    []byte
}

func (l *lineLogger) Write(p []byte) (int, error) {
	l.buf = append(l.buf, p...)
	for {
		i := bytes.IndexByte(l.buf, '\n')
		if i < 0 {
			break
		}
		l.emit(l.buf[:i])
		l.buf = l.buf[i+1:]
	}
	if len(l.buf) > 64<<10 { // no newline in a long run: don't grow without bound
		l.emit(l.buf)
		l.buf = nil
	}
	return len(p), nil
}

func (l *lineLogger) flush() {
	if len(l.buf) > 0 {
		l.emit(l.buf)
		l.buf = nil
	}
}

func (l *lineLogger) emit(b []byte) {
	if line := string(bytes.TrimRight(b, "\r")); line != "" {
		l.log.Info(line)
		if l.onLine != nil {
			l.onLine(line)
		}
	}
}
