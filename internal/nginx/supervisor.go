package nginx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// Status is a snapshot of the supervised nginx process.
type Status struct {
	Running    bool
	PID        int
	StartedAt  time.Time
	LastReload time.Time
	Restarts   int
	LastExit   string
}

// Supervisor runs nginx in the foreground and restarts it when it exits.
type Supervisor struct {
	bin, runDir string
	conf        func() string
	log         *slog.Logger

	// timing, shortened by tests
	minBackoff, maxBackoff, healthyAfter, stopTimeout time.Duration

	mu     sync.Mutex
	active bool
	proc   *os.Process
	status Status
}

func NewSupervisor(bin, runDir string, conf func() string, log *slog.Logger) *Supervisor {
	return &Supervisor{
		bin: bin, runDir: runDir, conf: conf, log: log.With("component", "nginx"),
		minBackoff: time.Second, maxBackoff: 30 * time.Second, healthyAfter: 60 * time.Second, stopTimeout: 10 * time.Second,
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

// Reload sends SIGHUP to the running nginx.
func (s *Supervisor) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.proc == nil {
		return ErrNotRunning
	}
	if err := s.proc.Signal(syscall.SIGHUP); err != nil {
		return fmt.Errorf("reload nginx: %w", err)
	}
	s.status.LastReload = time.Now()
	return nil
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
	cmd := exec.Command(s.bin, "-e", "stderr", "-p", s.runDir+"/", "-c", s.conf(), "-g", "daemon off;")
	cmd.Env = minimalEnv()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout = &lineLogger{log: s.log}
	cmd.Stderr = &lineLogger{log: s.log}
	cmd.WaitDelay = 200 * time.Millisecond
	if err := cmd.Start(); err != nil {
		return err
	}
	s.mu.Lock()
	s.proc = cmd.Process
	s.status.Running, s.status.PID, s.status.StartedAt = true, cmd.Process.Pid, time.Now()
	s.mu.Unlock()
	s.log.Info("nginx started", "pid", cmd.Process.Pid)

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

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
	// Clear workers that survived the master (crash, OOM kill, stop timeout). ESRCH means none are left.
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	for _, w := range []any{cmd.Stdout, cmd.Stderr} {
		w.(*lineLogger).flush()
	}
	s.mu.Lock()
	s.proc = nil
	s.status.Running, s.status.PID = false, 0
	s.mu.Unlock()
	return err
}

// lineLogger logs every complete line written to it at INFO.
type lineLogger struct {
	log *slog.Logger
	buf []byte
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
	}
}
