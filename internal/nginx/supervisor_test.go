package nginx

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func TestSupervisorRestartsAndReloads(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs POSIX signals")
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("/bin/sh missing")
	}
	tmp := t.TempDir()
	marker := filepath.Join(tmp, "reloaded")
	child := filepath.Join(tmp, "child")
	ready := filepath.Join(tmp, "ready")
	failed := filepath.Join(tmp, "failed-once")
	bin := filepath.Join(tmp, "fake-nginx")
	// The first HUP fails like nginx does (an [emerg] line on stderr), the next one succeeds: like nginx it starts a new
	// "worker" and ends the old one (a reload counts only when the old generation leaves).
	script := fmt.Sprintf("#!/bin/sh\ntrap 'if [ -e %q ]; then touch %q; sleep 1000 & n=$!; kill $c; c=$n; else touch %q; echo \"nginx: [emerg] bind() to 0.0.0.0:53 failed\" >&2; fi' HUP\ntrap 'exit 0' QUIT\ntouch %q.$$\nsleep 1000 &\nc=$!\necho $c > %q.$$\nwhile true; do sleep 0.1; done\n", failed, marker, failed, ready, child)
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	s := NewSupervisor(bin, filepath.Join(tmp, "run"), func() string { return "/nonexistent/nginx.conf" }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.minBackoff, s.maxBackoff, s.healthyAfter, s.stopTimeout = 10*time.Millisecond, 50*time.Millisecond, time.Minute, 2*time.Second
	s.reloadWatch = time.Second

	if err := s.Reload(); err == nil {
		t.Fatal("Reload before start must fail")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	waitFor(t, "start", 2*time.Second, func() bool { return s.Status().Running })
	pid := s.Status().PID
	waitFor(t, "child pid file", 2*time.Second, func() bool { return childPID(child, pid) > 0 })
	oldChild := childPID(child, pid)
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "leftover child killed", 2*time.Second, func() bool { return syscall.Kill(oldChild, 0) != nil })
	waitFor(t, "restart", 3*time.Second, func() bool {
		st := s.Status()
		return st.Running && st.PID != pid
	})
	if st := s.Status(); st.Restarts != 1 || st.LastExit == "" {
		t.Fatalf("status after restart: %+v", st)
	}

	waitFor(t, "traps installed", 2*time.Second, func() bool { _, err := os.Stat(fmt.Sprintf("%s.%d", ready, s.Status().PID)); return err == nil })
	if err := s.Reload(); err == nil || !strings.Contains(err.Error(), "[emerg] bind()") {
		t.Fatalf("Reload with [emerg] = %v, want error with the line", err)
	}
	if st := s.Status(); !strings.Contains(st.LastReloadError, "[emerg]") {
		t.Fatalf("LastReloadError = %q", st.LastReloadError)
	}
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "reload marker", 2*time.Second, func() bool { _, err := os.Stat(marker); return err == nil })
	if st := s.Status(); st.LastReload.IsZero() || st.LastReloadError != "" {
		t.Fatalf("after successful reload: %+v", st)
	}

	pid = s.Status().PID
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return within 2s")
	}
	if err := syscall.Kill(pid, 0); err == nil {
		t.Fatal("process still alive after Run returned")
	}
	if s.Status().Running {
		t.Fatal("status still running")
	}
}

func childPID(base string, pid int) int {
	b, err := os.ReadFile(fmt.Sprintf("%s.%d", base, pid))
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// A Reload while nginx starts (here: while the config path is read) is sent once nginx wrote its pid file, never
// before its signal handlers are set (a SIGHUP then would end nginx).
func TestSupervisorPendingReload(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs POSIX signals")
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("/bin/sh missing")
	}
	tmp := t.TempDir()
	run, marker, bin := filepath.Join(tmp, "run"), filepath.Join(tmp, "reloaded"), filepath.Join(tmp, "fake-nginx")
	// like nginx: the config is read and the handlers are set before the pid file is written
	script := fmt.Sprintf("#!/bin/sh\nsleep 0.3\ntrap 'touch %q' HUP\ntrap 'exit 0' QUIT\necho $$ > %q\nwhile true; do sleep 0.05; done\n",
		marker, filepath.Join(run, "nginx.pid"))
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	var s *Supervisor
	first := true
	s = NewSupervisor(bin, run, func() string {
		if first { // a config activated while nginx starts
			first = false
			if err := s.Reload(); err != ErrNotRunning {
				t.Errorf("Reload while starting = %v", err)
			}
		}
		return "/nonexistent/nginx.conf"
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.minBackoff, s.maxBackoff, s.healthyAfter, s.stopTimeout = 10*time.Millisecond, 50*time.Millisecond, time.Minute, 2*time.Second
	s.reloadWatch = 50 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	waitFor(t, "reload after start", 5*time.Second, func() bool { _, err := os.Stat(marker); return err == nil })
	if st := s.Status(); st.Restarts != 0 || !st.Running {
		t.Errorf("status %+v: the pending reload ended nginx", st)
	}
	cancel()
	<-done
}
