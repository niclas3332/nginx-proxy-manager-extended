package apps

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// waitExited blocks until process pid has exited without reaping it (waitid WNOWAIT): its pid, and with it the
// process group id, stays taken until cmd.Wait reaps it.
func waitExited(pid int) error {
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// pinned is a process held for signals: through a pidfd (pidfd_open pins exactly this process, so a reused pid is
// never hit), or, on kernels without pidfd (ENOSYS, before 5.3), through its pid plus its start time from
// /proc/<pid>/stat, checked again before every signal.
type pinned struct {
	pid, fd, uid int
	start        uint64
}

// pin holds pid if it is a live process of uid (checked after the pidfd is open).
func pin(procRoot string, pid, uid int) (pinned, bool) {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil && !errors.Is(err, unix.ENOSYS) {
		return pinned{}, false
	}
	if err != nil {
		fd = -1
	}
	p, ok := readProc(procRoot, pid)
	if !ok || p.uid != uid || p.zombie {
		if fd >= 0 {
			unix.Close(fd)
		}
		return pinned{}, false
	}
	return pinned{pid: pid, fd: fd, uid: uid, start: p.start}, true
}

// same reports whether pid still names the pinned process (fallback without pidfd).
func (p pinned) same(procRoot string) bool {
	q, ok := readProc(procRoot, p.pid)
	return ok && q.uid == p.uid && q.start == p.start && !q.zombie
}

// signal sends sig to the pinned process; a process that is gone is no error.
func (p pinned) signal(procRoot string, sig syscall.Signal) (bool, error) {
	if p.fd >= 0 {
		return sent(unix.PidfdSendSignal(p.fd, sig, nil, 0))
	}
	if !p.same(procRoot) {
		return false, nil
	}
	return sent(unix.Kill(p.pid, sig))
}

// alive reports whether the pinned process has not exited yet (a pidfd turns readable at the exit).
func (p pinned) alive(procRoot string) bool {
	if p.fd < 0 {
		return p.same(procRoot)
	}
	fds := []unix.PollFd{{Fd: int32(p.fd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	return err == nil && n == 0
}

func (p pinned) close() {
	if p.fd >= 0 {
		unix.Close(p.fd)
	}
}

// killProc sends sig to pid if it is still a live process of uid (pinned first, so a reused pid is never hit).
func killProc(procRoot string, pid, uid int, sig syscall.Signal) (bool, error) {
	p, ok := pin(procRoot, pid, uid)
	if !ok {
		return false, nil
	}
	defer p.close()
	return p.signal(procRoot, sig)
}

// sent maps a signal result: a process that is gone (ESRCH) is no error.
func sent(err error) (bool, error) {
	if errors.Is(err, unix.ESRCH) {
		return false, nil
	}
	return err == nil, err
}

// listProcs reads every process of root (/proc). Processes that end while it reads are skipped.
func listProcs(root string) ([]procInfo, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	procs := make([]procInfo, 0, len(entries))
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if p, ok := readProc(root, pid); ok {
			procs = append(procs, p)
		}
	}
	return procs, nil
}

// readProc reads state, ppid, process group and start time from <root>/<pid>/stat and the real uid from status (both mode 0444).
func readProc(root string, pid int) (procInfo, bool) {
	dir := filepath.Join(root, strconv.Itoa(pid))
	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return procInfo{}, false
	}
	// "pid (comm) state ppid pgrp …": comm may contain spaces and parentheses, so cut at the last ')'.
	i := strings.LastIndexByte(string(stat), ')')
	if i < 0 {
		return procInfo{}, false
	}
	f := strings.Fields(string(stat[i+1:]))
	if len(f) < 20 { // f[0] is field 3 (state), f[19] field 22 (start time)
		return procInfo{}, false
	}
	p := procInfo{pid: pid, zombie: f[0] == "Z" || f[0] == "X"}
	if p.ppid, err = strconv.Atoi(f[1]); err != nil {
		return procInfo{}, false
	}
	if p.pgid, err = strconv.Atoi(f[2]); err != nil {
		return procInfo{}, false
	}
	if p.start, err = strconv.ParseUint(f[19], 10, 64); err != nil {
		return procInfo{}, false
	}
	status, err := os.ReadFile(filepath.Join(dir, "status"))
	if err != nil {
		return procInfo{}, false
	}
	for line := range strings.Lines(string(status)) {
		if v, ok := strings.CutPrefix(line, "Uid:"); ok {
			if fields := strings.Fields(v); len(fields) > 0 {
				if p.uid, err = strconv.Atoi(fields[0]); err == nil {
					return p, true
				}
			}
			break
		}
	}
	return procInfo{}, false
}
