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

// killProc sends sig to pid if its real uid is still uid. pidfd_open pins the process, the uid is checked again
// after that, and pidfd_send_signal cannot reach a process that reused the pid. Kernels without pidfd (ENOSYS) use
// kill after the check. It reports whether the signal was sent.
func killProc(procRoot string, pid, uid int, sig syscall.Signal) (bool, error) {
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ENOSYS) {
		if p, ok := readProc(procRoot, pid); !ok || p.uid != uid || p.zombie {
			return false, nil
		}
		return sent(unix.Kill(pid, sig))
	}
	if err != nil {
		return sent(err)
	}
	defer unix.Close(fd)
	if p, ok := readProc(procRoot, pid); !ok || p.uid != uid || p.zombie {
		return false, nil
	}
	return sent(unix.PidfdSendSignal(fd, sig, nil, 0))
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

// readProc reads state, ppid and process group from <root>/<pid>/stat and the real uid from status (both mode 0444).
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
	if len(f) < 3 {
		return procInfo{}, false
	}
	p := procInfo{pid: pid, zombie: f[0] == "Z" || f[0] == "X"}
	if p.ppid, err = strconv.Atoi(f[1]); err != nil {
		return procInfo{}, false
	}
	if p.pgid, err = strconv.Atoi(f[2]); err != nil {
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
