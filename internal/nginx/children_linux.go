package nginx

import (
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// childPIDs returns the pids of the children of pid. It reads /proc/<pid>/task/*/children and, on a kernel without
// that file, the parent field of every /proc/<n>/stat. ok is false when neither can be read.
func childPIDs(pid int) (map[int]bool, bool) {
	base := "/proc/" + strconv.Itoa(pid) + "/task"
	if tasks, err := os.ReadDir(base); err == nil {
		out, read := map[int]bool{}, false
		for _, t := range tasks {
			b, err := os.ReadFile(base + "/" + t.Name() + "/children")
			if err != nil {
				continue
			}
			read = true
			for _, f := range strings.Fields(string(b)) {
				if n, err := strconv.Atoi(f); err == nil {
					out[n] = true
				}
			}
		}
		if read {
			return out, true
		}
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, false
	}
	out := map[int]bool{}
	for _, e := range entries {
		n, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// "<pid> (<comm>) <state> <ppid> ...": comm may hold spaces and parentheses
		i := strings.LastIndexByte(string(b), ')')
		if i < 0 {
			continue
		}
		f := strings.Fields(string(b[i+1:]))
		if len(f) >= 2 && f[1] == strconv.Itoa(pid) {
			out[n] = true
		}
	}
	return out, true
}

// shuttingDown reports whether the child pid of nginx's master left the old worker generation: it is gone, or it set
// the title "worker process is shutting down" (nginx sets it on the graceful shutdown signal of a reload; an old cache
// manager or loader just exits). known is false when /proc/<pid>/cmdline cannot be read for another reason.
func shuttingDown(pid int) (done, known bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	switch {
	case errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH):
		return true, true
	case err != nil:
		return false, false
	case len(b) == 0: // a zombie: exited, not reaped yet
		return true, true
	}
	return strings.Contains(string(b), "shutting down"), true
}

// countWorkers returns the number of worker processes among the children of the nginx master pid (the cache manager
// and loader are not counted, nor a worker that is shutting down); -1 when the children cannot be read.
func countWorkers(pid int) int64 {
	kids, ok := childPIDs(pid)
	if !ok {
		return -1
	}
	var n int64
	for c := range kids {
		b, err := os.ReadFile("/proc/" + strconv.Itoa(c) + "/cmdline")
		if err != nil {
			continue
		}
		if t := strings.ReplaceAll(string(b), "\x00", " "); strings.Contains(t, "worker process") && !strings.Contains(t, "shutting down") {
			n++
		}
	}
	return n
}
