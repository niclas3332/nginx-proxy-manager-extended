package nginx

import (
	"os"
	"strconv"
	"strings"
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
