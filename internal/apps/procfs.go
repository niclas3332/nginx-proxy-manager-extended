package apps

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// clockTicks is USER_HZ, the unit of utime and stime in /proc/<pid>/stat (100 on every Linux architecture npme runs on).
const clockTicks = 100

// maxScanProcs bounds one /proc scan: entries beyond it are not read (RLIMIT_NPROC keeps every app far below it).
const maxScanProcs = 100_000

// ProcSample is the resource use of one app uid at one scan: the sum of VmRSS (bytes) and utime+stime (clock ticks)
// of its live processes, and their number.
type ProcSample struct {
	UID       int
	RSS       int64
	CPUTicks  uint64
	Processes int
}

// scanProc reads every process of root (/proc) once and sums the processes of app uids (UIDBase+1 to
// UIDBase+maxSlot) by real uid (Ruling 18: daemonized processes count too). It reads <pid>/status of every process
// and <pid>/stat only of app processes; zombies and processes that end during the scan are skipped. Other uids
// (npme, nginx) are not in the result.
func scanProc(root string) (map[int]ProcSample, error) {
	f, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	names, err := f.Readdirnames(maxScanProcs)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	out := map[int]ProcSample{}
	for _, name := range names {
		if name == "" || name[0] < '1' || name[0] > '9' {
			continue
		}
		dir := filepath.Join(root, name)
		uid, rss, ok := readStatus(filepath.Join(dir, "status"))
		if !ok || uid <= UIDBase || uid > UIDBase+maxSlot {
			continue
		}
		ticks, zombie, ok := readCPU(filepath.Join(dir, "stat"))
		if !ok || zombie {
			continue
		}
		s := out[uid]
		s.UID = uid
		s.RSS += rss
		s.CPUTicks += ticks
		s.Processes++
		out[uid] = s
	}
	return out, nil
}

// readStatus returns the real uid and VmRSS in bytes from a /proc/<pid>/status file (kernel threads and zombies
// have no VmRSS: 0).
func readStatus(path string) (uid int, rss int64, ok bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, false
	}
	uid = -1
	for line := range strings.Lines(string(b)) {
		if v, found := strings.CutPrefix(line, "Uid:"); found {
			fields := strings.Fields(v)
			if len(fields) == 0 {
				return 0, 0, false
			}
			if uid, err = strconv.Atoi(fields[0]); err != nil {
				return 0, 0, false
			}
		} else if v, found := strings.CutPrefix(line, "VmRSS:"); found {
			fields := strings.Fields(v) // "102400 kB"
			if len(fields) > 0 {
				if kb, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
					rss = kb << 10
				}
			}
		}
	}
	return uid, rss, uid >= 0
}

// readCPU returns utime+stime (clock ticks) and whether the process is a zombie from a /proc/<pid>/stat file.
func readCPU(path string) (ticks uint64, zombie, ok bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false, false
	}
	// "pid (comm) state ppid …": comm may contain spaces and parentheses, so cut at the last ')'.
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, false, false
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 13 { // f[0] is field 3 (state), f[11] field 14 (utime), f[12] field 15 (stime)
		return 0, false, false
	}
	utime, err1 := strconv.ParseUint(f[11], 10, 64)
	stime, err2 := strconv.ParseUint(f[12], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, false, false
	}
	return utime + stime, f[0] == "Z" || f[0] == "X", true
}
