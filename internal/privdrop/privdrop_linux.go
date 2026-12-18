package privdrop

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

var (
	dropMu sync.Mutex
	// capset arguments: AllThreadsSyscall gets their addresses as uintptr, so they live in package variables, which
	// never move (a stack copy during the call would leave the kernel a stale address).
	capHdr  unix.CapUserHeader
	capData [2]unix.CapUserData
)

func claimDataDir(dataDir string, uid, gid int) (bool, error) {
	if os.Geteuid() != 0 {
		return false, ErrNotRoot
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return false, fmt.Errorf("data directory: %w", err)
	}
	rootOwned := func(fi os.FileInfo) bool {
		st, ok := fi.Sys().(*syscall.Stat_t)
		return ok && (st.Uid == 0 || st.Gid == 0)
	}
	fi, err := os.Stat(dataDir)
	if err != nil {
		return false, fmt.Errorf("data directory: %w", err)
	}
	if !rootOwned(fi) {
		return false, nil
	}
	ents, err := os.ReadDir(dataDir)
	if err != nil {
		return false, fmt.Errorf("data directory: %w", err)
	}
	for _, e := range ents {
		p := filepath.Join(dataDir, e.Name())
		li, err := os.Lstat(p)
		if err != nil {
			return false, fmt.Errorf("data directory: %w", err)
		}
		if rootOwned(li) {
			if err := os.Lchown(p, uid, gid); err != nil {
				return false, fmt.Errorf("give %s to %d:%d (needs --cap-add CHOWN): %w", p, uid, gid, err)
			}
		}
	}
	if err := os.Chown(dataDir, uid, gid); err != nil {
		return false, fmt.Errorf("give the data directory %s to %d:%d (needs --cap-add CHOWN): %w", dataDir, uid, gid, err)
	}
	return true, nil
}

func toDataOwner(dataDir string, keep []Cap, groups []int) (Result, error) {
	dropMu.Lock()
	defer dropMu.Unlock()
	if os.Geteuid() != 0 {
		return Result{}, ErrNotRoot
	}
	fi, err := os.Stat(dataDir)
	if err != nil {
		return Result{}, fmt.Errorf("data directory: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return Result{}, fmt.Errorf("data directory %s: no owner information", dataDir)
	}
	if st.Uid == 0 || st.Gid == 0 {
		return Result{}, ErrDataOwnedByRoot
	}
	eff, err := capsOf("/proc/self/status", "CapEff")
	if err != nil {
		return Result{}, err
	}
	if !HasCaps(eff, CapSetUID, CapSetGID) {
		return Result{}, ErrNoSetUID
	}
	prm, err := capsOf("/proc/self/status", "CapPrm")
	if err != nil {
		return Result{}, err
	}
	var kept []Cap
	var mask [2]uint32
	for _, c := range keep {
		if HasCaps(prm, c) && !slices.Contains(kept, c) {
			kept = append(kept, c)
			mask[c/32] |= 1 << (c % 32)
		}
	}
	uid, gid := int(st.Uid), int(st.Gid)

	// KEEPCAPS is a per-thread flag: without it the uid change clears the permitted set of the thread.
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_KEEPCAPS, 1, 0); e != 0 {
		return Result{}, fmt.Errorf("set keepcaps: %w", e)
	}
	// Go applies these three to all threads.
	if err := syscall.Setgroups(groups); err != nil {
		return Result{}, fmt.Errorf("set supplementary groups: %w", err)
	}
	if err := syscall.Setresgid(gid, gid, gid); err != nil {
		return Result{}, fmt.Errorf("switch to gid %d: %w", gid, err)
	}
	if err := syscall.Setresuid(uid, uid, uid); err != nil {
		return Result{}, fmt.Errorf("switch to uid %d: %w", uid, err)
	}
	// The uid change cleared the effective set; set permitted and effective to the kept capabilities on every thread.
	capHdr = unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	for i := range capData {
		capData[i] = unix.CapUserData{Effective: mask[i], Permitted: mask[i]}
	}
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_CAPSET,
		uintptr(unsafe.Pointer(&capHdr)), uintptr(unsafe.Pointer(&capData[0])), 0); e != 0 {
		return Result{}, fmt.Errorf("set capabilities: %w", e)
	}
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_KEEPCAPS, 0, 0); e != 0 {
		return Result{}, fmt.Errorf("clear keepcaps: %w", e)
	}
	// The uid change reset dumpable to fs.suid_dumpable (2 on some hosts): no core dumps, no ptrace by the new uid.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return Result{}, fmt.Errorf("set dumpable: %w", err)
	}
	return Result{UID: uid, GID: gid, Caps: kept}, nil
}

func effectiveCaps() (uint64, error) {
	return capsOf("/proc/self/status", "CapEff")
}

// capsOf returns the capability set field ("CapEff", "CapPrm", …) of a /proc status file.
func capsOf(path, field string) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), field+":"); ok {
			caps, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			if err != nil {
				return 0, fmt.Errorf("%s in %s: %w", field, path, err)
			}
			return caps, nil
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("no %s in %s", field, path)
}
