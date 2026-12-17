package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/landlock-lsm/go-landlock/landlock"
	llsyscall "github.com/landlock-lsm/go-landlock/landlock/syscall"
	"golang.org/x/sys/unix"
)

// ExecMain is "npme sandbox-exec": reads the Spec from fd 3, applies Ruling 6 in order and execs (run/build) or
// runs the Go mode (extract/clean/du/pack). It returns an exit code only on failure: 70 = spec/credential check,
// 71 = rlimit/oom/nice, 72 = landlock, 73 = seccomp, 74 = exec, 75 = mode error, 76 = mode out of disk space.
func ExecMain(args []string) int {
	// Never unlocked: nice is set per thread and the exec runs on this thread.
	runtime.LockOSThread()
	if len(args) != 0 {
		return fail(ExitSpec, errors.New("sandbox-exec takes no arguments"))
	}
	s, err := readSpec(os.NewFile(3, "spec"))
	if err != nil {
		return fail(ExitSpec, err)
	}
	if err := checkCredentials(s); err != nil {
		return fail(ExitSpec, err)
	}
	for _, f := range s.Files {
		if err := writeFile(f); err != nil {
			return fail(ExitSpec, err)
		}
	}
	if err := applyLimits(s); err != nil {
		return fail(ExitLimits, err)
	}
	ioprio := ""
	if s.IOPrio {
		ioprio = " ioprio=on"
		if err := setIOPrio(); err != nil {
			ioprio = " ioprio=off"
		}
	}
	if s.Dir != "" {
		if err := os.Chdir(s.Dir); err != nil {
			return fail(ExitSpec, err)
		}
	}
	abi, enforced, err := applyLandlock(s)
	if err != nil {
		return fail(ExitLandlock, err)
	}
	// Descriptors npme leaked without close-on-exec must not reach the app (seccomp does not deny these calls).
	if err := closeOnExec(); err != nil {
		return fail(ExitExec, err)
	}
	if err := installSeccomp(); err != nil {
		return fail(ExitSeccomp, err)
	}
	// Everything above is in force; a failed step has ended the launcher already.
	onOff := map[bool]string{true: "on", false: "off"}
	fmt.Fprintf(os.Stderr, "%slandlock=%d fs=%s net=%s scope=%s seccomp=on%s\n", StatusPrefix, abi,
		onOff[enforced], onOff[enforced && abi >= 4], onOff[enforced && abi >= 6], ioprio)

	if s.Mode == ModeRun || s.Mode == ModeBuild {
		err := syscall.Exec(s.Argv[0], s.Argv, s.Env)
		return fail(ExitExec, fmt.Errorf("exec %s: %w", s.Argv[0], err))
	}
	if err := RunGoMode(context.Background(), s, os.Stdin, os.Stdout, os.Stderr); err != nil {
		return fail(ModeExitCode(err), err)
	}
	return 0
}

// fail writes the error line and returns code.
func fail(code int, err error) int {
	msg := strings.ReplaceAll(err.Error(), "\n", " ")
	fmt.Fprintf(os.Stderr, "%serror: %s\n", StatusPrefix, msg)
	return code
}

func readSpec(f *os.File) (Spec, error) {
	if f == nil {
		return Spec{}, errors.New("no spec on fd 3")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSpecBytes+1))
	if err != nil {
		return Spec{}, fmt.Errorf("read the spec: %w", err)
	}
	if len(data) > maxSpecBytes {
		return Spec{}, errors.New("the spec is larger than 1 MiB")
	}
	var s Spec
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Spec{}, fmt.Errorf("decode the spec: %w", err)
	}
	return s, s.Validate()
}

// checkCredentials makes sure the launcher runs as the spec's uid and gid without groups, capabilities or a way to
// gain privileges through exec.
func checkCredentials(s Spec) error {
	if os.Getuid() != s.UID || os.Geteuid() != s.UID || os.Getgid() != s.GID || os.Getegid() != s.GID {
		return fmt.Errorf("runs as %d:%d, the spec wants %d:%d", os.Geteuid(), os.Getegid(), s.UID, s.GID)
	}
	if groups, err := os.Getgroups(); err != nil || len(groups) != 0 {
		return fmt.Errorf("supplementary groups %v (%v), want none", groups, err)
	}
	st := statusFields("/proc/self/status")
	for _, field := range []string{"CapPrm", "CapEff"} {
		if caps, err := strconv.ParseUint(st[field], 16, 64); err != nil || caps != 0 {
			return fmt.Errorf("%s is %q, want 0", field, st[field])
		}
	}
	if st["NoNewPrivs"] != "1" {
		return errors.New("no_new_privs is not set (run the container with --security-opt no-new-privileges)")
	}
	return nil
}

// writeFile writes a spec file (php-fpm config) as the app uid; a symlink at the path is not followed.
func writeFile(f File) error {
	fd, err := os.OpenFile(f.Path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, os.FileMode(f.Mode&0o777))
	if err != nil {
		return err
	}
	if _, err := fd.WriteString(f.Content); err != nil {
		fd.Close()
		return err
	}
	return fd.Close()
}

// applyLimits sets the rlimits (0 keeps the inherited value; never above the inherited hard limit), no core dumps,
// the nice value and oom_score_adj.
func applyLimits(s Spec) error {
	for _, l := range []struct {
		name     string
		resource int
		value    uint64
	}{
		{"RLIMIT_NPROC", unix.RLIMIT_NPROC, s.Limits.NProc},
		{"RLIMIT_NOFILE", unix.RLIMIT_NOFILE, s.Limits.NoFile},
		{"RLIMIT_FSIZE", unix.RLIMIT_FSIZE, s.Limits.FSizeBytes},
		{"RLIMIT_CORE", unix.RLIMIT_CORE, 0},
	} {
		if l.value == 0 && l.resource != unix.RLIMIT_CORE {
			continue
		}
		var cur syscall.Rlimit
		if err := syscall.Getrlimit(l.resource, &cur); err != nil {
			return fmt.Errorf("%s: %w", l.name, err)
		}
		v := min(l.value, cur.Max)
		// syscall.Setrlimit (not unix): for RLIMIT_NOFILE it also stops syscall.Exec from restoring Go's saved limit.
		if err := syscall.Setrlimit(l.resource, &syscall.Rlimit{Cur: v, Max: v}); err != nil {
			return fmt.Errorf("%s: %w", l.name, err)
		}
	}
	if s.Nice != 0 {
		// nice is per thread on Linux: set it on every thread (later threads inherit it).
		_, _, e := syscall.AllThreadsSyscall(syscall.SYS_SETPRIORITY, unix.PRIO_PROCESS, 0, uintptr(s.Nice))
		if e == syscall.ENOTSUP { // a cgo build: this locked thread runs the exec
			e = 0
			if err := unix.Setpriority(unix.PRIO_PROCESS, 0, s.Nice); err != nil {
				return fmt.Errorf("nice: %w", err)
			}
		}
		if e != 0 {
			return fmt.Errorf("nice: %w", e)
		}
	}
	if s.OOMScoreAdj != 0 {
		// Through the numeric pid: AppArmor's docker-default profile denies writes below /proc/self/.
		f, err := os.OpenFile(fmt.Sprintf("/proc/%d/oom_score_adj", os.Getpid()), os.O_WRONLY, 0)
		if err != nil {
			return fmt.Errorf("oom_score_adj: %w", err)
		}
		_, err = f.WriteString(strconv.Itoa(s.OOMScoreAdj))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fmt.Errorf("oom_score_adj: %w", err)
		}
	}
	return nil
}

// setIOPrio sets the I/O priority of this thread (the exec runs on it; children inherit it) to best effort level 7,
// the lowest of the default class: builds yield the disk to the proxy and the apps.
func setIOPrio() error {
	const whoProcess, classBE, level = 1, 2, 7 // IOPRIO_WHO_PROCESS, IOPRIO_CLASS_BE
	_, _, e := unix.Syscall(unix.SYS_IOPRIO_SET, whoProcess, 0, classBE<<13|level)
	if e != 0 {
		return e
	}
	return nil
}

// applyLandlock restricts the process with the strongest Landlock ABI the kernel offers. It returns the ABI and
// whether rules are in force: none without Landlock, and none in mode extract on ABI 1 (Ruling 5: cross-folder
// renames need "refer").
func applyLandlock(s Spec) (abi int, enforced bool, err error) {
	abi, err = llsyscall.LandlockGetABIVersion()
	if err != nil || abi < 1 {
		return 0, false, nil
	}
	if s.Mode == ModeExtract && abi < 2 {
		return abi, false, nil
	}
	if err := landlock.V11.BestEffort().Restrict(landlockRules(s, abi)...); err != nil {
		return abi, false, err
	}
	return abi, true, nil
}

// closeOnExec marks every descriptor from 3 on close-on-exec, so the exec passes only stdin, stdout and stderr. It
// marks instead of closing: the Go runtime keeps using its own descriptors until the exec. Kernels before 5.11 lack
// close_range: then every entry of /proc/self/fd gets FD_CLOEXEC.
func closeOnExec() error {
	err := unix.CloseRange(3, math.MaxUint32, unix.CLOSE_RANGE_CLOEXEC)
	if err == nil || !(errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL)) {
		return err
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return fmt.Errorf("list descriptors: %w", err)
	}
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil || fd < 3 {
			continue
		}
		// The folder descriptor of ReadDir is closed already (EBADF).
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil && !errors.Is(err, unix.EBADF) {
			return fmt.Errorf("close-on-exec for descriptor %d: %w", fd, err)
		}
	}
	return nil
}

// installSeccomp installs the filter of filterProgram on every thread.
func installSeccomp() error {
	raw, err := filterProgram()
	if err != nil {
		return err
	}
	filter := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		filter[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	r1, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC,
		uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(filter)
	if e != 0 {
		return fmt.Errorf("seccomp: %w", e)
	}
	if r1 != 0 { // TSYNC: the id of a thread that could not be synchronized
		return fmt.Errorf("seccomp: thread %d could not be synchronized", r1)
	}
	return nil
}
