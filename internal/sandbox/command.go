package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// StatusPrefix starts every line the launcher writes to stderr itself. The first line is the status line
// "npme-sandbox: landlock=<abi> fs=on|off net=on|off scope=on|off seccomp=on[ ioprio=on|off]" (written after all
// restrictions are in force, so it never names a protection that is not; ioprio only with Spec.IOPrio); a failure
// writes "npme-sandbox: error: <text>".
const StatusPrefix = "npme-sandbox: "

// Exit codes of npme sandbox-exec. The launcher returns them only on failure; after exec the code is the program's.
const (
	ExitSpec     = 70 // spec, credential or working directory check
	ExitLimits   = 71 // rlimit, nice or oom_score_adj
	ExitLandlock = 72
	ExitSeccomp  = 73
	ExitExec     = 74
	ExitMode     = 75 // extract, clean or du failed
	ExitNoSpace  = 76 // extract, clean or du ran out of disk space or quota (ENOSPC, EDQUOT)
)

// maxSpecBytes caps the spec JSON on fd 3.
const maxSpecBytes = 1 << 20

// Command builds the exec.Cmd that runs self ("npme sandbox-exec") as the spec's uid and gid without supplementary
// groups, in its own process group, with an empty environment (os/exec would pass npme's own environment for a nil
// Env) and the read end of a pipe as fd 3. The caller sets Stdin (the archive in mode extract), Stdout and Stderr,
// then calls start: it starts the process and writes the spec JSON into the pipe from a goroutine.
func Command(ctx context.Context, self string, s Spec) (*exec.Cmd, func() error, error) {
	if err := s.Validate(); err != nil {
		return nil, nil, err
	}
	data, err := json.Marshal(s)
	if err != nil {
		return nil, nil, err
	}
	if len(data) > maxSpecBytes {
		return nil, nil, fmt.Errorf("the sandbox spec has %d bytes, at most %d", len(data), maxSpecBytes)
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.CommandContext(ctx, self, "sandbox-exec")
	cmd.Env = []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(s.UID), Gid: uint32(s.GID), Groups: []uint32{}},
		Setpgid:    true,
	}
	cmd.ExtraFiles = []*os.File{r}
	start := func() error {
		err := cmd.Start()
		r.Close()
		if err != nil {
			w.Close()
			return err
		}
		go func() {
			// A launcher that exits early closes its end: the write fails and its exit code tells why.
			_, _ = w.Write(data)
			w.Close()
		}()
		return nil
	}
	return cmd, start, nil
}
