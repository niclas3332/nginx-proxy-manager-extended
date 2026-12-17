package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// Usage is what modes extract and du print on stdout as one JSON line: bytes and files of the extracted root or of
// the target (folders are not counted).
type Usage struct {
	Bytes int64 `json:"bytes"`
	Files int64 `json:"files"`
}

// ModeExitCode is the launcher's exit code for a failed Go mode: ExitNoSpace when the disk or the quota is full (the
// caller answers 507 without matching error text), else ExitMode.
func ModeExitCode(err error) int {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return ExitNoSpace
	}
	return ExitMode
}

// RunGoMode runs extract, clean or du in the current process without any restriction; ExecMain calls it after
// restricting, the in-process test executor calls it directly (macOS, non-root CI). In mode extract stdin is the
// spool file of the archive.
func RunGoMode(ctx context.Context, s Spec, stdin *os.File, stdout io.Writer) error {
	var u Usage
	switch s.Mode {
	case ModeExtract:
		if stdin == nil {
			return errors.New("mode extract needs the archive on stdin")
		}
		fi, err := stdin.Stat()
		if err != nil {
			return err
		}
		st, err := sites.Extract(ctx, stdin, fi.Size(), s.ExtractDst, s.ExtractLimits, time.Now())
		if err != nil {
			return err
		}
		u = Usage{Bytes: st.Bytes, Files: int64(st.Files)}
	case ModeClean:
		return clean(s.Target)
	case ModeDU:
		var err error
		if u, err = du(s.Target); err != nil {
			return err
		}
	default:
		return fmt.Errorf("mode %s does not run in Go", s.Mode)
	}
	return json.NewEncoder(stdout).Encode(u)
}

// clean removes everything inside dir; dir itself stays. Folders the app made read-only (a Go module cache has
// 0555 folders) are opened up to 0700 and the removal is tried once more; the app owns them, so it may.
func clean(dir string) error {
	if err := removeContents(dir); err == nil {
		return nil
	}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		// WalkDir calls this for a folder before it reads the folder, so the chmod lets it enter.
		if err == nil && d.IsDir() && p != dir {
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
	return removeContents(dir)
}

func removeContents(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// du sums the sizes of everything below dir except folders. A folder the app made unreadable counts as empty.
func du(dir string) (Usage, error) {
	var u Usage
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == dir {
				return err
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		u.Files++
		u.Bytes += info.Size()
		return nil
	})
	return u, err
}
