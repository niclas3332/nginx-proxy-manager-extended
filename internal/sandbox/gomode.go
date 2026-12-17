package sandbox

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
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

// RunGoMode runs extract, clean, du or pack in the current process without any restriction; ExecMain calls it after
// restricting, the in-process test executor calls it directly (macOS, non-root CI). In mode extract stdin is the
// spool file of the archive. stderr gets the notes of mode pack (one line per skipped entry).
func RunGoMode(ctx context.Context, s Spec, stdin *os.File, stdout, stderr io.Writer) error {
	var u Usage
	switch s.Mode {
	case ModePack:
		return pack(ctx, s.Target, stdout, stderr)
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
		if s.KeepStorage != "" {
			if err := keepStorage(s.ExtractDst, s.KeepStorage); err != nil {
				return err
			}
		}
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

// keepStorage keeps the storage folder of a Laravel app (a top-level artisan file and storage folder in dst) across
// versions (Ruling P13-L): the first version moves its storage folder to target, later versions drop theirs; then
// dst/storage becomes a symlink to target. Other archives are left alone. Existing data in target is never replaced.
func keepStorage(dst, target string) error {
	if fi, err := os.Lstat(filepath.Join(dst, "artisan")); err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	src := filepath.Join(dst, "storage")
	if fi, err := os.Lstat(src); err != nil || !fi.IsDir() {
		return nil
	}
	_, err := os.Lstat(target)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		err = os.Rename(src, target)
	case err == nil:
		err = os.RemoveAll(src)
	}
	if err != nil {
		return fmt.Errorf("keep the storage folder: %w", err)
	}
	if err := os.Symlink(target, src); err != nil {
		return fmt.Errorf("keep the storage folder: %w", err)
	}
	// nginx (group G) passes through <app>/data to storage/app/public; a data folder made before that was 0700.
	if err := os.Chmod(filepath.Dir(target), 0o710); err != nil {
		return fmt.Errorf("keep the storage folder: %w", err)
	}
	return nil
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

// pack writes a tar of dir to w (mode pack, Ruling 10); notes gets one line per skipped entry. dir must be a folder,
// not a symlink. Every access goes through an os.Root on dir, so a tree that changes during the walk cannot make
// pack read outside dir.
func pack(ctx context.Context, dir string, w, notes io.Writer) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a folder", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if rfi, err := root.Stat("."); err != nil || !os.SameFile(fi, rfi) {
		return fmt.Errorf("%s changed while it was opened", dir)
	}
	skip := func(p, why string) { fmt.Fprintf(notes, "pack: skipped %q (%s)\n", p, why) }
	tw := tar.NewWriter(w)
	err = fs.WalkDir(root.FS(), ".", func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if p == "." {
			return nil
		}
		info, err := root.Lstat(p)
		if err != nil {
			return err
		}
		h := &tar.Header{Name: p, ModTime: info.ModTime()}
		switch {
		case info.IsDir():
			h.Typeflag, h.Name, h.Mode = tar.TypeDir, p+"/", 0o755
			return tw.WriteHeader(h)
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := root.Readlink(p)
			if err != nil {
				return err
			}
			link, why := packLink(dir, p, target)
			if why != "" {
				skip(p, "symlink to "+strconv.Quote(target)+" "+why)
				return nil
			}
			h.Typeflag, h.Linkname, h.Mode = tar.TypeSymlink, link, 0o777
			return tw.WriteHeader(h)
		case info.Mode().IsRegular():
			return packFile(tw, root, p, h)
		default:
			skip(p, "not a file, folder or symlink")
			return nil
		}
	})
	if err != nil {
		return err
	}
	return tw.Close()
}

// packLink returns the target of the symlink p (relative to the packed folder dir) for the tar, or why it is skipped:
// an absolute target inside dir becomes the equivalent relative target (php artisan storage:link writes absolute
// links into the build folder), other absolute targets and relative targets that leave dir are skipped.
func packLink(dir, p, target string) (link, why string) {
	if filepath.IsAbs(target) {
		t := filepath.Clean(target)
		if t != dir && !strings.HasPrefix(t, dir+string(filepath.Separator)) {
			return "", "outside the packed folder"
		}
		rel, err := filepath.Rel(filepath.Join(dir, filepath.Dir(p)), t)
		if err != nil {
			return "", "outside the packed folder"
		}
		return filepath.ToSlash(rel), ""
	}
	if r := path.Join(path.Dir(p), target); r == ".." || strings.HasPrefix(r, "../") {
		return "", "leaves the packed folder"
	}
	return target, ""
}

// packFile writes the regular file p: the header size and mode come from the opened file, and exactly that many bytes
// are written (a file that shrinks meanwhile fails the pack).
func packFile(tw *tar.Writer, root *os.Root, p string, h *tar.Header) error {
	f, err := root.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s changed while it was packed", p)
	}
	h.Typeflag, h.Size, h.Mode = tar.TypeReg, fi.Size(), 0o644
	if fi.Mode()&0o111 != 0 {
		h.Mode = 0o755
	}
	if err := tw.WriteHeader(h); err != nil {
		return err
	}
	if _, err := io.CopyN(tw, f, fi.Size()); err != nil {
		return fmt.Errorf("pack %s: %w", p, err)
	}
	return nil
}
