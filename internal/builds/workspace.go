package builds

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// repoDir is the folder inside Workspace.Src that holds the extracted tree: sites.Extract creates its destination
// itself, and the build uid cannot create folders in the npme-owned workspace root.
const repoDir = "repo"

// previewWorkspace is the folder of the preview builds of a site source inside its workspace (P14-U).
const previewWorkspace = "preview"

// Workspace is the folder of one source's builds (Ruling 7): Root <BuildsDir>/<source id> (npme, 0711), Src (the
// extracted tree in Src/repo and the build output), Home (HOME with the dependency caches, kept across builds) and
// Tmp (TMPDIR). Src, Home and Tmp belong to the build uid (0700). Preview builds never use it (P14-U): those of a
// site run in <BuildsDir>/<source id>/preview as the source's preview build uid, those of an app in the preview's
// own build folder as the preview uid (apps.Service.PrepareBuild).
type Workspace struct{ Root, Src, Home, Tmp string }

// Repo is the extracted repository tree inside Src.
func (w Workspace) Repo() string { return filepath.Join(w.Src, repoDir) }

func (p *Pipeline) workspace(sourceID string) Workspace {
	return newWorkspace(filepath.Join(p.BuildsDir, sourceID))
}

func newWorkspace(root string) Workspace {
	return Workspace{Root: root, Src: filepath.Join(root, "src"), Home: filepath.Join(root, "home"), Tmp: filepath.Join(root, "tmp")}
}

func (p *Pipeline) chown(path string, uid, gid int) error {
	if p.Chown != nil {
		return p.Chown(path, uid, gid)
	}
	return os.Chown(path, uid, gid)
}

// ensureWorkspace creates the folders of a source's workspace that are missing: <BuildsDir> (0711, so build uids
// can pass through to their own workspace), <BuildsDir>/.tmp (0700), the root <source id> (npme, 0711), for a
// preview build of a site <source id>/preview (npme, 0711), and src, home, tmp (0700, given to the build uid when
// created or when an existing one is not owned by it). The workspace of an app preview build comes from apps
// (Sandbox.PrepareAppPreview).
func (p *Pipeline) ensureWorkspace(ctx context.Context, src Source, t Target, preview bool) (ws Workspace, err error) {
	if src.ID == "" || strings.ContainsAny(src.ID, `/\`) || strings.HasPrefix(src.ID, ".") || src.ID == "logs" {
		return Workspace{}, fmt.Errorf("builds: invalid source id %q", src.ID)
	}
	if t.UID <= 0 {
		return Workspace{}, errors.New("builds: the build has no uid")
	}
	ws = p.workspace(src.ID)
	own := []ownDir{{ws.Root, 0o711}}
	if preview {
		ws = newWorkspace(filepath.Join(ws.Root, previewWorkspace))
		own = append(own, ownDir{ws.Root, 0o711})
	}
	if err := p.ensureOwn(own...); err != nil {
		return Workspace{}, err
	}
	for _, d := range []string{ws.Src, ws.Home, ws.Tmp} {
		if _, err := mkdir(d, 0o700); err != nil {
			return Workspace{}, err
		}
		// Also an existing folder not owned by the build uid (an earlier chown failed or was interrupted): npme
		// still owns it, so it can set the mode before it gives it away.
		if owner := ownerOf(d); owner != t.UID {
			if owner == os.Getuid() {
				if err := os.Chmod(d, 0o700); err != nil {
					return Workspace{}, fmt.Errorf("builds: %w", err)
				}
			}
			if err := p.chown(d, t.UID, t.UID); err != nil {
				return Workspace{}, fmt.Errorf("builds: chown %s: %w", d, err)
			}
		}
	}
	return ws, nil
}

type ownDir struct {
	path string
	mode fs.FileMode
}

// ensureOwn creates <BuildsDir> (0711, so build uids can pass through to their own workspace), <BuildsDir>/.tmp
// (0700, the export spool) and then dirs, all npme's own; they get their mode on every build (LogStore may have
// created BuildsDir with 0700).
func (p *Pipeline) ensureOwn(dirs ...ownDir) error {
	for _, d := range append([]ownDir{{p.BuildsDir, 0o711}, {filepath.Join(p.BuildsDir, ".tmp"), 0o700}}, dirs...) {
		if _, err := mkdir(d.path, d.mode); err != nil {
			return err
		}
		if err := os.Chmod(d.path, d.mode); err != nil {
			return fmt.Errorf("builds: %w", err)
		}
	}
	return nil
}

// ownerOf returns the owner uid of path (not following a link), or -1.
func ownerOf(path string) int {
	fi, err := os.Lstat(path)
	if err != nil {
		return -1
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

// mkdir creates path with mode (chmod after mkdir: the umask must not change it) and reports whether it did. An
// existing folder is kept; anything else at path (also a symlink) is an error.
func mkdir(path string, mode fs.FileMode) (bool, error) {
	err := os.Mkdir(path, mode)
	if errors.Is(err, fs.ErrExist) {
		fi, err := os.Lstat(path)
		if err != nil {
			return false, fmt.Errorf("builds: %w", err)
		}
		if !fi.IsDir() {
			return false, fmt.Errorf("builds: %s exists and is not a folder", path)
		}
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("builds: %w", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		return false, fmt.Errorf("builds: %w", err)
	}
	return true, nil
}
