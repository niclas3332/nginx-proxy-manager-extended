// Package nginxuser holds the own user nginx runs as in apps mode: uid and gid 199000 (no passwd entry, no
// capabilities). npme gives that group exactly the paths nginx needs (rendered config, certificates, ACME webroot,
// the sockets it connects to, the marker folders it checks, its own temp folder); everything else in the data folder
// (database, backups, sealed data, the apps' own folders) stays closed to it. Outside apps mode nothing changes: nginx
// runs as npme's user and every function here does nothing.
package nginxuser

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
)

// UID and GID of nginx in apps mode.
const (
	UID = 199000
	GID = 199000
)

var on atomic.Bool

// Enable switches the nginx user on (once, at start in apps mode, before the first config is rendered).
func Enable() { on.Store(true) }

// Enabled reports whether nginx runs as UID:GID.
func Enabled() bool { return on.Load() }

// Access is what nginx needs of a path.
type Access int

const (
	// Traverse: a folder nginx passes through or checks a file in (0710).
	Traverse Access = iota
	// ReadDir: a folder nginx reads files from (0750).
	ReadDir
	// ReadFile: a file nginx reads (0640).
	ReadFile
	// Socket: a unix socket nginx connects or sends to (0660).
	Socket
	// WriteDir: a folder nginx creates its own files in, its temp folder (0770).
	WriteDir
)

// Mode is the permission bits of a path with access a.
func (a Access) Mode() fs.FileMode {
	switch a {
	case Traverse:
		return 0o710
	case ReadDir:
		return 0o750
	case ReadFile:
		return 0o640
	case Socket:
		return 0o660
	default:
		return 0o770
	}
}

// Grant gives group GID access a to path (not following a link): chown to group GID and chmod to a.Mode(). It does
// nothing while the nginx user is off.
func Grant(path string, a Access) error {
	if !Enabled() {
		return nil
	}
	return grant(path, a)
}

func grant(path string, a Access) error {
	if err := os.Lchown(path, -1, GID); err != nil {
		return fmt.Errorf("give %s to the nginx group: %w", path, err)
	}
	if err := os.Chmod(path, a.Mode()); err != nil {
		return fmt.Errorf("give %s to the nginx group: %w", path, err)
	}
	return nil
}

// Paths are the paths of the permission plan.
type Paths struct {
	RunDir     string   // <RunDir>: traverse
	TempDir    string   // <RunDir>/nginx: nginx's temp, cache and pid folder
	NginxDir   string   // <data>/nginx: rendered config generations (read, recursive)
	CertsDir   string   // <data>/certs: certificate files (read, recursive)
	ACMEDir    string   // <data>/acme: HTTP-01 challenge files (read; lego writes world-readable files below it)
	SocketDirs []string // folders of the sockets nginx uses: traverse
	Sockets    []string // sockets nginx connects or sends to
	// MarkerDirs are folders nginx checks files in (blocks, CrowdSec blocks, app markers): traverse, and the files in
	// them ReadFile (with disable_symlinks, site and PHP hosts, nginx opens a file for "-f" instead of a stat)
	MarkerDirs []string
	// Files are single files nginx reads that live outside the read folders (the range file it includes): ReadFile
	Files []string
}

// Entry is one step of the plan: Path gets Access; Tree: also every folder (ReadDir) and file (ReadFile) below it;
// Files: also every regular file directly in it (ReadFile).
type Entry struct {
	Path   string
	Access Access
	Tree   bool
	Files  bool
}

// Plan lists what nginx needs at start: every path of p with its access. Apply gives it.
func Plan(p Paths) []Entry {
	var out []Entry
	add := func(path string, a Access, tree bool) {
		if path != "" {
			out = append(out, Entry{Path: path, Access: a, Tree: tree})
		}
	}
	addFiles := func(path string) {
		if path != "" {
			out = append(out, Entry{Path: path, Access: Traverse, Files: true})
		}
	}
	add(p.RunDir, Traverse, false)
	add(p.TempDir, WriteDir, false)
	add(p.NginxDir, ReadDir, true)
	add(p.CertsDir, ReadDir, true)
	add(p.ACMEDir, ReadDir, false)
	for _, d := range p.SocketDirs {
		add(d, Traverse, false)
	}
	for _, s := range p.Sockets {
		add(s, Socket, false)
	}
	for _, d := range p.MarkerDirs {
		addFiles(d)
	}
	for _, f := range p.Files {
		add(f, ReadFile, false)
	}
	return out
}

// Apply gives every entry of the plan (missing paths are skipped: their writers grant them when they create them).
// A tree gives every folder below ReadDir and every regular file ReadFile, Files every regular file directly in the
// folder ReadFile; links are left alone. It works also while
// the nginx user is off (for tests); the caller runs it only when Enabled.
func Apply(plan []Entry) error {
	var errs []error
	for _, e := range plan {
		fi, err := os.Lstat(e.Path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			continue
		}
		if e.Files {
			errs = append(errs, grant(e.Path, e.Access), grantFiles(e.Path))
			continue
		}
		if !e.Tree {
			errs = append(errs, grant(e.Path, e.Access))
			continue
		}
		errs = append(errs, filepath.WalkDir(e.Path, func(p string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return err
			case d.IsDir():
				return grant(p, ReadDir)
			case d.Type().IsRegular():
				return grant(p, ReadFile)
			}
			return nil
		}))
	}
	return errors.Join(errs...)
}

// grantFiles gives every regular file directly in dir ReadFile (a file removed meanwhile is skipped).
func grantFiles(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		if err := grant(filepath.Join(dir, e.Name()), ReadFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
