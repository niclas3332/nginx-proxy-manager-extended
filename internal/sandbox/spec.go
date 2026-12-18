// Package sandbox starts foreign code (apps, builds, archive extraction) as an app uid inside Landlock, a seccomp
// filter and resource limits ("npme sandbox-exec"), and reports which of these protections the kernel offers.
package sandbox

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// ErrUnavailable marks an operation that needs the app sandbox while it is not available (apps mode off or the
// kernel lacks a protection).
var ErrUnavailable = errors.New("the app sandbox is not available")

// Mode is what the launcher does after restricting itself.
type Mode string

const (
	ModeRun     Mode = "run"     // exec an app or php-fpm
	ModeBuild   Mode = "build"   // exec a build command
	ModeExtract Mode = "extract" // extract the archive on stdin into ExtractDst
	ModeClean   Mode = "clean"   // empty Target
	ModeDU      Mode = "du"      // print bytes and files of Target as JSON
	// ModePack writes a tar of Target to stdout: regular files (0755 when any x bit is set, else 0644), folders,
	// symlinks (an absolute target inside Target becomes the equivalent relative one; other absolute or escaping
	// links are skipped and named on stderr), hard links as regular copies; other file types are skipped and named.
	// Target is opened from Dir, a folder whose parent the build cannot change (the build's src): symlinks between
	// Dir and Target cannot lead outside Dir, and Landlock grants Dir read-only.
	ModePack Mode = "pack"
)

// Limits are the rlimits of the sandboxed process.
type Limits struct{ NProc, NoFile, FSizeBytes uint64 }

// File is written by the launcher before it restricts itself (php-fpm config).
type File struct {
	Path, Content string
	Mode          uint32
}

// Spec is what npme sends to the launcher on fd 3.
type Spec struct {
	Mode                             Mode
	UID, GID                         int
	Dir                              string   // working directory
	Argv, Env                        []string // run/build
	RODirs, RWDirs, ROFiles, RWFiles []string
	BindPort                         int // run only; 0 = none
	ConnectPorts                     []int
	Limits                           Limits
	OOMScoreAdj                      int
	Nice                             int
	Files                            []File
	ExtractDst                       string       // extract
	ExtractLimits                    sites.Limits // extract
	Target                           string       // clean, du, pack
	// KeepStorage (extract, PHP apps): when the archive has a top-level artisan file and storage folder (Laravel), the
	// storage folder moves to this path if nothing is there yet (else it is dropped), and a symlink to it replaces it.
	KeepStorage string
	// IOPrio sets the I/O priority best effort level 7 (lowest) before the exec; a failure is only named in the
	// status line (ioprio=off).
	IOPrio bool
	// ExtractMerge (extract, backup restore of an app's data folder): after the extraction every top-level entry of
	// ExtractDst moves into its parent folder, which must not hold an entry of the same name, and ExtractDst is removed.
	// The parent is the existing data folder; sites.Extract itself only extracts into a new folder.
	ExtractMerge bool
	// PackSkipGone (pack, backups of a running app): an entry removed while the walk runs is skipped and named on
	// stderr instead of failing the pack.
	PackSkipGone bool
}

// Protections are the sandbox parts this kernel and container offer (Probe).
type Protections struct {
	LandlockABI     int    `json:"landlock_abi"`     // 0 = no Landlock
	FS              bool   `json:"fs"`               // ABI ≥ 1: filesystem rules
	Net             bool   `json:"net"`              // ABI ≥ 4: TCP bind/connect ports
	IoctlDev        bool   `json:"ioctl_dev"`        // ABI ≥ 5: device ioctl
	Scope           bool   `json:"scope"`            // ABI ≥ 6: signal and abstract unix socket scoping
	UDP             bool   `json:"udp"`              // ABI ≥ 10: UDP ports
	Seccomp         bool   `json:"seccomp"`          // the kernel supports seccomp filters
	NoNewPrivs      bool   `json:"no_new_privs"`     // npme runs with no_new_privs (container flag)
	AppArmor        string `json:"apparmor"`         // profile name or "none"
	AppArmorEnforce bool   `json:"apparmor_enforce"` // the profile is in enforce mode (complain only logs)
	CgroupV2        bool   `json:"cgroup_v2"`        // /sys/fs/cgroup/memory.max is readable
	MemoryLimit     bool   `json:"memory_limit"`     // memory.max is a number, not "max"
}

// App uids and gids are 200000 + slot, site build uids and gids 210000 + slot (P14), slot 1–9999.
const (
	minAppID = 200001
	maxAppID = 219999
)

// Validate checks the spec before the launcher acts on it.
func (s Spec) Validate() error {
	switch s.Mode {
	case ModeRun, ModeBuild:
		if len(s.Argv) == 0 {
			return fmt.Errorf("mode %s needs a command", s.Mode)
		}
	case ModeExtract:
		if s.ExtractDst == "" {
			return fmt.Errorf("mode extract needs a destination")
		}
		if s.ExtractLimits.MaxFiles <= 0 || s.ExtractLimits.MaxBytes <= 0 {
			return fmt.Errorf("mode extract needs file and size limits")
		}
	case ModeClean, ModeDU:
		if s.Target == "" {
			return fmt.Errorf("mode %s needs a target", s.Mode)
		}
	case ModePack:
		if s.Dir == "" || s.Target == "" || (s.Target != s.Dir && !strings.HasPrefix(s.Target, s.Dir+"/")) {
			return fmt.Errorf("mode pack needs a folder Dir and a target inside it")
		}
	default:
		return fmt.Errorf("unknown mode %q", s.Mode)
	}
	if s.UID < minAppID || s.UID > maxAppID || s.GID < minAppID || s.GID > maxAppID {
		return fmt.Errorf("uid and gid must be in %d–%d", minAppID, maxAppID)
	}
	if s.BindPort != 0 && !validPort(s.BindPort) {
		return fmt.Errorf("bind port %d is out of range", s.BindPort)
	}
	for _, p := range s.ConnectPorts {
		if !validPort(p) {
			return fmt.Errorf("connect port %d is out of range", p)
		}
	}
	paths := []string{s.Dir, s.ExtractDst, s.Target, s.KeepStorage}
	for _, l := range [][]string{s.RODirs, s.RWDirs, s.ROFiles, s.RWFiles} {
		for _, p := range l {
			if p == "" {
				return fmt.Errorf("empty path in the spec")
			}
			paths = append(paths, p)
		}
	}
	for _, f := range s.Files {
		if f.Path == "" {
			return fmt.Errorf("empty file path in the spec")
		}
		paths = append(paths, f.Path)
	}
	for _, p := range paths {
		if p != "" && (!filepath.IsAbs(p) || filepath.Clean(p) != p) {
			return fmt.Errorf("path %q must be absolute and clean", p)
		}
	}
	return nil
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }
