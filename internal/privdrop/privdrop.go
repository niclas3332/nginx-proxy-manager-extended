// Package privdrop switches a process that was started as root (apps mode) to the owner of the data directory and
// keeps only the capabilities apps mode needs.
package privdrop

import "errors"

// Cap is a Linux capability number.
type Cap uint

const (
	CapChown  Cap = 0
	CapKill   Cap = 5
	CapSetGID Cap = 6
	CapSetUID Cap = 7
)

// AppCaps are the capabilities npme keeps in apps mode: chown of app directories, signals to app processes and the
// switch to app uids.
var AppCaps = []Cap{CapChown, CapKill, CapSetGID, CapSetUID}

// Result describes a finished drop.
type Result struct {
	UID, GID int
	Caps     []Cap // the capabilities that were kept (permitted and effective)
}

var (
	ErrDataOwnedByRoot = errors.New("the data directory is owned by root; chown it to the npme user (10001:10001, on Unraid 99:100)")
	ErrNotRoot         = errors.New("not started as root")
	ErrNoSetUID        = errors.New("started as root without the capabilities SETUID and SETGID: add --cap-add SETUID --cap-add SETGID --cap-add KILL --cap-add CHOWN, or remove --user 0:0 (for a command in the running container: docker exec -u <owner of /data>)")
)

// ToDataOwner switches all threads to the owner (uid and gid) of dataDir and keeps keep ∩ (the permitted set at
// start) as permitted and effective capabilities (Result.Caps lists what it kept); it clears the supplementary groups
// and sets PR_SET_DUMPABLE 0. Without CAP_SETUID and CAP_SETGID it cannot switch and returns ErrNoSetUID (the caller
// refuses to start: npme never keeps running as root). A data directory owned by uid or gid 0 → ErrDataOwnedByRoot.
// An error after the first credential change leaves the process partly switched: the caller must exit.
// Linux only; elsewhere it returns errors.ErrUnsupported. euid != 0 → ErrNotRoot.
func ToDataOwner(dataDir string, keep []Cap) (Result, error) {
	return toDataOwner(dataDir, keep)
}

// EffectiveCaps returns the effective capability set (CapEff of /proc/self/status).
func EffectiveCaps() (uint64, error) {
	return effectiveCaps()
}

// HasCaps reports whether the capability set eff contains all caps.
func HasCaps(eff uint64, caps ...Cap) bool {
	for _, c := range caps {
		if c >= 64 || eff&(1<<c) == 0 {
			return false
		}
	}
	return true
}
