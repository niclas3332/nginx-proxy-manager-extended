package lockfile

// VersionInfo describes a new non-preview version of a site or app.
type VersionInfo struct {
	TargetKind, TargetID, VersionID string
	Dir                             string // version root on disk ("" when Files is set)
	Files                           []File // non-nil: lockfiles of the build source (git); Dir is not read
}

// Hook is called by sites and apps. Implementations must never block.
type Hook interface {
	VersionReady(v VersionInfo)    // a new non-preview version exists
	TargetChanged(kind, id string) // the active version changed or the target was deleted
}

// NopHook does nothing.
type NopHook struct{}

func (NopHook) VersionReady(VersionInfo)     {}
func (NopHook) TargetChanged(string, string) {}
