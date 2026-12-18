package lockfile

// VersionInfo describes a new version of a site or app, or of one of their previews.
type VersionInfo struct {
	TargetKind, TargetID, VersionID string
	Preview                         string // slug of the preview the version belongs to; "" = production
	Dir                             string // version root on disk ("" when Files is set)
	Files                           []File // non-nil: lockfiles of the build source (git); Dir is not read
}

// Hook is called by sites and apps. Implementations must never block.
type Hook interface {
	VersionReady(v VersionInfo)    // a new version exists (production or preview)
	TargetChanged(kind, id string) // the active version changed or the target was deleted (production only)
}

// NopHook does nothing.
type NopHook struct{}

func (NopHook) VersionReady(VersionInfo)     {}
func (NopHook) TargetChanged(string, string) {}
