package gitsrc

import "io/fs"

// NewTestSnapshot returns a Snapshot over an in-memory tree, for other packages' tests. Export walks
// fsys: mode 0o111 → 0755, fs.ModeSymlink entries → symlinks (fs.ReadLink, else the file content as
// target), fs.ModeIrregular entries → skipped like gitlinks. Close does nothing.
func NewTestSnapshot(c CommitInfo, fsys fs.FS) *Snapshot {
	return &Snapshot{Commit: c, FS: fsys, Limits: DefaultExportLimits}
}
