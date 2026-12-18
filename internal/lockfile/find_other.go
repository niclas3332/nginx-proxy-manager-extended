//go:build !linux

package lockfile

import "io/fs"

// linkCount is only checked on Linux.
func linkCount(fs.FileInfo) uint64 { return 1 }
