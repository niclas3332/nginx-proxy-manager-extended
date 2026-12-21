//go:build !linux

package sysstats

// diskUsage is not available outside Linux (development only): the disk values stay 0.
func diskUsage(string) (used, free int64) { return 0, 0 }
