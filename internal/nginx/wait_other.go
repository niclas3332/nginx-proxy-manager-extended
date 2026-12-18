//go:build !linux

package nginx

// waitExited cannot wait without reaping on this system: runOnce signals the process group after Wait (development
// only).
func waitExited(int) bool { return false }
