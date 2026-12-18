//go:build !linux

package nginx

// childPIDs cannot read the children of a process on this system (development only): Reload uses the fixed wait.
func childPIDs(int) (map[int]bool, bool) { return nil, false }
