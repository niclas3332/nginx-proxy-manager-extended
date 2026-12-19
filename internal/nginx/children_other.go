//go:build !linux

package nginx

// childPIDs cannot read the children of a process on this system (development only): Reload uses the fixed wait.
func childPIDs(int) (map[int]bool, bool) { return nil, false }

// shuttingDown is never called here (childPIDs fails, so Reload uses the fixed wait).
func shuttingDown(int) (done, known bool) { return false, false }
