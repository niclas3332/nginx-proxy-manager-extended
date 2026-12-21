package sysstats

import "syscall"

// diskUsage returns the used and free bytes of the volume of dir (free = available to npme); 0, 0 when unknown.
func diskUsage(dir string) (used, free int64) {
	if dir == "" {
		return 0, 0
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, 0
	}
	bs := int64(st.Bsize)
	return (int64(st.Blocks) - int64(st.Bfree)) * bs, int64(st.Bavail) * bs
}
