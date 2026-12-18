package nginx

import "golang.org/x/sys/unix"

// waitExited blocks until the process pid has exited, without reaping it (WNOWAIT): until Wait reaps it, its pid
// and its process group id cannot be reused. It reports false when it cannot wait.
func waitExited(pid int) bool {
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if err != unix.EINTR {
			return err == nil
		}
	}
}
