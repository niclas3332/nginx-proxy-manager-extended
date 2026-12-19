package nginx

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginxuser"
)

// procAttr is the SysProcAttr of an nginx process: its own process group when group is set (the supervised nginx)
// and, in apps mode, the nginx user (uid and gid nginxuser.UID, no supplementary groups, no capabilities).
func procAttr(group bool) *syscall.SysProcAttr {
	a := &syscall.SysProcAttr{Setpgid: group}
	if nginxuser.Enabled() {
		a.Credential = &syscall.Credential{Uid: nginxuser.UID, Gid: nginxuser.GID, Groups: []uint32{}}
	}
	return a
}

// PIDFile is the pid file of nginx: <RunDir>/nginx.pid, in apps mode <RunDir>/nginx/nginx.pid (the nginx user may
// write only in its own folder).
func PIDFile(runDir string) string {
	if nginxuser.Enabled() {
		return filepath.Join(runDir, "nginx", "nginx.pid")
	}
	return filepath.Join(runDir, "nginx.pid")
}

// ensureRuntimeDir creates <runDir>/nginx (temp and cache paths) with mode 0700; in apps mode it belongs to npme
// with group nginx and mode 0770, so nginx creates its folders and its pid file there.
func ensureRuntimeDir(runDir string) error {
	dir := filepath.Join(runDir, "nginx")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return nginxuser.Grant(dir, nginxuser.WriteDir)
}

// PrepareTempDir runs once at start before nginx: when <runDir>/nginx holds entries of another owner than the user
// nginx runs as now (left by a start in the other mode, apps mode or not), nginx could not use its temp and cache
// folders. The folder is then moved aside to <runDir>/nginx.stale (an older one is removed first, as far as
// possible) and a new one is created. It reports whether it moved the folder.
func PrepareTempDir(runDir string) (bool, error) {
	dir := filepath.Join(runDir, "nginx")
	want := os.Getuid()
	if nginxuser.Enabled() {
		want = nginxuser.UID
	}
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	foreign := false
	for _, e := range ents {
		fi, err := e.Info()
		if err != nil {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != want {
			foreign = true
			break
		}
	}
	if !foreign {
		return false, nil
	}
	stale := dir + ".stale"
	_ = os.RemoveAll(stale) // best effort: parts owned by the other user may stay
	if _, err := os.Lstat(stale); err == nil {
		// a time stamp, not the pid: under tini npme has the same pid at every start
		stale = fmt.Sprintf("%s.stale-%d", dir, time.Now().UnixNano())
	}
	if err := os.Rename(dir, stale); err != nil {
		return false, err
	}
	return true, ensureRuntimeDir(runDir)
}
