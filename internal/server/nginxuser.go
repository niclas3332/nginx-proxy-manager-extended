package server

import (
	"log/slog"
	"path/filepath"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginxuser"
)

// prepareNginxUser runs right before nginx starts. A temp folder left by a start in the other mode (nginx as npme's
// user or as the nginx user) is moved aside. In apps mode it then gives the nginx group what nginx needs (P18): the
// rendered config, the certificates, the ACME webroot, the log sockets, the folders of the marker files and the files
// nginx includes from the run folder (the range file). The writers of these files (config generations, certificates,
// sockets, marker folders, the range file) grant new files themselves.
func prepareNginxUser(runDir, nginxDir, certsDir, acmeDir string, sockets, markerDirs, files []string, log *slog.Logger) {
	if moved, err := nginx.PrepareTempDir(runDir); err != nil {
		log.Error("nginx temp folder: a folder of the other nginx user cannot be moved aside; nginx may fail to buffer requests",
			"dir", filepath.Join(runDir, "nginx"), "error", err)
	} else if moved {
		log.Info("nginx temp folder: moved the folder of the earlier nginx user aside", "dir", filepath.Join(runDir, "nginx.stale"))
	}
	if !nginxuser.Enabled() {
		return
	}
	var socketDirs []string
	for _, s := range sockets {
		socketDirs = append(socketDirs, filepath.Dir(s))
	}
	plan := nginxuser.Plan(nginxuser.Paths{
		RunDir: runDir, TempDir: filepath.Join(runDir, "nginx"), NginxDir: nginxDir, CertsDir: certsDir, ACMEDir: acmeDir,
		SocketDirs: socketDirs, Sockets: sockets, MarkerDirs: markerDirs, Files: files,
	})
	if err := nginxuser.Apply(plan); err != nil {
		log.Error("nginx user: some files cannot be given to the nginx group; nginx may fail to read them", "error", err)
	}
}
