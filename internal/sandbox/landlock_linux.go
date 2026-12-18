package sandbox

import (
	"path/filepath"

	"github.com/landlock-lsm/go-landlock/landlock"
)

// System paths every sandboxed process may read (Ruling 7); missing ones are skipped.
var (
	systemDirs  = []string{"/usr", "/lib", "/lib64", "/bin", "/sbin"} // resolved: /bin → /usr/bin in Debian
	readDirs    = []string{"/proc", "/sys/fs/cgroup", "/etc/ssl", "/etc/ca-certificates"}
	readFiles   = []string{"/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/passwd", "/etc/group", "/etc/localtime", "/etc/host.conf", "/etc/gai.conf", "/etc/mime.types"}
	deviceFiles = []string{"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom"}
	// buildReadDirs are read by build commands only: /etc/ssh holds ssh_config of git over SSH (P18; git itself is in
	// /usr/bin and /usr/lib/git-core, part of systemDirs).
	buildReadDirs = []string{"/etc/ssh"}
)

// landlockRules returns the Landlock rules of Ruling 7 for s: the system paths, the spec's own lists (the runtime,
// the version's app folder, data/home/tmp: the caller chooses them per mode), the mode's own target (extract: the
// version folder = the parent of ExtractDst, because sites.Extract creates ExtractDst and stripTop renames through
// its parent, and the parent of KeepStorage; clean and du: Target; pack: Dir read-only) and the ports. Writable
// folders get "refer" only when abi >= 2: asking for it on ABI 1 makes BestEffort drop Landlock completely.
func landlockRules(s Spec, abi int) []landlock.Rule {
	ro := make([]string, 0, len(systemDirs)+len(readDirs))
	for _, d := range systemDirs {
		if real, err := filepath.EvalSymlinks(d); err == nil {
			d = real
		}
		ro = append(ro, d)
	}
	ro = append(ro, readDirs...)
	rules := []landlock.Rule{
		landlock.RODirs(ro...).IgnoreIfMissing(),
		landlock.ROFiles(readFiles...).IgnoreIfMissing(),
		landlock.RWFiles(deviceFiles...).IgnoreIfMissing(),
	}
	if s.Mode == ModeBuild {
		rules = append(rules, landlock.RODirs(buildReadDirs...).IgnoreIfMissing())
	}
	if len(s.RODirs) > 0 {
		rules = append(rules, landlock.RODirs(s.RODirs...))
	}
	if len(s.ROFiles) > 0 {
		rules = append(rules, landlock.ROFiles(s.ROFiles...))
	}
	if s.Mode == ModePack {
		// Dir, not Target: a path below Dir may be a symlink the build made, and Landlock would follow it.
		rules = append(rules, landlock.RODirs(s.Dir))
	}
	rw := append([]string(nil), s.RWDirs...)
	switch s.Mode {
	case ModeExtract:
		rw = append(rw, filepath.Dir(s.ExtractDst))
		if s.KeepStorage != "" {
			rw = append(rw, filepath.Dir(s.KeepStorage)) // the move creates KeepStorage in its parent (<app>/data)
		}
	case ModeClean, ModeDU:
		rw = append(rw, s.Target)
	}
	if len(rw) > 0 {
		r := landlock.RWDirs(rw...).WithResolveUnix()
		if abi >= 2 {
			r = r.WithRefer()
		}
		rules = append(rules, r)
	}
	if len(s.RWFiles) > 0 {
		rules = append(rules, landlock.RWFiles(s.RWFiles...))
	}

	if s.Mode == ModeRun && s.BindPort != 0 {
		rules = append(rules, landlock.BindTCP(uint16(s.BindPort)))
	}
	rules = append(rules, landlock.ConnectTCP(53))
	for _, p := range s.ConnectPorts {
		rules = append(rules, landlock.ConnectTCP(uint16(p)))
	}
	// UDP (ABI 10): DNS only; BindUDP(0) allows the autobind of an unbound socket.
	return append(rules, landlock.BindUDP(0), landlock.ConnectSendUDP(53))
}
