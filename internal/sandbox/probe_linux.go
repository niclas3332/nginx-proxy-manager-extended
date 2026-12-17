package sandbox

import (
	"bufio"
	"os"
	"strconv"
	"strings"

	llsyscall "github.com/landlock-lsm/go-landlock/landlock/syscall"
)

// Probe reports which protections this kernel and container offer. It only reads; npme calls it once at start.
func Probe() Protections {
	p := Protections{AppArmor: "none"}
	if abi, err := llsyscall.LandlockGetABIVersion(); err == nil && abi > 0 {
		p.LandlockABI = abi
		p.FS = abi >= 1
		p.Net = abi >= 4
		p.IoctlDev = abi >= 5
		p.Scope = abi >= 6
		p.UDP = abi >= 10
	}
	status := statusFields("/proc/self/status")
	// Filter support: npme already runs under a filter (mode 2, Docker's default profile), or the kernel reports
	// Seccomp_filters (CONFIG_SECCOMP_FILTER). The Seccomp field alone only means CONFIG_SECCOMP.
	_, filters := status["Seccomp_filters"]
	p.Seccomp = status["Seccomp"] == "2" || filters
	p.NoNewPrivs = status["NoNewPrivs"] == "1"
	for _, f := range []string{"/proc/self/attr/apparmor/current", "/proc/self/attr/current"} {
		if name, mode, ok := appArmorProfile(readTrimmed(f)); ok {
			p.AppArmor, p.AppArmorEnforce = name, mode == "enforce"
			break
		}
	}
	if mem, err := os.ReadFile("/sys/fs/cgroup/memory.max"); err == nil {
		p.CgroupV2 = true
		_, err := strconv.ParseUint(strings.TrimSpace(string(mem)), 10, 64)
		p.MemoryLimit = err == nil // "max" = no limit
	}
	return p
}

// appArmorProfile returns the profile name and mode of an AppArmor label ("docker-default (enforce)", "x (complain)"
// or "unconfined" without a mode). Other labels (an SELinux context in attr/current, an empty or unreadable file) are
// not AppArmor.
func appArmorProfile(label string) (name, mode string, ok bool) {
	label = strings.TrimRight(label, "\x00\n ")
	if label == "unconfined" {
		return label, "", true
	}
	name, mode, ok = strings.Cut(label, " (")
	if !ok || name == "" || !strings.HasSuffix(mode, ")") {
		return "", "", false
	}
	return name, strings.TrimSuffix(mode, ")"), true
}

func statusFields(path string) map[string]string {
	m := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return m
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), ":"); ok {
			m[k] = strings.TrimSpace(v)
		}
	}
	return m
}

func readTrimmed(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
