package sandbox

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	llsyscall "github.com/landlock-lsm/go-landlock/landlock/syscall"
	"golang.org/x/sys/unix"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/privdrop"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// The test binary is launcher and app at once: "sandbox-exec" runs the launcher, NPME_TEST_ACTION one attempt of
// an app inside the sandbox.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "sandbox-exec" {
		os.Exit(ExecMain(os.Args[2:]))
	}
	if action := os.Getenv("NPME_TEST_ACTION"); action != "" {
		os.Exit(testAction(action, os.Getenv("NPME_TEST_ARG")))
	}
	os.Exit(m.Run())
}

// testAction runs one attempt inside the sandbox and prints "result=ok" or "result=<errno name>".
func testAction(action, arg string) int {
	kind, _, _ := strings.Cut(action, "-")
	var err error
	switch kind {
	case "read":
		var f *os.File
		if f, err = os.Open(arg); err == nil {
			f.Close()
		}
	case "bind":
		var l net.Listener
		if l, err = net.Listen("tcp", arg); err == nil {
			l.Close()
		}
	case "connect":
		var c net.Conn
		if c, err = net.DialTimeout("tcp", arg, 5*time.Second); err == nil {
			c.Close()
		}
	case "udp":
		var c net.Conn
		if c, err = net.Dial("udp", arg); err == nil {
			_, err = c.Write([]byte("ping"))
			c.Close()
		}
	case "abstract":
		var c net.Conn
		if c, err = net.Dial("unix", arg); err == nil {
			c.Close()
		}
	case "ptrace":
		pid, _ := strconv.Atoi(arg)
		if err = unix.PtraceAttach(pid); err == nil {
			_ = unix.PtraceDetach(pid)
		}
	case "kill":
		pid, _ := strconv.Atoi(arg)
		err = unix.Kill(pid, unix.SIGTERM)
	case "mptcp":
		var fd int
		if fd, err = unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 262); err == nil {
			unix.Close(fd)
		}
	case "userns":
		err = unix.Unshare(unix.CLONE_NEWUSER)
	case "link":
		err = os.Link(arg, arg+".link")
	case "cat":
		var b []byte
		if b, err = os.ReadFile(arg); err == nil {
			fmt.Printf("content=%s\n", b)
		}
	case "status":
		st := statusFields("/proc/self/status")
		var lim unix.Rlimit
		_ = unix.Getrlimit(unix.RLIMIT_NPROC, &lim)
		fmt.Printf("CapEff=%s\nNoNewPrivs=%s\nSeccomp=%s\noom=%s\nnproc=%d\n", st["CapEff"], st["NoNewPrivs"],
			st["Seccomp"], readTrimmed("/proc/self/oom_score_adj"), lim.Cur)
	case "fds":
		entries, _ := os.ReadDir("/proc/self/fd")
		for _, e := range entries {
			target, _ := os.Readlink("/proc/self/fd/" + e.Name())
			fmt.Printf("fd %s %s\n", e.Name(), target)
		}
	case "sleep":
		time.Sleep(time.Minute)
	default:
		err = fmt.Errorf("unknown action %q", action)
	}
	result := "ok"
	if errno := syscall.Errno(0); errors.As(err, &errno) {
		result = unix.ErrnoName(errno)
	} else if err != nil {
		result = "error: " + err.Error()
	}
	fmt.Println("result=" + result)
	return 0
}

const (
	testData    = "/tmp/data"
	npmeID      = 10001
	uidA, uidB  = 200001, 200002
	portOwn     = 20001
	portAllowed = 20100
	portAdmin   = 18081
	portUDP     = 20200
)

type runResult struct {
	code           int
	stdout, stderr string
}

// TestSandbox needs a real kernel and root with exactly the apps-mode capabilities: run it with make test-sandbox.
// It drops to uid 10001 like npme in apps mode and starts the test binary as app uids through Command.
func TestSandbox(t *testing.T) {
	if os.Getenv("NPME_TEST_SANDBOX") != "1" {
		t.Skip("real-kernel test: run it with make test-sandbox")
	}
	if os.Geteuid() != 0 {
		t.Fatal("NPME_TEST_SANDBOX=1 needs root (make test-sandbox runs the test binary with --user 0:0)")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	selfDir := filepath.Dir(self) // /t: the container's /tmp is noexec
	abi, err := llsyscall.LandlockGetABIVersion()
	if err != nil {
		abi = 0
	}
	t.Logf("landlock ABI %d", abi)

	must(t, os.Mkdir(testData, 0o711))
	must(t, os.Chmod(testData, 0o711))
	must(t, os.Chown(testData, npmeID, npmeID))
	if _, err := privdrop.ToDataOwner(testData, privdrop.AppCaps); err != nil {
		t.Fatalf("drop: %v", err)
	}
	must(t, os.WriteFile(testData+"/config.db", []byte("not for apps"), 0o600))
	must(t, os.Mkdir(testData+"/apps", 0o711))
	a := makeApp(t, "a", uidA, map[string]string{
		"data/x": "own", "tmp/f1": "1", "tmp/sub/f2": "22", "tmp/sub/ro/f3": "333",
	}, "tmp/sub/ro")
	b := makeApp(t, "b", uidB, map[string]string{"data/secret": "secret"})

	run := func(t *testing.T, s Spec, stdin *os.File) runResult {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd, start, err := Command(ctx, self, s)
		if err != nil {
			t.Fatalf("Command: %v", err)
		}
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		if stdin != nil {
			cmd.Stdin = stdin
		}
		if err := start(); err != nil {
			t.Fatalf("start: %v", err)
		}
		if err := cmd.Wait(); err != nil && !errors.As(err, new(*exec.ExitError)) {
			t.Fatalf("wait: %v", err)
		}
		return runResult{cmd.ProcessState.ExitCode(), out.String(), errOut.String()}
	}
	limits := Limits{NProc: 256, NoFile: 1024, FSizeBytes: 1 << 30}
	appSpec := func(action, arg string) Spec {
		return Spec{
			Mode: ModeRun, UID: uidA, GID: uidA, Dir: a + "/home",
			Argv: []string{self}, Env: []string{"NPME_TEST_ACTION=" + action, "NPME_TEST_ARG=" + arg},
			RODirs: []string{selfDir}, RWDirs: []string{a + "/data", a + "/home", a + "/tmp"},
			BindPort: portOwn, ConnectPorts: []int{portAllowed}, Limits: limits, OOMScoreAdj: 800,
		}
	}

	// Targets outside the sandbox: the admin port, an allowed port, an abstract socket and a sibling process of A.
	for _, port := range []int{portAdmin, portAllowed} {
		var lc net.ListenConfig
		lc.SetMultipathTCP(false)
		l, err := lc.Listen(context.Background(), "tcp", fmt.Sprintf("127.0.0.1:%d", port))
		must(t, err)
		defer l.Close()
	}
	abstract, err := net.Listen("unix", "@npme-test")
	must(t, err)
	defer abstract.Close()
	sibling, startSibling, err := Command(context.Background(), self, appSpec("sleep", ""))
	must(t, err)
	must(t, startSibling())
	defer func() {
		_ = sibling.Process.Kill()
		_ = sibling.Wait()
	}()

	cases := []struct {
		name, arg, want string
		minABI          int
	}{
		{"read-other", b + "/data/secret", "EACCES", 0},
		{"read-config", testData + "/config.db", "EACCES", 0},
		{"read-own", a + "/data/x", "ok", 0},
		{"bind-other", fmt.Sprintf("127.0.0.1:%d", portOwn+1), "EACCES", 4},
		{"bind-own", fmt.Sprintf("127.0.0.1:%d", portOwn), "ok", 0},
		{"connect-admin", fmt.Sprintf("127.0.0.1:%d", portAdmin), "EACCES", 4},
		{"connect-allowed", fmt.Sprintf("127.0.0.1:%d", portAllowed), "ok", 0},
		{"ptrace", strconv.Itoa(sibling.Process.Pid), "EPERM", 0},
		{"kill-npme", strconv.Itoa(os.Getpid()), "EPERM", 0},
		{"abstract", "@npme-test", "EPERM", 6},
		{"mptcp", "", "EPERM", 0},
		{"userns", "", "EPERM", 0},
		{"link", a + "/data/x", "EPERM", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if abi < c.minABI {
				t.Logf("skipped: landlock ABI <%d", c.minABI)
				return
			}
			r := run(t, appSpec(c.name, c.arg), nil)
			if r.code != 0 || !strings.Contains(r.stdout, "result="+c.want+"\n") {
				t.Errorf("exit %d, stdout %q, stderr %q; want result=%s", r.code, r.stdout, r.stderr, c.want)
			}
		})
	}

	t.Run("udp", func(t *testing.T) {
		// Landlock restricts UDP from ABI 10 on (DNS port 53 only). Below ABI 10 an app can send datagrams to any
		// port (README "Known limits"); seccomp cannot read the destination address, so it cannot close this gap
		// without breaking DNS.
		pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", portUDP))
		must(t, err)
		defer pc.Close()
		want, wantDelivered := "ok", true
		if abi >= 10 {
			want, wantDelivered = "EACCES", false
		}
		r := run(t, appSpec("udp", fmt.Sprintf("127.0.0.1:%d", portUDP)), nil)
		if r.code != 0 || !strings.Contains(r.stdout, "result="+want+"\n") {
			t.Errorf("udp to %d: exit %d, stdout %q, stderr %q; want result=%s", portUDP, r.code, r.stdout, r.stderr, want)
		}
		must(t, pc.SetReadDeadline(time.Now().Add(2*time.Second)))
		buf := make([]byte, 16)
		n, _, err := pc.ReadFrom(buf)
		delivered := err == nil && string(buf[:n]) == "ping"
		t.Logf("landlock ABI %d: an app's UDP datagram to port %d delivered=%v", abi, portUDP, delivered)
		if delivered != wantDelivered {
			t.Errorf("delivered=%v, want %v", delivered, wantDelivered)
		}
		if r := run(t, appSpec("udp", "127.0.0.1:53"), nil); r.code != 0 || !strings.Contains(r.stdout, "result=ok\n") {
			t.Errorf("udp to 53: exit %d, stdout %q, stderr %q; want result=ok", r.code, r.stdout, r.stderr)
		}
	})

	t.Run("status", func(t *testing.T) {
		r := run(t, appSpec("status", ""), nil)
		for _, want := range []string{"CapEff=0000000000000000", "NoNewPrivs=1", "Seccomp=2", "oom=800", "nproc=256"} {
			if !strings.Contains(r.stdout, want+"\n") {
				t.Errorf("stdout %q misses %q (exit %d, stderr %q)", r.stdout, want, r.code, r.stderr)
			}
		}
		onOff := map[bool]string{true: "on", false: "off"}
		want := fmt.Sprintf("%slandlock=%d fs=%s net=%s scope=%s seccomp=on", StatusPrefix, abi, onOff[abi >= 1],
			onOff[abi >= 4], onOff[abi >= 6])
		if first, _, _ := strings.Cut(r.stderr, "\n"); first != want {
			t.Errorf("first stderr line %q, want %q", first, want)
		}
	})

	t.Run("fds", func(t *testing.T) {
		// A descriptor npme opened without close-on-exec is inherited by the launcher; the app must not get it.
		leak, err := syscall.Open(testData+"/config.db", syscall.O_RDONLY, 0)
		must(t, err)
		defer syscall.Close(leak)
		r := run(t, appSpec("fds", ""), nil)
		var extra []string
		for line := range strings.Lines(r.stdout) {
			fields := strings.Fields(line)
			if len(fields) != 3 || fields[0] != "fd" {
				continue
			}
			n, _ := strconv.Atoi(fields[1])
			// The app's own Go runtime opens the poller, the cgroup CPU limit and the /proc/self/fd folder.
			if n <= 2 || strings.HasPrefix(fields[2], "anon_inode:") || strings.HasPrefix(fields[2], "/sys/fs/cgroup/") ||
				strings.HasSuffix(fields[2], "/fd") {
				continue
			}
			extra = append(extra, strings.TrimSpace(line))
		}
		if r.code != 0 || len(extra) != 0 {
			t.Errorf("exit %d, extra descriptors %q (fd %d leaked by the test), stderr %q", r.code, extra, leak, r.stderr)
		}
	})

	extract := func(t *testing.T, vid string, files map[string]string) (string, runResult) {
		t.Helper()
		vdir := a + "/versions/" + vid
		// mkdir → chmod → chown: after the chown npme (no CAP_FOWNER) cannot chmod; chown keeps setgid on folders.
		must(t, os.Mkdir(vdir, 0o750))
		must(t, os.Chmod(vdir, os.ModeSetgid|0o750))
		must(t, os.Chown(vdir, uidA, npmeID))
		archive := tarGz(t, files)
		defer archive.Close()
		return vdir, run(t, Spec{
			Mode: ModeExtract, UID: uidA, GID: uidA, RODirs: []string{selfDir},
			ExtractDst: vdir + "/app", ExtractLimits: sites.DefaultLimits, Limits: limits, OOMScoreAdj: 1000,
		}, archive)
	}
	t.Run("extract", func(t *testing.T) {
		vdir, r := extract(t, "v1", map[string]string{"index.html": "<h1>v1</h1>", "css/a.css": "a{}"})
		if r.code != 0 || !strings.Contains(r.stdout, `"files":2`) {
			t.Fatalf("exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
		}
		if uid := ownerOf(t, vdir+"/app/index.html"); uid != uidA {
			t.Errorf("index.html owned by %d, want %d", uid, uidA)
		}
	})
	t.Run("extract top folder", func(t *testing.T) {
		vdir, r := extract(t, "v2", map[string]string{"site/index.html": "<h1>v2</h1>"})
		if r.code != 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
		}
		if uid := ownerOf(t, vdir+"/app/index.html"); uid != uidA {
			t.Errorf("index.html owned by %d, want %d", uid, uidA)
		}
	})
	t.Run("extract escape", func(t *testing.T) {
		vdir, r := extract(t, "v3", map[string]string{"index.html": "x", "../escape": "x"})
		if r.code != ExitMode {
			t.Fatalf("exit %d, want %d (stdout %q, stderr %q)", r.code, ExitMode, r.stdout, r.stderr)
		}
		if entries, err := os.ReadDir(vdir); err != nil || len(entries) != 0 {
			t.Errorf("version dir: %v, %v; want empty", entries, err)
		}
		if _, err := os.Lstat(a + "/versions/escape"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("escape: %v, want not exist", err)
		}
	})

	t.Run("extract laravel", func(t *testing.T) {
		// The top storage folder of a Laravel app moves to <app>/data/storage once; later versions link to it.
		laravel := func(vid, content string) runResult {
			vdir := a + "/versions/" + vid
			must(t, os.Mkdir(vdir, 0o750))
			must(t, os.Chmod(vdir, os.ModeSetgid|0o750))
			must(t, os.Chown(vdir, uidA, npmeID))
			archive := tarGz(t, map[string]string{"artisan": "<?php", "public/index.php": "<?php", "storage/app/public/x.txt": content})
			defer archive.Close()
			r := run(t, Spec{
				Mode: ModeExtract, UID: uidA, GID: uidA, RODirs: []string{selfDir}, ExtractDst: vdir + "/app",
				ExtractLimits: sites.AppLimits, KeepStorage: a + "/data/storage", Limits: limits, OOMScoreAdj: 1000,
			}, archive)
			if r.code != 0 {
				t.Fatalf("%s: exit %d, stdout %q, stderr %q", vid, r.code, r.stdout, r.stderr)
			}
			if target, err := os.Readlink(vdir + "/app/storage"); err != nil || target != a+"/data/storage" {
				t.Fatalf("%s: storage link %q %v", vid, target, err)
			}
			return r
		}
		laravel("l1", "first")
		laravel("l2", "second")
		r := run(t, appSpec("cat", a+"/versions/l2/app/storage/app/public/x.txt"), nil)
		if !strings.Contains(r.stdout, "content=first\n") {
			t.Errorf("kept storage: exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
		}
	})

	t.Run("backup pack and restore merge", func(t *testing.T) {
		// P18: a backup packs the data folder as the app uid; a restore extracts it next to the data and merges it up.
		r := run(t, Spec{Mode: ModePack, UID: uidA, GID: uidA, RODirs: []string{selfDir}, Dir: a + "/data", Target: a + "/data",
			PackSkipGone: true, Limits: limits, OOMScoreAdj: 1000}, nil)
		if r.code != 0 {
			t.Fatalf("pack: exit %d, stderr %q", r.code, r.stderr)
		}
		names := map[string]bool{}
		tr := tar.NewReader(strings.NewReader(r.stdout))
		for {
			h, err := tr.Next()
			if err != nil {
				break
			}
			names[h.Name] = true
		}
		if !names["x"] {
			t.Errorf("pack names %v, want x", names)
		}
		archive := tarGz(t, map[string]string{"restored.txt": "r", "db/app.sqlite": "db"})
		defer archive.Close()
		r = run(t, Spec{Mode: ModeExtract, UID: uidA, GID: uidA, RODirs: []string{selfDir}, ExtractDst: a + "/data/.npme-restore",
			ExtractLimits: sites.Limits{MaxFiles: 100, MaxBytes: 1 << 20, Symlinks: true, KeepExec: true, NoStrip: true},
			ExtractMerge:  true, Limits: limits, OOMScoreAdj: 1000}, archive)
		if r.code != 0 {
			t.Fatalf("merge: exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
		}
		// npme cannot look into the app's 0700 data folder: the app reads it
		for p, want := range map[string]string{"/data/restored.txt": "content=r\n", "/data/db/app.sqlite": "content=db\n", "/data/x": "content=own\n"} {
			if r := run(t, appSpec("cat", a+p), nil); !strings.Contains(r.stdout, want) {
				t.Errorf("%s: exit %d, stdout %q, stderr %q", p, r.code, r.stdout, r.stderr)
			}
		}
		if r := run(t, appSpec("cat", a+"/data/.npme-restore/restored.txt"), nil); strings.Contains(r.stdout, "content=") {
			t.Errorf(".npme-restore is still there: %q", r.stdout)
		}
	})

	t.Run("clean", func(t *testing.T) {
		goMode := func(mode Mode) runResult {
			return run(t, Spec{Mode: mode, UID: uidA, GID: uidA, RODirs: []string{selfDir}, Target: a + "/tmp",
				Limits: limits, OOMScoreAdj: 1000}, nil)
		}
		if r := goMode(ModeDU); r.code != 0 || !strings.Contains(r.stdout, `{"bytes":6,"files":3}`) {
			t.Fatalf("du before: exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
		}
		if r := goMode(ModeClean); r.code != 0 {
			t.Fatalf("clean: exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
		}
		if r := goMode(ModeDU); r.code != 0 || !strings.Contains(r.stdout, `{"bytes":0,"files":0}`) {
			t.Errorf("du after: exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
		}
		if fi, err := os.Stat(a + "/tmp"); err != nil || !fi.IsDir() {
			t.Errorf("tmp: %v; want the folder to stay", err)
		}
	})
}

// makeApp creates <data>/apps/<name> (0711) with data, home, tmp (0700), versions (0711) and files, and gives
// data, home and tmp with their content to uid; readOnly folders get mode 0500.
func makeApp(t *testing.T, name string, uid int, files map[string]string, readOnly ...string) string {
	t.Helper()
	dir := testData + "/apps/" + name
	for _, d := range []string{"", "/data", "/home", "/tmp", "/versions"} {
		must(t, os.Mkdir(dir+d, 0o700))
	}
	must(t, os.Chmod(dir, 0o711))
	must(t, os.Chmod(dir+"/versions", 0o711))
	for p, content := range files {
		must(t, os.MkdirAll(filepath.Dir(dir+"/"+p), 0o700))
		must(t, os.WriteFile(dir+"/"+p, []byte(content), 0o600))
	}
	for _, p := range readOnly {
		must(t, os.Chmod(dir+"/"+p, 0o500))
	}
	// Children first: after a folder's chown uid 10001 can no longer enter it.
	var paths []string
	for _, d := range []string{"/data", "/home", "/tmp"} {
		must(t, filepath.WalkDir(dir+d, func(p string, _ fs.DirEntry, err error) error {
			paths = append(paths, p)
			return err
		}))
	}
	for _, p := range slices.Backward(paths) {
		must(t, os.Lchown(p, uid, uid))
	}
	return dir
}

// tarGz writes a tar.gz with files into a temporary file and returns it positioned at its start.
func tarGz(t *testing.T, files map[string]string) *os.File {
	t.Helper()
	f, err := os.CreateTemp("", "archive-*.tar.gz")
	must(t, err)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		must(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}))
		_, err := tw.Write([]byte(content))
		must(t, err)
	}
	must(t, tw.Close())
	must(t, gz.Close())
	_, err = f.Seek(0, 0)
	must(t, err)
	return f
}

func ownerOf(t *testing.T, path string) int {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return int(fi.Sys().(*syscall.Stat_t).Uid)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
