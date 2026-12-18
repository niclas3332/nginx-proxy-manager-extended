package apps

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/privdrop"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// The test binary is launcher and app at once: "sandbox-exec" runs the launcher, NPME_TEST_ACTION one part of the
// process tree of TestStopApp.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "sandbox-exec" {
		os.Exit(sandbox.ExecMain(os.Args[2:]))
	}
	if action := os.Getenv("NPME_TEST_ACTION"); action != "" {
		os.Exit(testAction(action))
	}
	os.Exit(m.Run())
}

// testAction builds the process tree of TestStopApp inside the sandbox:
// stop-tree (the instance, dies on SIGTERM) → spawn-daemon (exits at once) → sleep in its own session (daemonized,
// reparented away from the instance), and stop-tree → ignore-term (same process group, ignores SIGTERM).
func testAction(action string) int {
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	child := func(action string) *exec.Cmd {
		cmd := exec.Command(self)
		cmd.Env = []string{"NPME_TEST_ACTION=" + action}
		return cmd
	}
	switch action {
	case "stop-tree":
		x := child("spawn-daemon")
		x.Stderr = os.Stderr
		if err := x.Run(); err != nil {
			fmt.Fprintln(os.Stderr, "spawn-daemon:", err)
			return 1
		}
		s := child("ignore-term")
		out, err := s.StdoutPipe()
		if err == nil {
			err = s.Start()
		}
		if err == nil {
			_, err = bufio.NewReader(out).ReadString('\n') // SIGTERM is ignored from here on
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "ignore-term:", err)
			return 1
		}
		fmt.Println("ready")
		time.Sleep(5 * time.Minute)
	case "spawn-daemon":
		d := child("sleep")
		d.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		d.Stderr = os.Stderr // keeps the log pipe open like a real daemon
		if err := d.Start(); err != nil {
			fmt.Fprintln(os.Stderr, "sleep:", err)
			return 1
		}
	case "ignore-term":
		signal.Ignore(syscall.SIGTERM)
		fmt.Println("ignoring")
		time.Sleep(5 * time.Minute)
	case "setsid-child":
		d := child("sleep")
		d.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := d.Start(); err != nil {
			fmt.Fprintln(os.Stderr, "sleep:", err)
			return 1
		}
		fmt.Println("ready")
		time.Sleep(5 * time.Minute)
	case "sleep":
		time.Sleep(5 * time.Minute)
	default:
		fmt.Fprintf(os.Stderr, "unknown action %q\n", action)
		return 1
	}
	return 0
}

// TestStopApp needs a real kernel and root with exactly the apps-mode capabilities: run it with make test-sandbox.
// It drops to uid 10001 like npme in apps mode and runs the test binary as app uid 200001 through the Runner.
func TestStopApp(t *testing.T) {
	if os.Getenv("NPME_TEST_SANDBOX") != "1" {
		t.Skip("real-kernel test: run it with make test-sandbox")
	}
	if os.Geteuid() != 0 {
		t.Fatal("NPME_TEST_SANDBOX=1 needs root (make test-sandbox runs the test binary with --user 0:0)")
	}
	const (
		data   = "/tmp/data"
		npme   = 10001
		appUID = 200001
	)
	self, err := os.Executable()
	must(t, err)
	must(t, os.Mkdir(data, 0o711))
	must(t, os.Chmod(data, 0o711))
	must(t, os.Chown(data, npme, npme))
	if _, err := privdrop.ToDataOwner(data, privdrop.AppCaps); err != nil {
		t.Fatalf("drop: %v", err)
	}

	l := Layout{AppsDir: data + "/apps", RunDir: data + "/run", RuntimesDir: data + "/runtimes", GID: npme}
	runtimeDir := l.RuntimesDir + "/node/26.15.0"
	must(t, os.Mkdir(l.AppsDir, 0o711))
	must(t, os.MkdirAll(runtimeDir, 0o755))
	a := App{ID: "app1", Name: "stoptest", UID: appUID, Runtime: RuntimeNode, Config: DefaultConfig(RuntimeNode)}
	a.Config.StartCommand = "exec " + self
	must(t, l.Ensure(a))
	must(t, l.NewVersionDir(a, "v1"))
	vdir := l.VersionDir(a.ID, "v1")
	fi, err := os.Stat(vdir)
	must(t, err)
	if st := fi.Sys().(*syscall.Stat_t); fi.Mode()&os.ModeSetgid == 0 || fi.Mode().Perm() != 0o750 || st.Uid != appUID || st.Gid != npme {
		t.Fatalf("version dir: mode %v, owner %d:%d", fi.Mode(), st.Uid, st.Gid)
	}

	r := &Runner{Self: self, Layout: l, Logs: NewLogStore(l.LogsDir, time.Now), Log: slog.New(slog.NewTextHandler(t.Output(), nil)),
		ExtraRODirs: []string{filepath.Dir(self)}}
	ctx := context.Background()

	lim := sites.AppLimits
	lim.RootFile = "package.json"
	archive := packageArchive(t)
	var out bytes.Buffer
	exit, err := r.RunMode(ctx, a, sandbox.Spec{Mode: sandbox.ModeExtract, ExtractDst: vdir + "/app", ExtractLimits: lim}, archive, &out)
	if err != nil || exit.Code != 0 || !strings.Contains(out.String(), `"files":1`) {
		t.Fatalf("extract: %+v, %v, output %q", exit, err, out.String())
	}

	inst, err := r.Start(ctx, a, Version{ID: "v1", AppID: a.ID}, runtimeDir, 20001, []string{"NPME_TEST_ACTION=stop-tree"}, l.Dirs(a, "v1"))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitReady(t, r, a.ID, 1)

	began := time.Now()
	exit = inst.Stop(time.Second)
	if exit.Signal != "SIGTERM" {
		t.Errorf("Stop: %+v, want the instance ended by SIGTERM", exit)
	}
	if d := time.Since(began); d < time.Second {
		t.Errorf("Stop returned after %v: the group member ignoring SIGTERM was not given the timeout", d)
	}
	// Only the daemonized process is left: it is neither in the group nor a descendant of the instance.
	if pids := uidProcs(t, appUID, false); len(pids) != 1 {
		t.Fatalf("after Stop uid %d has processes %v, want only the daemon", appUID, pids)
	}
	killed, err := r.SweepUID(appUID)
	if err != nil || killed != 1 {
		t.Errorf("SweepUID: killed %d, %v; want 1", killed, err)
	}
	// The test binary is PID 1 of the container (tini in production): it reaps the orphans.
	if os.Getpid() == 1 {
		for {
			if pid, err := unix.Wait4(-1, nil, unix.WNOHANG, nil); pid <= 0 || err != nil {
				break
			}
		}
	}
	if pids := uidProcs(t, appUID, true); len(pids) != 0 {
		t.Errorf("uid %d still has processes %v", appUID, pids)
	}
	select {
	case e := <-inst.Done():
		if e.Signal != "SIGTERM" || e.Code != -1 {
			t.Errorf("Done: %+v, want SIGTERM", e)
		}
	case <-time.After(5 * time.Second):
		t.Error("Done did not report the exit")
	}

	// A child in its own session (setsid) while the instance runs: a zero-downtime deploy stops only the old
	// instance (no uid sweep), so Stop itself must end it, also when everything ends on SIGTERM.
	inst, err = r.Start(ctx, a, Version{ID: "v1", AppID: a.ID}, runtimeDir, 20001, []string{"NPME_TEST_ACTION=setsid-child"}, l.Dirs(a, "v1"))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitReady(t, r, a.ID, 2)
	began = time.Now()
	inst.Stop(5 * time.Second)
	if d := time.Since(began); d >= 5*time.Second {
		t.Errorf("Stop took %v: SIGTERM should have ended everything", d)
	}
	if pids := uidProcs(t, appUID, false); len(pids) != 0 {
		t.Errorf("after Stop uid %d has processes %v, want none (the setsid child belongs to the instance)", appUID, pids)
	}
}

// waitReady waits until the app's stdout has logged "ready" n times.
func waitReady(t *testing.T, r *Runner, appID string, n int) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		count := 0
		for _, l := range r.Logs.Tail(appID, 100, "stdout", time.Time{}) {
			if l.Text == "ready" {
				count++
			}
		}
		if count >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the app did not get ready; logs %+v", r.Logs.Tail(appID, 20, "", time.Time{}))
		}
	}
}

// uidProcs lists the pids in /proc whose real uid is uid; zombies only when withZombies.
func uidProcs(t *testing.T, uid int, withZombies bool) []int {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	must(t, err)
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			continue
		}
		var realUID int
		var zombie bool
		for line := range strings.Lines(string(status)) {
			if v, ok := strings.CutPrefix(line, "Uid:"); ok {
				realUID, _ = strconv.Atoi(strings.Fields(v)[0])
			}
			if v, ok := strings.CutPrefix(line, "State:"); ok {
				zombie = strings.HasPrefix(strings.TrimSpace(v), "Z")
			}
		}
		if realUID == uid && (withZombies || !zombie) {
			pids = append(pids, pid)
		}
	}
	return pids
}

// packageArchive writes a tar.gz with a package.json into a temporary file positioned at its start.
func packageArchive(t *testing.T) *os.File {
	t.Helper()
	f, err := os.CreateTemp("", "app-*.tar.gz")
	must(t, err)
	t.Cleanup(func() { f.Close() })
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	content := `{"name":"stoptest"}`
	must(t, tw.WriteHeader(&tar.Header{Name: "package.json", Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}))
	_, err = tw.Write([]byte(content))
	must(t, err)
	must(t, tw.Close())
	must(t, gz.Close())
	_, err = f.Seek(0, 0)
	must(t, err)
	return f
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
