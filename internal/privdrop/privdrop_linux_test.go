package privdrop

import (
	"errors"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestDrop needs a real kernel and root with exactly the apps-mode capabilities: run it with make test-sandbox.
// The drop cannot be undone, so it is the only test of this package that changes the process.
func TestDrop(t *testing.T) {
	if os.Getenv("NPME_TEST_SANDBOX") != "1" {
		t.Skip("real-kernel test: run it with make test-sandbox")
	}
	if os.Geteuid() != 0 {
		t.Fatal("NPME_TEST_SANDBOX=1 needs root (make test-sandbox runs the test binary with --user 0:0)")
	}

	t.Run("data owned by root", func(t *testing.T) {
		if _, err := ToDataOwner(t.TempDir(), AppCaps); !errors.Is(err, ErrDataOwnedByRoot) {
			t.Fatalf("err = %v, want ErrDataOwnedByRoot", err)
		}
	})

	const data = "/tmp/data"
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(data, 10001, 10001); err != nil {
		t.Fatal(err)
	}

	// A thread that exists before the drop must be switched too. The test goroutine keeps its own thread, so the
	// other goroutine runs on a different one.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	type threadState struct {
		uid int
		eff uint64
		err error
	}
	ready, check, report := make(chan struct{}), make(chan struct{}), make(chan threadState)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
		close(ready)
		<-check
		eff, err := capsOf("/proc/thread-self/status", "CapEff")
		report <- threadState{os.Getuid(), eff, err}
	}()
	<-ready

	res, err := ToDataOwner(data, AppCaps)
	if err != nil {
		t.Fatalf("ToDataOwner: %v", err)
	}
	if want := (Result{UID: 10001, GID: 10001, Caps: AppCaps}); !reflect.DeepEqual(res, want) {
		t.Fatalf("result = %+v, want %+v", res, want)
	}
	close(check)
	if st := <-report; st.err != nil || st.uid != 10001 || st.eff != 0xe1 {
		t.Errorf("other thread: uid %d, CapEff %#x, err %v; want uid 10001, CapEff 0xe1", st.uid, st.eff, st.err)
	}
	if eff, err := EffectiveCaps(); err != nil || eff != 0xe1 {
		t.Errorf("EffectiveCaps = %#x, %v; want 0xe1", eff, err)
	}
	if d, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err != nil || d != 0 {
		t.Errorf("dumpable = %d, %v; want 0", d, err)
	}

	// A program started after the drop has no capabilities.
	out, err := exec.Command("/bin/sh", "-c", "grep CapEff /proc/self/status").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "0000000000000000") {
		t.Errorf("child: %q, %v; want CapEff 0000000000000000", out, err)
	}

	if _, err := ToDataOwner(data, AppCaps); !errors.Is(err, ErrNotRoot) {
		t.Errorf("second drop: err = %v, want ErrNotRoot", err)
	}
}
