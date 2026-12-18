package privdrop

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestDropClaimDataDir needs a real kernel and root with CHOWN (make test-sandbox). It runs before TestDrop (file
// order), which switches the whole process away from root.
func TestDropClaimDataDir(t *testing.T) {
	if os.Getenv("NPME_TEST_SANDBOX") != "1" {
		t.Skip("real-kernel test: run it with make test-sandbox")
	}
	owner := func(p string) (uint32, uint32) {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		return st.Uid, st.Gid
	}
	data := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(filepath.Join(data, "certs", "inner"), 0o700); err != nil {
		t.Fatal(err)
	}
	// root has no DAC_OVERRIDE here: after the chown it reaches (and the cleanup removes) entries as "other"
	for _, d := range []string{data, filepath.Join(data, "certs")} {
		if err := os.Chmod(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(data, "npme.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(data, "link")); err != nil {
		t.Fatal(err)
	}
	claimed, err := ClaimDataDir(data, 99, 100)
	if err != nil || !claimed {
		t.Fatalf("ClaimDataDir = %v, %v; want true", claimed, err)
	}
	for _, p := range []string{data, filepath.Join(data, "certs"), filepath.Join(data, "npme.db"), filepath.Join(data, "link")} {
		if u, g := owner(p); u != 99 || g != 100 {
			t.Errorf("%s: %d:%d, want 99:100", p, u, g)
		}
	}
	if u, g := owner(filepath.Join(data, "certs", "inner")); u != 0 || g != 0 {
		t.Errorf("nested folder: %d:%d, want 0:0 (never recursive)", u, g)
	}
	if u, _ := owner("/etc/passwd"); u != 0 {
		t.Errorf("the link target was changed: uid %d", u)
	}
	// a folder of another owner is left alone
	claimed, err = ClaimDataDir(data, 1000, 1000)
	if err != nil || claimed {
		t.Fatalf("second ClaimDataDir = %v, %v; want false", claimed, err)
	}
	if u, g := owner(data); u != 99 || g != 100 {
		t.Errorf("data after the second claim: %d:%d, want 99:100", u, g)
	}
	// a missing folder is created and claimed
	fresh := filepath.Join(t.TempDir(), "fresh")
	if claimed, err := ClaimDataDir(fresh, 99, 100); err != nil || !claimed {
		t.Fatalf("ClaimDataDir(missing) = %v, %v", claimed, err)
	}
	if u, g := owner(fresh); u != 99 || g != 100 {
		t.Errorf("fresh: %d:%d, want 99:100", u, g)
	}
}
