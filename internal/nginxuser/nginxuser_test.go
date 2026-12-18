package nginxuser

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestPlan pins what nginx gets in apps mode: read access to config and certificates, traverse on socket and marker
// folders, its own temp folder, and nothing else of the data folder.
func TestPlan(t *testing.T) {
	plan := Plan(Paths{
		RunDir: "/run/npme", TempDir: "/run/npme/nginx", NginxDir: "/data/nginx", CertsDir: "/data/certs", ACMEDir: "/data/acme",
		SocketDirs: []string{"/run/npme/log", "/run/npme/log"}, Sockets: []string{"/run/npme/log/access.sock"},
		MarkerDirs: []string{"/run/npme/blocks", ""},
	})
	want := []Entry{
		{"/run/npme", Traverse, false, false},
		{"/run/npme/nginx", WriteDir, false, false},
		{"/data/nginx", ReadDir, true, false},
		{"/data/certs", ReadDir, true, false},
		{"/data/acme", ReadDir, false, false},
		{"/run/npme/log", Traverse, false, false},
		{"/run/npme/log", Traverse, false, false},
		{"/run/npme/log/access.sock", Socket, false, false},
		{"/run/npme/blocks", Traverse, false, true},
	}
	if !slices.Equal(plan, want) {
		t.Fatalf("plan:\n got %v\nwant %v", plan, want)
	}
	for _, e := range plan {
		for _, closed := range []string{"/data/npme.db", "/data/apps", "/data/backups", "/data/tls", "/data"} {
			if e.Path == closed {
				t.Errorf("plan opens %s to nginx", closed)
			}
		}
	}
	modes := map[Access]os.FileMode{Traverse: 0o710, ReadDir: 0o750, ReadFile: 0o640, Socket: 0o660, WriteDir: 0o770}
	for a, m := range modes {
		if a.Mode() != m {
			t.Errorf("access %d: mode %o, want %o", a, a.Mode(), m)
		}
	}
	// no access for others, ever
	for a := range modes {
		if a.Mode()&0o007 != 0 {
			t.Errorf("access %d gives others %o", a, a.Mode()&0o007)
		}
	}
}

// TestGrantOff: outside apps mode Grant changes nothing.
func TestGrantOff(t *testing.T) {
	if Enabled() {
		t.Fatal("enabled by default")
	}
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Grant(p, ReadFile); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o after Grant while off", fi.Mode().Perm())
	}
}

// TestPlanFiles: a single file nginx includes from the run folder (the range file) gets read access, nothing else.
func TestPlanFiles(t *testing.T) {
	plan := Plan(Paths{Files: []string{"/run/npme/blocks-net.conf", ""}})
	want := []Entry{{"/run/npme/blocks-net.conf", ReadFile, false, false}}
	if !slices.Equal(plan, want) {
		t.Fatalf("plan:\n got %v\nwant %v", plan, want)
	}
}
