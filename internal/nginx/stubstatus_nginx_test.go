package nginx

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// TestStubStatusRealNginx starts a real nginx with the status server of the renderer's shape and reads it through
// StubStatus: the page parses and the worker processes are counted. Skips without nginx (NPME_TEST_NGINX=1 requires
// it) or without the stub_status module or /proc.
func TestStubStatusRealNginx(t *testing.T) {
	bin, err := exec.LookPath("nginx")
	if err != nil {
		if os.Getenv("NPME_TEST_NGINX") == "1" {
			t.Fatalf("NPME_TEST_NGINX=1 but nginx is not on PATH: %v", err)
		}
		t.Skip("nginx is not on PATH")
	}
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	if ok, err := HasStubStatus(context.Background(), bin); err != nil || !ok {
		t.Skipf("nginx has no stub_status module (%v)", err)
	}
	dir, err := os.MkdirTemp("", "npmess") // a short path: the unix socket path limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock, pidFile := filepath.Join(dir, "status.sock"), filepath.Join(dir, "nginx.pid")
	conf := fmt.Sprintf(`worker_processes 2;
pid %[2]s;
error_log %[3]s/error.log;
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path %[3]s/cb;
    proxy_temp_path %[3]s/px;
    fastcgi_temp_path %[3]s/fc;
    uwsgi_temp_path %[3]s/uw;
    scgi_temp_path %[3]s/sc;
    server {
        listen unix:%[1]s;
        access_log off;
        location = /status { stub_status; }
        location / { return 404; }
    }
}
`, sock, pidFile, dir)
	confPath := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-c", confPath, "-g", "daemon off;")
	cmd.Env = minimalEnv()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	var active, reqs, workers int64
	deadline := time.Now().Add(5 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		active, reqs, workers, err = StubStatus(ctx, sock, pidFile)
		cancel()
		if err == nil && workers == 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("StubStatus: %v", err)
	}
	if active < 1 || reqs < 1 || workers != 2 {
		t.Fatalf("active %d, requests %d, workers %d, want active >= 1, requests >= 1, workers 2", active, reqs, workers)
	}
}
