package uptime

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestPing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if !isPermission(os.NewSyscallError("socket", syscall.EACCES)) {
		t.Fatal("EACCES is a permission error")
	}
	if isPermission(os.NewSyscallError("connect", syscall.ECONNREFUSED)) {
		t.Fatal("ECONNREFUSED is not a permission error")
	}
	if out := ping(ctx, nil, "nonexistent.invalid"); out.OK || out.Error != "DNS lookup failed" {
		t.Fatalf("unknown host: %+v", out)
	}

	out := ping(ctx, nil, "127.0.0.1")
	if out.Unknown {
		t.Skipf("ping sockets not permitted here: %s", out.Error)
	}
	if !out.OK || out.MS < 0 {
		t.Fatalf("127.0.0.1: %+v", out)
	}
}
