package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"
)

// An unreadable data folder must never report 0 free bytes (the controller would raise a low-disk problem), and
// without nginx (NPME_NGINX=off) nginx is not reported as down.
func TestFleetHealthUnknownFree(t *testing.T) {
	h := newFleetHealth(t.TempDir(), true, nil, nil, nil, time.Now, slog.New(slog.NewTextHandler(io.Discard, nil)))
	fail := true
	h.statfs = func(string) (uint64, error) {
		if fail {
			return 0, errors.New("statfs failed")
		}
		return 5 << 30, nil
	}
	r := h.Report(context.Background())
	if r.DataFreeBytes != fleetFreeUnknown || !r.NginxRunning || !r.AppsMode || r.Version == "" {
		t.Fatalf("report = %+v", r)
	}
	fail = false
	if r = h.Report(context.Background()); r.DataFreeBytes != 5<<30 {
		t.Fatalf("free = %d, want %d", r.DataFreeBytes, uint64(5<<30))
	}
	fail = true // keeps the last value read
	if r = h.Report(context.Background()); r.DataFreeBytes != 5<<30 {
		t.Fatalf("free after a failed read = %d, want the last value", r.DataFreeBytes)
	}
}
