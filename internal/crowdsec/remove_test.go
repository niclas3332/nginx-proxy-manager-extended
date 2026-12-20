package crowdsec

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

// TestUnblockedDropsQueuedAlert: an alert queued before the unblock is not sent; one queued after it is.
func TestUnblockedDropsQueuedAlert(t *testing.T) {
	f := newFixture(t, sqliteStore(t), filepath.Join(t.TempDir(), "blocks-cs"))
	f.svc.mu.Lock()
	f.svc.set.Enabled, f.svc.set.MachineID, f.svc.sec.machinePassword = true, "npme", "fake-machine-password"
	f.svc.mu.Unlock()
	a, b := netip.MustParsePrefix("203.0.113.1/32"), netip.MustParsePrefix("198.51.100.0/24")
	now := f.clk.t
	queued := []pendingAlert{{target: a, at: now}, {target: b, at: now}}
	f.svc.alerts.cancel(a, now)
	later := pendingAlert{target: a, at: now.Add(time.Second)} // blocked again after the unblock
	left := f.svc.dropStale(append(queued, later), now)
	if len(left) != 2 || left[0].target != b || !left[1].at.Equal(later.at) {
		t.Fatalf("left %+v", left)
	}
}
