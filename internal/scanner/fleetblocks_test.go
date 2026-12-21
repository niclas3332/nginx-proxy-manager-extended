package scanner

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

type pushRec struct {
	mu sync.Mutex
	n  int
}

func (p *pushRec) PushBlock(netip.Prefix, time.Time, []string) { p.mu.Lock(); p.n++; p.mu.Unlock() }

func (p *pushRec) count() int { p.mu.Lock(); defer p.mu.Unlock(); return p.n }

// TestApplyFleetBlocks: a copy replaces an active rule:attack_paths block of the same address and is never pushed to
// CrowdSec; an allow-listed target is counted as not applied; while managed, unblocking a copy and blocking a target a
// copy covers are ErrFleetManaged, allowed again after SetFleetManaged(false); a delete releases the copy.
func TestApplyFleetBlocks(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
		clk := &fakeClock{t: t0}
		push := &pushRec{}
		s := New(Options{Store: st, BlockDir: filepath.Join(t.TempDir(), "blocks"), Alerts: push, Now: clk.now})
		if err := s.Load(ctx); err != nil {
			t.Fatal(err)
		}
		set := DefaultSettings()
		set.AllowCIDRs = []string{"198.51.100.0/24"}
		admin := authz.SessionPrincipal("u1", "admin")
		if _, err := s.UpdateSettings(ctx, admin, "192.0.2.1", set, false); err != nil {
			t.Fatal(err)
		}
		var reports []BlockReport
		s.SetOnAutoBlock(func(r BlockReport) { reports = append(reports, r) })

		// a local automatic block of 203.0.113.9
		for range 5 {
			s.Observe(&analytics.Request{TS: t0.UnixMilli(), HostID: "h1", Path: "/.env", Status: 404, IP: netip.MustParseAddr("203.0.113.9")})
		}
		s.processQueue(ctx)
		local, err := s.ListBlocks(ctx, BlockFilter{State: "active"})
		if err != nil || len(local) != 1 || local[0].Reason != "rule:attack_paths" {
			t.Fatalf("local block %+v %v", local, err)
		}
		if push.count() != 1 || len(reports) != 1 || reports[0].Target != "203.0.113.9" || reports[0].Rule != RuleAttackPaths ||
			reports[0].ExpiresInMS != (24*time.Hour).Milliseconds() {
			t.Fatalf("push %d reports %+v", push.count(), reports)
		}

		const fid = "019b0000-0000-7000-8000-000000000001"
		until := t0.Add(48 * time.Hour)
		n, err := s.ApplyFleetBlocks(ctx, []FleetBlockCopy{
			{ID: fid, Target: "203.0.113.9", Rule: RuleHostSweep, Patterns: []string{"rule:host_sweep"}, ExpiresAt: until},
			{ID: "019b0000-0000-7000-8000-000000000002", Target: "198.51.100.7", Rule: "manual"},
		}, nil, "home")
		if err != nil || n != 1 {
			t.Fatalf("apply: not applied %d, %v", n, err)
		}
		active, err := s.ListBlocks(ctx, BlockFilter{State: "active"})
		if err != nil || len(active) != 1 {
			t.Fatalf("active %+v %v", active, err)
		}
		if b := active[0]; b.ID != fid || b.Reason != "fleet:host_sweep" || b.CreatedBy != "fleet: home" || !b.ExpiresAt.Equal(until) {
			t.Fatalf("copy %+v", b)
		}
		if old, err := s.repo.Get(ctx, st.DB, local[0].ID); err != nil || old.ReleasedAt.IsZero() || old.ReleasedBy != "fleet" {
			t.Fatalf("the local block was not released by the copy: %+v %v", old, err)
		}
		if push.count() != 1 {
			t.Fatalf("a copy was pushed to CrowdSec: %d", push.count())
		}
		if c := s.FleetCopies(); len(c) != 1 || c[fid] != until.UnixMilli() {
			t.Fatalf("copies %v", c)
		}

		// managed: the copy is read-only
		managed := true
		s.SetFleetManaged(func() bool { return managed })
		if _, err := s.Unblock(ctx, admin, "192.0.2.1", fid, false); !errors.Is(err, ErrFleetManaged) {
			t.Fatalf("unblock of a copy while managed: %v", err)
		}
		if _, _, err := s.Block(ctx, admin, "192.0.2.1", BlockInput{IP: "203.0.113.9"}, false); !errors.Is(err, ErrFleetManaged) {
			t.Fatalf("manual block of a copied address while managed: %v", err)
		}
		managed = false
		if _, err := s.Unblock(ctx, admin, "192.0.2.1", fid, true); err != nil {
			t.Fatalf("unblock dry run after the fleet: %v", err)
		}
		if _, replaced, err := s.Block(ctx, admin, "192.0.2.1", BlockInput{IP: "203.0.113.9"}, true); err != nil || !replaced {
			t.Fatalf("manual block after the fleet: %v %v", replaced, err)
		}

		// a delete releases the copy
		if _, err := s.ApplyFleetBlocks(ctx, nil, []string{fid}, "home"); err != nil {
			t.Fatal(err)
		}
		if c := s.FleetCopies(); len(c) != 0 {
			t.Fatalf("copies after delete %v", c)
		}
		if b, err := s.repo.Get(ctx, st.DB, fid); err != nil || b.ReleasedBy != "fleet" {
			t.Fatalf("released copy %+v %v", b, err)
		}
		// the same fleet block again (a regained right): the released row is used again
		if n, err := s.ApplyFleetBlocks(ctx, []FleetBlockCopy{{ID: fid, Target: "203.0.113.9", Rule: "manual"}}, nil, "home"); err != nil || n != 0 {
			t.Fatalf("re-apply: %d %v", n, err)
		}
		if b, err := s.repo.Get(ctx, st.DB, fid); err != nil || !b.Active(clk.now()) || b.Reason != "fleet:manual" {
			t.Fatalf("re-applied copy %+v %v", b, err)
		}
		if _, err := s.Unblock(ctx, admin, "192.0.2.1", "unknown", false); !errors.Is(err, hosts.ErrNotFound) {
			t.Fatal(err)
		}
	})
}

// Fix round 1 (review Important 1): on the controller a local block of an address held by a fleet copy takes over the
// copy's row; ending the fleet block (delete of its ID) must still release that row.
func TestFleetDeleteReleasesTakenOverRow(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		clk := &fakeClock{t: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
		s := New(Options{Store: st, BlockDir: filepath.Join(t.TempDir(), "blocks"), Now: clk.now})
		if err := s.Load(ctx); err != nil {
			t.Fatal(err)
		}
		admin := authz.SessionPrincipal("u1", "admin")
		const fid = "019b0000-0000-7000-8000-000000000003"
		if _, err := s.ApplyFleetBlocks(ctx, []FleetBlockCopy{{ID: fid, Target: "203.0.113.9", Rule: "manual"}}, nil, "home"); err != nil {
			t.Fatal(err)
		}
		if _, replaced, err := s.Block(ctx, admin, "192.0.2.1", BlockInput{IP: "203.0.113.9", Note: "local"}, false); err != nil || !replaced {
			t.Fatalf("local block over the copy: %v %v", replaced, err)
		}
		if _, err := s.ApplyFleetBlocks(ctx, nil, []string{fid}, "home"); err != nil {
			t.Fatal(err)
		}
		if active, err := s.ListBlocks(ctx, BlockFilter{State: "active"}); err != nil || len(active) != 0 {
			t.Fatalf("the address is still blocked after the fleet block ended: %+v %v", active, err)
		}
		if !s.Blockable(netip.MustParseAddr("203.0.113.9")) {
			t.Fatal("not blockable")
		}
	})
}
