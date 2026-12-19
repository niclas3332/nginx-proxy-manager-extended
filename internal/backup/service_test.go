package backup

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

func TestNextRun(t *testing.T) {
	loc := time.UTC
	d := func(day, h, m int) time.Time { return time.Date(2026, 12, day, h, m, 0, 0, loc) }
	daily := Settings{Schedule: "daily", Time: "03:30", Keep: 7}
	weekly := Settings{Schedule: "weekly", Time: "03:30", Weekday: 3, Keep: 7} // Wednesday
	started := d(1, 0, 0)
	cases := []struct {
		name          string
		st            Settings
		last, started time.Time
		now, want     time.Time
	}{
		{"before the slot", daily, d(9, 3, 30), started, d(10, 2, 0), d(10, 3, 30)},
		{"after the slot", daily, d(10, 3, 30), started, d(10, 4, 0), d(11, 3, 30)},
		{"missed slot runs now", daily, d(9, 3, 30), started, d(10, 4, 0), d(10, 3, 30)},
		{"weekly on a Friday", weekly, d(9, 3, 30), started, d(11, 12, 0), d(16, 3, 30)}, // 9 Dec = Wednesday
		{"after downtime", daily, d(9, 3, 30).Add(-6 * time.Hour), d(10, 11, 59), d(10, 12, 0), d(10, 12, 4)},
		{"fresh instance", daily, time.Time{}, started, d(10, 4, 0), d(11, 3, 30)},
		{"off", Settings{Schedule: "off", Time: "03:30", Keep: 7}, time.Time{}, started, d(10, 4, 0), time.Time{}},
	}
	for _, c := range cases {
		st := c.started
		if c.name == "after downtime" {
			st = d(10, 11, 59)
			c.want = st.Add(5 * time.Minute)
		}
		if got := nextRun(c.st, c.last, st, c.now); !got.Equal(c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestSettingsValidate(t *testing.T) {
	if err := DefaultSettings().Validate(); err != nil {
		t.Fatal(err)
	}
	for field, mod := range map[string]func(*Settings){
		"keep":     func(s *Settings) { s.Keep = 0 },
		"keep ":    func(s *Settings) { s.Keep = 366 },
		"time":     func(s *Settings) { s.Time = "24:00" },
		"time ":    func(s *Settings) { s.Time = "3:30" },
		"weekday":  func(s *Settings) { s.Weekday = 7 },
		"schedule": func(s *Settings) { s.Schedule = "hourly" },
	} {
		s := DefaultSettings()
		mod(&s)
		err := s.Validate()
		if !errors.Is(err, ErrInvalidSettings) || !strings.Contains(err.Error(), strings.TrimSpace(field)) {
			t.Errorf("%s: %v", field, err)
		}
	}
}

type fakePub struct {
	mu       sync.Mutex
	pub      []events.Event
	resolved []string
}

func (f *fakePub) Publish(e events.Event) { f.mu.Lock(); f.pub = append(f.pub, e); f.mu.Unlock() }
func (f *fakePub) Resolve(typ, key string) {
	f.mu.Lock()
	f.resolved = append(f.resolved, typ+"/"+key)
	f.mu.Unlock()
}

func waitIdle(t *testing.T, s *Service) {
	t.Helper()
	for i := 0; i < 2000; i++ {
		if _, _, busy := s.Running(); !busy {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("job did not finish")
}

func TestServiceFailureEvent(t *testing.T) {
	ctx := context.Background()
	e, _ := newEngine(t)
	st, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(e.Paths.DataDir, "svc.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e.Free = func(string) (int64, error) { return 1 << 20, nil }
	pub, m := &fakePub{}, metrics.New()
	s := NewService(Options{Engine: e, Store: st, Events: pub, Metrics: m})
	a := Actor{Principal: authz.Principal{Kind: authz.PrincipalSession, UserID: "u1", Label: "admin"}, IP: "192.0.2.1"}

	if _, err := s.Start(ctx, a, CreateOptions{Kind: "manual"}); err != nil {
		t.Fatal(err)
	}
	waitIdle(t, s)
	_, state, _, _ := s.Settings(ctx)
	if len(pub.pub) != 1 || pub.pub[0].Type != events.BackupFailed || state.LastError == "" || !state.LastSuccessAt.IsZero() {
		t.Fatalf("event %+v state %+v", pub.pub, state)
	}
	if !strings.Contains(scrape(m), `npme_backup_runs_total{kind="manual",result="failed"} 1`) {
		t.Fatalf("metrics:\n%s", scrape(m))
	}

	e.Free = nil
	if _, err := s.Start(ctx, a, CreateOptions{Kind: "manual"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Start(ctx, a, CreateOptions{Kind: "manual"}); !errors.Is(err, ErrBusy) {
		t.Fatalf("second start: %v", err)
	}
	waitIdle(t, s)
	_, state, _, _ = s.Settings(ctx)
	if len(pub.resolved) != 1 || pub.resolved[0] != "backup.failed/backup" || state.LastSuccessAt.IsZero() || state.LastError != "" {
		t.Fatalf("resolved %v state %+v", pub.resolved, state)
	}
	out := scrape(m)
	if strings.Contains(out, "npme_backup_last_success_timestamp_seconds 0\n") || !strings.Contains(out, `result="success"} 1`) {
		t.Fatalf("metrics:\n%s", out)
	}
}

func scrape(m *metrics.Metrics) string {
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	return rec.Body.String()
}

func TestServiceRestoreFlow(t *testing.T) {
	ctx := context.Background()
	e, _ := newEngine(t)
	st, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(e.Paths.DataDir, "svc.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	info, err := e.Create(ctx, CreateOptions{Kind: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	restarted := make(chan struct{}, 2)
	s := NewService(Options{Engine: e, Store: st, Restart: func() { restarted <- struct{}{} }})
	s.restartDelay = time.Millisecond
	a := Actor{Principal: authz.Principal{Kind: authz.PrincipalSession, UserID: "u1"}, IP: "192.0.2.1"}

	if _, err := s.ConfirmRestore(ctx, a, info.Name, false, false); !errors.Is(err, ErrNotPrepared) {
		t.Fatalf("confirm before prepare: %v", err)
	}
	if err := s.PrepareRestore(ctx, a, info.Name); err != nil {
		t.Fatal(err)
	}
	waitIdle(t, s)
	if rs := s.RestoreStatus(); rs.State != "ready" || rs.Summary == nil {
		t.Fatalf("status %+v", rs)
	}
	if _, err := s.ConfirmRestore(ctx, a, info.Name, true, false); !errors.Is(err, ErrNoAnalytics) {
		t.Fatalf("analytics: %v", err)
	}
	if _, err := s.ConfirmRestore(ctx, a, info.Name, false, false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-restarted:
	case <-time.After(30 * time.Second):
		t.Fatal("no restart")
	}
	if rs := s.RestoreStatus(); rs.State != "restarting" {
		t.Fatalf("status %+v", rs)
	}
	if ok, _ := exists(e.pendingPath()); !ok {
		t.Fatal("pending.json missing")
	}
	if err := s.CancelRestore(); !errors.Is(err, ErrBusy) {
		t.Fatalf("cancel: %v", err)
	}
}

// TestRestoreUnclaimed: the restore before the claim uploads (the spool is read back), prepares and confirms at once;
// a backup of another master key is refused.
func TestRestoreUnclaimed(t *testing.T) {
	ctx := context.Background()
	e, _ := newEngine(t)
	st, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(e.Paths.DataDir, "svc.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	info, err := e.Create(ctx, CreateOptions{Kind: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := e.Path(info.Name)
	b, _ := os.ReadFile(p)
	restarted := make(chan struct{}, 2)
	s := NewService(Options{Engine: e, Store: st, Restart: func() { restarted <- struct{}{} }})
	s.restartDelay = time.Millisecond
	a := Actor{Principal: authz.Principal{Kind: authz.PrincipalSystem, Label: "setup restore"}, IP: "192.0.2.1"}
	up, err := s.RestoreUnclaimed(ctx, a, bytes.NewReader(b), int64(len(b)), true)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-restarted:
	case <-time.After(30 * time.Second):
		t.Fatalf("no restart: %+v", s.RestoreStatus())
	}
	if rs := s.RestoreStatus(); rs.State != "restarting" || rs.Backup != up.Name {
		t.Fatalf("status %+v", rs)
	}
	// wrong key
	e2, _ := newEngine(t)
	e2.MasterKey = "another-key-another-key-another-key-0123456789"
	s2 := NewService(Options{Engine: e2, Store: st})
	if _, err := s2.RestoreUnclaimed(ctx, a, bytes.NewReader(b), int64(len(b)), false); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("wrong key: %v", err)
	}
}

// TestRestoreUnclaimedClaimedMeanwhile: an admin created while the backup was uploaded stops the restore (M-10).
func TestRestoreUnclaimedClaimedMeanwhile(t *testing.T) {
	ctx := context.Background()
	e, _ := newEngine(t)
	st, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(e.Paths.DataDir, "svc.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	info, err := e.Create(ctx, CreateOptions{Kind: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := e.Path(info.Name)
	b, _ := os.ReadFile(p)
	s := NewService(Options{Engine: e, Store: st, Restart: func() { t.Error("restart after the claim") },
		Claimed: func(context.Context) (bool, error) { return true, nil }})
	a := Actor{Principal: authz.Principal{Kind: authz.PrincipalSystem, Label: "setup restore"}, IP: "192.0.2.1"}
	if _, err := s.RestoreUnclaimed(ctx, a, bytes.NewReader(b), int64(len(b)), false); !errors.Is(err, ErrClaimed) {
		t.Fatalf("claimed meanwhile: %v", err)
	}
	if rs := s.RestoreStatus(); rs.State == "preparing" || rs.State == "restarting" {
		t.Fatalf("status %+v", rs)
	}
}
