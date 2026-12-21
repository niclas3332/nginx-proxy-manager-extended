package sysstats

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

type fixture struct {
	proc, cg string
	now      time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{proc: filepath.Join(t.TempDir(), "proc"), cg: filepath.Join(t.TempDir(), "cg"), now: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
	write(t, filepath.Join(f.proc, "loadavg"), "0.50 1.25 2.00 1/100 42\n")
	write(t, filepath.Join(f.proc, "meminfo"), "MemTotal:        8000000 kB\nMemFree: 1 kB\nMemAvailable:    6000000 kB\n")
	write(t, filepath.Join(f.proc, "stat"), "cpu  100 0 100 800 0 0 0 0\ncpu0 100 0 100 800 0 0 0 0\n")
	write(t, filepath.Join(f.proc, "self", "fd", "0"), "")
	write(t, filepath.Join(f.proc, "self", "fd", "1"), "")
	return f
}

func (f *fixture) sampler(o Options) *Sampler {
	o.ProcRoot, o.CgroupRoot = f.proc, f.cg
	o.Now = func() time.Time { return f.now }
	return New(o)
}

func TestCPUFromCgroup(t *testing.T) {
	f := newFixture(t)
	s := f.sampler(Options{DataDir: t.TempDir()})
	write(t, filepath.Join(f.cg, "cpu.stat"), "usage_usec 1000000\nuser_usec 1\n")
	s.Sample(context.Background())
	if cur, _ := s.Current(); cur.CPUPercent != 0 {
		t.Fatalf("first sample cpu = %v, want 0", cur.CPUPercent)
	}
	f.now = f.now.Add(100 * time.Millisecond)
	write(t, filepath.Join(f.cg, "cpu.stat"), "usage_usec 1050000\n") // 50 ms of CPU in 100 ms on 1 CPU
	s.Sample(context.Background())
	cur, _ := s.Current()
	if cur.CPUPercent < 49.9 || cur.CPUPercent > 50.1 {
		t.Fatalf("cpu = %v, want 50", cur.CPUPercent)
	}
	if cur.Load1 != 0.5 || cur.Load5 != 1.25 || cur.Load15 != 2 {
		t.Fatalf("load %v %v %v", cur.Load1, cur.Load5, cur.Load15)
	}
	if cur.OpenFDs != 2 {
		t.Fatalf("fds = %d, want 2", cur.OpenFDs)
	}
	if cur.NginxActive != -1 || cur.NginxReqPerSec != -1 || cur.NginxWorkers != -1 {
		t.Fatalf("nginx without a status reader: %+v", cur)
	}
}

func TestCPUHostFallback(t *testing.T) {
	f := newFixture(t) // no cgroup files
	s := f.sampler(Options{})
	s.Sample(context.Background())
	f.now = f.now.Add(10 * time.Second)
	write(t, filepath.Join(f.proc, "stat"), "cpu  200 0 200 1600 0 0 0 0\ncpu0 200 0 200 1600 0 0 0 0\n") // busy +200 of +1000
	s.Sample(context.Background())
	if cur, _ := s.Current(); cur.CPUPercent < 19.9 || cur.CPUPercent > 20.1 {
		t.Fatalf("host cpu = %v, want 20", cur.CPUPercent)
	}
}

func TestMemory(t *testing.T) {
	f := newFixture(t)
	s := f.sampler(Options{})
	// without a cgroup: the host's values
	s.Sample(context.Background())
	cur, _ := s.Current()
	if cur.MemWorkingSet != 2000000*1024 || cur.MemLimit != 0 || cur.HostMemTotal != 8000000*1024 || cur.HostMemAvailable != 6000000*1024 {
		t.Fatalf("host memory %+v", cur)
	}
	// with a cgroup: memory.current minus inactive_file, a limit
	write(t, filepath.Join(f.cg, "memory.current"), "1000\n")
	write(t, filepath.Join(f.cg, "memory.stat"), "anon 5\ninactive_file 300\n")
	write(t, filepath.Join(f.cg, "memory.max"), "4000\n")
	s.Sample(context.Background())
	cur, _ = s.Current()
	if cur.MemWorkingSet != 700 || cur.MemLimit != 4000 {
		t.Fatalf("cgroup memory %d / %d", cur.MemWorkingSet, cur.MemLimit)
	}
	write(t, filepath.Join(f.cg, "memory.max"), "max\n")
	s.Sample(context.Background())
	if cur, _ = s.Current(); cur.MemLimit != 0 {
		t.Fatalf("limit max = %d, want 0", cur.MemLimit)
	}
}

func TestFDsUnreadable(t *testing.T) {
	f := newFixture(t)
	if err := os.RemoveAll(filepath.Join(f.proc, "self")); err != nil {
		t.Fatal(err)
	}
	s := f.sampler(Options{})
	s.Sample(context.Background())
	if cur, _ := s.Current(); cur.OpenFDs != -1 {
		t.Fatalf("fds = %d, want -1", cur.OpenFDs)
	}
}

func TestNginxAndDropped(t *testing.T) {
	f := newFixture(t)
	reqs, drops := int64(1000), int64(5)
	s := f.sampler(Options{
		NginxStatus: func(context.Context) (int64, int64, int64, error) { return 7, reqs, 4, nil },
		Dropped:     func() map[string]int64 { return map[string]int64{"analytics": drops, "errors": 0, "events": 0} },
		Queues:      func() map[string]QueueFill { return map[string]QueueFill{"analytics": {Len: 3, Cap: 20000}} },
	})
	s.Sample(context.Background())
	if cur, _ := s.Current(); cur.NginxReqPerSec != -1 || cur.NginxActive != 7 || cur.NginxWorkers != 4 {
		t.Fatalf("first nginx reading %+v", cur)
	}
	f.now = f.now.Add(10 * time.Second)
	reqs, drops = 1500, 8
	s.Sample(context.Background())
	cur, _ := s.Current()
	if cur.NginxReqPerSec != 50 {
		t.Fatalf("req/s = %d, want 50", cur.NginxReqPerSec)
	}
	if cur.Dropped["analytics"] != 3 || cur.Queues["analytics"].Cap != 20000 {
		t.Fatalf("dropped / queues %+v", cur)
	}
}

type recorder struct {
	mu                 sync.Mutex
	published, resolve int
}

func (r *recorder) Publish(e events.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e.Type == events.SystemResourceHigh && e.Key == "memory" {
		r.published++
	}
}
func (r *recorder) Resolve(typ, key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if typ == events.SystemResourceHigh && key == "memory" {
		r.resolve++
	}
}

func TestResourceHighEvent(t *testing.T) {
	rec := &recorder{}
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	s := New(Options{Events: rec, Now: func() time.Time { return now }, Instance: func() string { return "main" }})
	feed := func(pct int64) {
		s.observe(Sample{MemWorkingSet: pct, MemLimit: 100}, now)
	}
	counts := func() (int, int) { rec.mu.Lock(); defer rec.mu.Unlock(); return rec.published, rec.resolve }

	for range 40 { // 89 % for 6 minutes: nothing
		feed(89)
		now = now.Add(SampleInterval)
	}
	if p, r := counts(); p != 0 || r != 0 {
		t.Fatalf("89 %%: published %d resolved %d", p, r)
	}
	for range 35 { // 91 % for 5 minutes and more: one event
		feed(91)
		now = now.Add(SampleInterval)
	}
	if p, r := counts(); p != 1 || r != 0 {
		t.Fatalf("91 %%: published %d resolved %d", p, r)
	}
	feed(88) // below 90 but not below 85: stays open
	if p, r := counts(); p != 1 || r != 0 {
		t.Fatalf("88 %%: published %d resolved %d", p, r)
	}
	feed(84)
	if p, r := counts(); p != 1 || r != 1 {
		t.Fatalf("84 %%: published %d resolved %d", p, r)
	}
	feed(84)
	if _, r := counts(); r != 1 {
		t.Fatalf("a second resolve was sent")
	}
}

func TestMinuteStoreAndRange(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db, err := analytics.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	w := analytics.NewWriter(db, metrics.New(), nil)
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	st := NewStore(db, w)

	base := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	for i := range 12 { // 12 minutes, CPU = minute number
		smp := Sample{TS: base.Add(time.Duration(i) * time.Minute).UnixMilli(), CPUPercent: float64(i), NginxReqPerSec: -1,
			Dropped: map[string]int64{"events": 1}}
		if err := st.Write(ctx, smp); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.Range(ctx, base, base.Add(time.Hour), time.Minute)
	if err != nil || len(got) != 12 || got[3].CPUPercent != 3 {
		t.Fatalf("1 min step: %d samples, %v, %+v", len(got), err, got)
	}
	got, err = st.Range(ctx, base, base.Add(time.Hour), 5*time.Minute)
	if err != nil || len(got) != 3 {
		t.Fatalf("5 min step: %d samples, %v", len(got), err)
	}
	if got[0].CPUPercent != 2 || got[0].TS != base.UnixMilli() || got[0].Dropped["events"] != 5 || got[2].CPUPercent != 10.5 {
		t.Fatalf("5 min buckets %+v", got)
	}
	// rows older than 7 days are pruned
	old := base.Add(-8 * 24 * time.Hour)
	if err := st.Write(ctx, Sample{TS: old.UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	if err := st.Prune(ctx, base); err != nil {
		t.Fatal(err)
	}
	if got, _ = st.Range(ctx, old.Add(-time.Hour), old.Add(time.Hour), time.Minute); len(got) != 0 {
		t.Fatalf("pruned row is still there: %+v", got)
	}
	cancel()
	<-done
}
