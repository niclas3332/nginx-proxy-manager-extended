package apps

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/runtimes"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// monExec starts fake instances (no process) and records "start <port>" and "stop <port>".
type monExec struct {
	mu       sync.Mutex
	lines    []string
	building chan struct{} // receives when a build starts
}

func (e *monExec) add(s string) { e.mu.Lock(); e.lines = append(e.lines, s); e.mu.Unlock() }
func (e *monExec) all() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.lines)
}

func (e *monExec) Start(_ context.Context, _ App, _ Version, _ string, port int, _ []string, _ InstanceDirs) (*Instance, error) {
	done := make(chan Exit, 1)
	e.add(fmt.Sprintf("start %d", port))
	return NewInstance(strconv.Itoa(port), port, os.Getpid(), func(time.Duration) Exit {
		e.add(fmt.Sprintf("stop %d", port))
		x := Exit{Code: -1, Signal: "SIGTERM", At: time.Now()}
		done <- x
		return x
	}, done), nil
}

// RunMode returns at once; a build runs until it is cancelled.
func (e *monExec) RunMode(ctx context.Context, _ App, s sandbox.Spec, _ *os.File, _ io.Writer) (Exit, error) {
	if s.Mode == sandbox.ModeBuild {
		e.building <- struct{}{}
		<-ctx.Done()
		return Exit{Code: -1, Signal: "SIGKILL", At: time.Now()}, ctx.Err()
	}
	return Exit{At: time.Now()}, nil
}

func (e *monExec) RunUID(ctx context.Context, _ int, s sandbox.Spec, stdin *os.File, out io.Writer) (Exit, error) {
	return e.RunMode(ctx, App{}, s, stdin, out)
}

type monHosts struct{ st *store.Store }

func (h monHosts) ListHosts(context.Context) ([]hosts.Host, error) { return nil, nil }
func (h monHosts) ChangeApps(ctx context.Context, _ string, fn func(ctx context.Context, tx *sql.Tx, st hosts.State) error) error {
	tx, err := h.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(ctx, tx, hosts.State{}); err != nil {
		return err
	}
	return tx.Commit()
}

type monChecker struct{}

func (monChecker) Check(context.Context, int) error { return nil }

type monPub struct {
	mu       sync.Mutex
	evs      []events.Event
	resolved []string
}

func (p *monPub) Publish(e events.Event) { p.mu.Lock(); p.evs = append(p.evs, e); p.mu.Unlock() }
func (p *monPub) Resolve(typ, key string) {
	p.mu.Lock()
	p.resolved = append(p.resolved, typ+" "+key)
	p.mu.Unlock()
}

func (p *monPub) isResolved(typ, key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Contains(p.resolved, typ+" "+key)
}

// message returns the message of the last event of type typ.
func (p *monPub) message(typ string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := len(p.evs) - 1; i >= 0; i-- {
		if p.evs[i].Type == typ {
			return p.evs[i].Message
		}
	}
	return ""
}

// levels lists the levels of the app.memory_limit events of app id.
func (p *monPub) levels(id string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, e := range p.evs {
		if e.Type == events.AppMemoryLimit && e.Fields["app_id"] == id {
			out = append(out, e.Fields["level"]+"/"+string(e.Severity))
		}
	}
	return out
}

func TestMonitor(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	st, err := store.Open(ctx, config.DriverSQLite, filepath.Join(data, "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, st.Rebind("INSERT INTO runtimes (kind, version, arch, status, error, size_bytes, sha256, source_url, installed_at) VALUES (?, ?, ?, ?, '', 0, '', '', ?)"),
		"node", "24.11.0", runtime.GOARCH, runtimes.StatusInstalled, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	rtDir := filepath.Join(data, "runtimes")
	ex, pub, met := &monExec{building: make(chan struct{}, 1)}, &monPub{}, metrics.New()
	svc := New(Options{
		Store: st, Box: box, Events: pub, Metrics: met, Hosts: monHosts{st},
		Runtimes:  runtimes.New(runtimes.Options{Dir: rtDir, Store: st, Arch: runtime.GOARCH}),
		Layout:    Layout{AppsDir: filepath.Join(data, "apps"), RunDir: filepath.Join(data, "run"), RuntimesDir: rtDir, GID: os.Getgid(), Chown: func(string, int, int) error { return nil }},
		AdminPort: 8081, Available: true, Exec: ex,
		Checker: func(App) Checker { return monChecker{} },
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	svc.SetTestTimings(20*time.Millisecond, 10*time.Millisecond, time.Second)
	if err := svc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	procDir, cgDir := filepath.Join(data, "proc"), filepath.Join(data, "cgroup")
	for _, d := range []string{procDir, cgDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	m := newMonitor(procDir, cgDir, svc)
	m.every = time.Hour // only the test ticks
	svc.mon = m
	rctx, cancel := context.WithCancel(ctx)
	ran := make(chan struct{})
	go func() { svc.Run(rctx); close(ran) }()
	t.Cleanup(func() {
		sctx, c := context.WithTimeout(ctx, 20*time.Second)
		defer c()
		svc.Shutdown(sctx)
		cancel()
		<-ran
	})

	// Two running apps: shop (warn 120 MiB, limit 140 MiB) and blog.
	actor := Actor{IP: "192.0.2.1"}
	create := func(name string, cfg Config) App {
		t.Helper()
		a, err := svc.Create(ctx, actor, AppInput{Name: name, Runtime: RuntimeNode, RuntimeVersion: "24.11.0", Config: cfg}, false)
		if err != nil {
			t.Fatal(err)
		}
		err = svc.write(ctx, false, func(tx *sql.Tx) error {
			v := Version{AppID: a.ID, Source: sites.SourceUpload, Status: VersionReady}
			if err := svc.repo.InsertVersion(ctx, tx, &v); err != nil {
				return err
			}
			return svc.repo.SetActive(ctx, tx, a.ID, v.ID, "", time.Now())
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Start(ctx, actor, a.ID, false); err != nil {
			t.Fatal(err)
		}
		return a
	}
	cfg := DefaultConfig(RuntimeNode)
	cfg.MemoryWarnMB, cfg.MemoryLimitMB = 120, 140
	shop := create("shop", cfg)
	blog := create("blog", Config{})
	state := func(a App) State { return svc.snapshot(a.ID).State }
	eventually := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s; journal %v", what, ex.all())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	eventually("both apps running", func() bool { return state(shop) == StateRunning && state(blog) == StateRunning })
	port := func(a App) int { return svc.snapshot(a.ID).InstancePort }
	shopPort := port(shop)

	const MiB = int64(1) << 20
	proc := func(pid, uid int, rss int64, ticks uint64) {
		t.Helper()
		dir := filepath.Join(procDir, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		status := fmt.Sprintf("Name:\tnode\nState:\tS (sleeping)\nUid:\t%d\t%d\t%d\t%d\nVmRSS:\t%8d kB\n", uid, uid, uid, uid, rss>>10)
		stat := fmt.Sprintf("%d (node server) S 1 %d %d 0 -1 4194304 0 0 0 0 %d 0 0 0 20 0 1 0 100 0 0\n", pid, pid, pid, ticks)
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cgroup := func(current int64, limit string, inactive int64) {
		t.Helper()
		for name, v := range map[string]string{
			"memory.current": strconv.FormatInt(current, 10) + "\n",
			"memory.max":     limit + "\n",
			"memory.stat":    fmt.Sprintf("anon 1000\nfile 2000\nactive_file 10\ninactive_file %d\n", inactive),
		} {
			if err := os.WriteFile(filepath.Join(cgDir, name), []byte(v), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	t0 := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	tick := func(i int) { m.tick(t0.Add(time.Duration(i) * 5 * time.Second)) }
	last := func(a App) Sample {
		r := m.Recent(a.ID)
		if len(r) == 0 {
			t.Fatalf("no sample of %s", a.Name)
		}
		return r[len(r)-1]
	}
	scrape := func() string {
		rec := httptest.NewRecorder()
		met.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
		return rec.Body.String()
	}

	// Minute rows of 8 and 6 days ago: the first tick prunes only the older one.
	if err := svc.write(ctx, false, func(tx *sql.Tx) error {
		return svc.repo.InsertMetrics(ctx, tx, []MetricRow{
			{AppID: shop.ID, TS: t0.Add(-8 * 24 * time.Hour), RSSAvg: 1, RSSMax: 1, ProcessesMax: 1},
			{AppID: shop.ID, TS: t0.Add(-6 * 24 * time.Hour), RSSAvg: 1, RSSMax: 1, ProcessesMax: 1},
		})
	}); err != nil {
		t.Fatal(err)
	}

	// Two processes of shop's uid and one of npme's uid; the container has no memory limit.
	proc(101, shop.UID, 100*MiB, 100)
	proc(102, shop.UID, 50*MiB, 100)
	proc(103, 10001, 500*MiB, 9000)
	proc(104, blog.UID, 20*MiB, 0)
	cgroup(950*MiB, "max", 0)
	tick(0)
	if s := last(shop); s.RSS != 150*MiB || s.Processes != 2 {
		t.Fatalf("shop sample: %+v", s)
	}
	if s := last(blog); s.RSS != 20*MiB || s.Processes != 1 {
		t.Fatalf("blog sample: %+v", s)
	}
	var old int
	if err := st.DB.QueryRowContext(ctx, st.Rebind("SELECT COUNT(*) FROM app_metrics WHERE app_id = ?"), shop.ID).Scan(&old); err != nil || old != 1 {
		t.Fatalf("rows after prune: %d %v", old, err)
	}
	if got := pub.levels(shop.ID); !slices.Equal(got, []string{"warn/warning"}) {
		t.Fatalf("warn events: %v", got)
	}
	if c := m.Container(); !c.V2 || c.HasLimit || c.WorkingSet != 950*MiB {
		t.Fatalf("container without a limit: %+v", c)
	}

	// 50 ticks more within 5 s = 0.1 core.
	proc(101, shop.UID, 100*MiB, 150)
	tick(1)
	if s := last(shop); s.CPURatio < 0.0999 || s.CPURatio > 0.1001 {
		t.Fatalf("cpu ratio: %v", s.CPURatio)
	}

	// 100 MiB is 10 % below the warn limit: resolved.
	proc(102, shop.UID, 0, 100)
	tick(2)
	if !pub.isResolved(events.AppMemoryLimit, shop.ID+":warn") {
		t.Fatal("warn not resolved")
	}

	// Above the hard limit for 30 s (6 samples): stopped, then started again; the guard never acts without a limit.
	proc(102, shop.UID, 50*MiB, 100)
	for i := 3; i <= 7; i++ {
		tick(i)
	}
	if slices.Contains(ex.all(), fmt.Sprintf("stop %d", shopPort)) {
		t.Fatalf("restarted before 30 s: %v", ex.all())
	}
	tick(8)
	eventually("memory restart", func() bool {
		l := ex.all()
		i := slices.Index(l, fmt.Sprintf("stop %d", shopPort))
		return i >= 0 && slices.ContainsFunc(l[i+1:], func(s string) bool { return strings.HasPrefix(s, "start ") }) && state(shop) == StateRunning
	})
	if got := pub.levels(shop.ID); !slices.Equal(got, []string{"warn/warning", "warn/warning", "limit/critical"}) {
		t.Fatalf("events after the limit restart: %v", got)
	}
	if !strings.Contains(scrape(), `npme_app_restarts_total{app="shop",reason="memory"} 1`) {
		t.Fatal("restart reason memory not counted")
	}

	// The guard: 850 MiB working set of 1000 MiB (page cache ignored) → nothing.
	stopReason := func(a App) string {
		t.Helper()
		cur, err := svc.repo.Get(ctx, st.DB, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		return cur.StopReason
	}
	proc(102, shop.UID, 30*MiB, 100)
	cgroup(950*MiB, strconv.FormatInt(1000*MiB, 10), 100*MiB)
	tick(9)
	if c := m.Container(); c.WorkingSet != 850*MiB || !c.HasLimit || c.Limit != 1000*MiB {
		t.Fatalf("container: %+v", c)
	}
	if r := stopReason(shop); r != "" {
		t.Fatalf("guard at 85 %%: %q", r)
	}

	// 950 MiB while shop builds: the build (same uid) is cancelled, shop keeps running.
	cfg.BuildCommand = "npm run build"
	if _, err := svc.Update(ctx, actor, shop.ID, AppInput{Config: cfg}, false); err != nil {
		t.Fatal(err)
	}
	v2 := Version{AppID: shop.ID, Source: sites.SourceUpload, Status: VersionReady}
	if err := svc.write(ctx, false, func(tx *sql.Tx) error { return svc.repo.InsertVersion(ctx, tx, &v2) }); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Build(ctx, actor, shop.ID, v2.ID, false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ex.building:
	case <-time.After(10 * time.Second):
		t.Fatal("the build did not start")
	}
	cgroup(950*MiB, strconv.FormatInt(1000*MiB, 10), 0)
	tick(10)
	eventually("build cancelled", func() bool {
		v, err := svc.repo.Version(ctx, st.DB, shop.ID, v2.ID)
		return err == nil && v.Status == VersionFailed && v.Stage == StageBuild && strings.Contains(v.Error, "memory guard")
	})
	if log, err := svc.BuildLog(ctx, shop.ID, v2.ID); err != nil || !strings.Contains(log, "npme: stopped by the memory guard") {
		t.Fatalf("build log: %q %v", log, err)
	}
	// The build goroutine stores the failed version before it publishes the event.
	eventually("deploy_failed event", func() bool {
		return strings.Contains(pub.message(events.AppDeployFailed), "memory guard")
	})
	if r := stopReason(shop); r != "" || state(shop) != StateRunning {
		t.Fatalf("app stopped instead of its build: %q %s", r, state(shop))
	}

	// 5 s later shop is the biggest app itself, but the guard waits 30 s between actions.
	tick(11)
	// The first tick of 12:01 stores the minute 12:00.
	tick(12)
	if r := stopReason(shop); r != "" {
		t.Fatalf("second guard action within 30 s: %q", r)
	}
	var rssMax, procMax int64
	if err := st.DB.QueryRowContext(ctx, st.Rebind("SELECT rss_max, processes_max FROM app_metrics WHERE app_id = ? AND ts = ?"), shop.ID, t0.UnixMilli()).Scan(&rssMax, &procMax); err != nil || rssMax != 150*MiB || procMax != 2 {
		t.Fatalf("minute row of shop: %d %d %v", rssMax, procMax, err)
	}

	// 30 s after the cancel the biggest app stops: only its stop reason is written.
	tick(16)
	if a, _ := svc.repo.Get(ctx, st.DB, shop.ID); a.StopReason != StopMemoryGuard || a.DesiredState != DesiredRunning {
		t.Fatalf("guard stop stored: %q %q", a.StopReason, a.DesiredState)
	}
	eventually("shop stopped by the guard", func() bool { return state(shop) == StateStopped })
	if got := pub.levels(shop.ID); got[len(got)-1] != "container/critical" {
		t.Fatalf("guard event: %v", got)
	}

	// 5 s later blog is the biggest app, but the guard waits 30 s between stops.
	for _, pid := range []int{101, 102} {
		if err := os.RemoveAll(filepath.Join(procDir, strconv.Itoa(pid))); err != nil {
			t.Fatal(err)
		}
	}
	tick(17)
	if r := stopReason(blog); r != "" {
		t.Fatalf("second guard stop within 30 s: %q", r)
	}

	// memory.max "max": no guard, also after the pause.
	cgroup(950*MiB, "max", 0)
	tick(24)
	if r := stopReason(blog); r != "" || state(blog) != StateRunning {
		t.Fatalf("guard without a limit: %q %s", r, state(blog))
	}
	out := scrape()
	for _, want := range []string{
		`npme_app_guard_stops_total 2`, `npme_app_up{app="blog"} 1`, `npme_app_up{app="shop"} 0`,
		`npme_app_memory_bytes{app="blog"} 2.097152e+07`, `npme_app_processes{app="blog"} 1`,
		`npme_container_memory_working_set_bytes 9.961472e+08`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %q", want)
		}
	}
	if strings.Contains(out, "npme_container_memory_limit_bytes ") {
		t.Error("container limit reported without a limit")
	}

	// Near the limit again: a site build cancelled by the build guard is the only action of the round; when the
	// build guard has nothing to cancel, the biggest app (blog) stops as before.
	cgroup(950*MiB, strconv.FormatInt(1000*MiB, 10), 0)
	calls := 0
	svc.SetBuildGuard(func() bool { calls++; return true })
	tick(40)
	if r := stopReason(blog); calls != 1 || r != "" || state(blog) != StateRunning {
		t.Fatalf("build guard cancelled a site build, but: calls %d, blog %q %s", calls, r, state(blog))
	}
	svc.SetBuildGuard(func() bool { calls++; return false })
	tick(46)
	if r := stopReason(blog); calls != 2 || r != StopMemoryGuard {
		t.Fatalf("build guard without a site build: calls %d, blog %q", calls, r)
	}

	// A preview runs as its own uid: it has a sample of its own and counts toward its app.
	pv := Preview{AppID: blog.ID, Slug: "feature-x", Branch: "feature/x"}
	if err := svc.write(ctx, false, func(tx *sql.Tx) error { return svc.repo.PutPreview(ctx, tx, &pv) }); err != nil {
		t.Fatal(err)
	}
	pv, err = svc.findPreview(ctx, blog.ID, "feature-x")
	if err != nil {
		t.Fatal(err)
	}
	proc(105, pv.UID, 40*MiB, 0)
	tick(60)
	if ps := m.Previews(blog.ID); len(ps) != 1 || ps[0].Slug != "feature-x" || ps[0].RSS != 40*MiB || ps[0].Processes != 1 {
		t.Fatalf("preview samples: %+v", ps)
	}
	if s := last(blog); s.RSS != 60*MiB || s.Processes != 2 {
		t.Fatalf("blog sample with its preview: %+v", s)
	}
}
