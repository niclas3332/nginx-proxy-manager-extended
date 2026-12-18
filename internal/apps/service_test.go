package apps_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps/appstest"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/buildq"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/runtimes"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// journal is the shared order of starts, stops, passed health checks and stored ports.
type journal struct {
	mu    sync.Mutex
	lines []string
}

func (j *journal) add(s string) { j.mu.Lock(); j.lines = append(j.lines, s); j.mu.Unlock() }
func (j *journal) all() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return slices.Clone(j.lines)
}

// index returns the first index ≥ from of line (-1 when missing).
func (j *journal) index(line string, from int) int {
	l := j.all()
	for i := max(from, 0); i < len(l); i++ {
		if l[i] == line {
			return i
		}
	}
	return -1
}

// recExec wraps appstest.Exec and writes starts and stops into the journal.
type recExec struct {
	*appstest.Exec
	j *journal

	mu       sync.Mutex
	starts   map[int]startCall // by port, the last start
	modeUIDs map[string][]int  // mode target → uids it ran as
}

func (e *recExec) ranAs(target string) []int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.modeUIDs[target])
}

// startCall is what an instance was started with.
type startCall struct {
	uid  int
	env  []string
	dirs apps.InstanceDirs
}

func (e *recExec) started(port int) startCall {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.starts[port]
}

func (e *recExec) Start(ctx context.Context, a apps.App, v apps.Version, rt string, port int, env []string, dirs apps.InstanceDirs) (*apps.Instance, error) {
	inst, err := e.Exec.Start(ctx, a, v, rt, port, env, dirs)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	if e.starts == nil {
		e.starts = map[int]startCall{}
	}
	e.starts[port] = startCall{uid: a.UID, env: slices.Clone(env), dirs: dirs}
	e.mu.Unlock()
	e.j.add(fmt.Sprintf("start %d", port))
	return apps.NewInstance(inst.ID, inst.Port, inst.PID, func(d time.Duration) apps.Exit {
		e.j.add(fmt.Sprintf("stop %d", port))
		return inst.Stop(d)
	}, inst.Done()), nil
}

// RunMode writes "clean tmp <app>" for every emptying of <app>/tmp into the journal.
func (e *recExec) RunMode(ctx context.Context, a apps.App, s sandbox.Spec, stdin *os.File, out io.Writer) (apps.Exit, error) {
	if s.Mode == sandbox.ModeClean && filepath.Base(s.Target) == "tmp" {
		e.j.add("clean tmp " + a.Name)
	}
	e.mu.Lock()
	if e.modeUIDs == nil {
		e.modeUIDs = map[string][]int{}
	}
	e.modeUIDs[s.Target] = append(e.modeUIDs[s.Target], a.UID)
	e.mu.Unlock()
	return e.Exec.RunMode(ctx, a, s, stdin, out)
}

// SweepUID and SweepUIDExcept only write "sweep <uid>" into the journal.
func (e *recExec) SweepUID(uid int) (int, error) {
	e.j.add(fmt.Sprintf("sweep %d", uid))
	return 0, nil
}

func (e *recExec) SweepUIDExcept(uid int, _ []int) (int, error) {
	e.j.add(fmt.Sprintf("sweep %d", uid))
	return 0, nil
}

// checker passes when the instance answers 200 and writes "healthy <port>" once per port into the journal.
type checker struct {
	j    *journal
	mu   sync.Mutex
	seen map[int]bool
}

func (c *checker) Check(ctx context.Context, port int) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	c.mu.Lock()
	if !c.seen[port] {
		c.seen[port] = true
		c.j.add(fmt.Sprintf("healthy %d", port))
	}
	c.mu.Unlock()
	return nil
}

// fakeHosts runs ChangeApps in a real transaction and writes "change <port>" (the stored port of the app shop).
// listed are the hosts ListHosts returns, inTx those the ChangeApps fn sees.
type fakeHosts struct {
	st           *store.Store
	j            *journal
	mu           sync.Mutex
	listed, inTx []hosts.Host
	reloadFails  bool // the next ChangeApps commits and then fails like a failed nginx reload
}

func (h *fakeHosts) set(listed, inTx []hosts.Host) {
	h.mu.Lock()
	h.listed, h.inTx = listed, inTx
	h.mu.Unlock()
}

func (h *fakeHosts) ListHosts(context.Context) ([]hosts.Host, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.listed), nil
}

func (h *fakeHosts) ChangeApps(ctx context.Context, _ string, fn func(ctx context.Context, tx *sql.Tx, st hosts.State) error) error {
	h.mu.Lock()
	hs := slices.Clone(h.inTx)
	h.mu.Unlock()
	tx, err := h.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(ctx, tx, hosts.State{Hosts: hs}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	var port int
	if err := h.st.DB.QueryRowContext(ctx, h.st.Rebind("SELECT port FROM apps WHERE name = ?"), "shop").Scan(&port); err == nil {
		h.j.add(fmt.Sprintf("change %d", port))
	}
	// The preview ports nginx would render (hosts.State.Apps).
	if targets, err := hosts.NewRepo(h.st, time.Now).AppTargets(ctx, h.st.DB); err == nil {
		for _, t := range targets {
			for _, p := range t.Previews {
				h.j.add(fmt.Sprintf("preview %s %d", p.Slug, p.Port))
			}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.reloadFails {
		h.reloadFails = false
		return errors.New("nginx reload failed")
	}
	return nil
}

// lockHook records VersionReady calls and writes "target <kind> <id>" for TargetChanged into the journal.
type lockHook struct {
	j     *journal
	mu    sync.Mutex
	ready []lockfile.VersionInfo
}

func (h *lockHook) VersionReady(v lockfile.VersionInfo) {
	h.mu.Lock()
	h.ready = append(h.ready, v)
	h.mu.Unlock()
}
func (h *lockHook) TargetChanged(kind, id string) { h.j.add("target " + kind + " " + id) }

// readyOf returns the VersionReady calls of version vid.
func (h *lockHook) readyOf(vid string) []lockfile.VersionInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []lockfile.VersionInfo
	for _, v := range h.ready {
		if v.VersionID == vid {
			out = append(out, v)
		}
	}
	return out
}

type recPub struct {
	mu  sync.Mutex
	evs []events.Event
}

func (r *recPub) Publish(e events.Event) { r.mu.Lock(); r.evs = append(r.evs, e); r.mu.Unlock() }
func (r *recPub) Resolve(string, string) {}
func (r *recPub) find(typ, field, value string) *events.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.evs {
		if r.evs[i].Type == typ && (field == "" || r.evs[i].Fields[field] == value) {
			e := r.evs[i]
			return &e
		}
	}
	return nil
}

func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, files[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAppsService(t *testing.T) {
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
	// A Node.js runtime "installed" for this architecture (the files are never run by appstest).
	rtDir := filepath.Join(data, "runtimes")
	if _, err := st.DB.ExecContext(ctx, st.Rebind("INSERT INTO runtimes (kind, version, arch, status, error, size_bytes, sha256, source_url, installed_at) VALUES (?, ?, ?, ?, '', 0, '', '', ?)"),
		"node", "24.11.0", runtime.GOARCH, runtimes.StatusInstalled, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, st.Rebind("INSERT INTO runtimes (kind, version, arch, status, error, size_bytes, sha256, source_url, installed_at) VALUES (?, ?, ?, ?, '', 0, '', '', ?)"),
		"php", "8.4.23", runtime.GOARCH, runtimes.StatusInstalled, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	rts := runtimes.New(runtimes.Options{Dir: rtDir, Store: st, Arch: runtime.GOARCH})
	j := &journal{}
	hs := &fakeHosts{st: st, j: j}
	pub := &recPub{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	layout := apps.Layout{AppsDir: filepath.Join(data, "apps"), RunDir: filepath.Join(data, "run"), RuntimesDir: rtDir, GID: os.Getgid(), Chown: appstest.Chown}
	// holdOld and holdNew make the instances of the versions labelled race-old and race-new unhealthy (500).
	var holdOld, holdNew atomic.Bool
	handler := func(_ apps.App, v apps.Version) http.Handler {
		hold := map[string]*atomic.Bool{"race-old": &holdOld, "race-new": &holdNew}[v.Label]
		switch {
		case v.Label == "broken":
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
		case hold != nil:
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if hold.Load() {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				_, _ = io.WriteString(w, v.Label)
			})
		}
		return nil
	}
	slot := buildq.New() // shared with git builds in production
	rec := &recExec{Exec: &appstest.Exec{Handler: handler}, j: j}
	opts := func(available bool) apps.Options {
		chk := &checker{j: j, seen: map[int]bool{}}
		return apps.Options{
			Store: st, Box: box, Audit: audit.NewLogger(st, time.Now), Events: pub, Hosts: hs, Runtimes: rts, Layout: layout,
			AdminPort: 8081, ReservedPorts: []int{8080, 8443}, Available: available, BuildSlot: slot,
			Exec:    rec,
			Checker: func(apps.App) apps.Checker { return chk },
			Log:     log,
		}
	}
	start := func(o apps.Options) (*apps.Service, func()) {
		svc := apps.New(o)
		svc.SetTestTimings(20*time.Millisecond, 10*time.Millisecond, time.Second)
		if err := svc.Load(ctx); err != nil {
			t.Fatal(err)
		}
		rctx, cancel := context.WithCancel(ctx)
		ran := make(chan struct{})
		go func() { svc.Run(rctx); close(ran) }()
		var once sync.Once
		stop := func() {
			once.Do(func() {
				sctx, c := context.WithTimeout(ctx, 20*time.Second)
				defer c()
				svc.Shutdown(sctx)
				cancel()
				<-ran
			})
		}
		t.Cleanup(stop)
		return svc, stop
	}
	svc, stop1 := start(opts(true))
	lh := &lockHook{j: j}
	svc.SetLockfileHook(lh)
	actor := apps.Actor{Principal: authz.Principal{Kind: authz.PrincipalToken, TokenID: "t1", Label: "ci"}, IP: "192.0.2.1"}
	archive := func(label string) *bytes.Reader {
		return bytes.NewReader(tarGz(t, map[string]string{"package.json": `{"name":"shop"}`, "server.js": "// " + label}))
	}
	upload := func(ref, label string, activate bool) (apps.Version, error) {
		return svc.Upload(ctx, actor, ref, archive(label), apps.DeployOptions{Source: sites.SourceUpload, Label: label, Activate: activate})
	}
	wait := func(appID, vid string) apps.Deploy {
		t.Helper()
		wctx, c := context.WithTimeout(ctx, 20*time.Second)
		defer c()
		d, err := svc.WaitDeploy(wctx, appID, vid)
		if err != nil {
			t.Fatalf("WaitDeploy: %v", err)
		}
		return d
	}
	get := func(ref string) apps.AppView {
		t.Helper()
		v, err := svc.Get(ctx, ref)
		if err != nil {
			t.Fatalf("Get %s: %v", ref, err)
		}
		return v
	}

	// Create and the first activation.
	shop, err := svc.Create(ctx, actor, apps.AppInput{Name: "shop", Runtime: apps.RuntimeNode, RuntimeVersion: "24.11.0"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if shop.UID != 200001 || shop.DesiredState != apps.DesiredRunning || shop.Config.StartCommand != "npm start" {
		t.Fatalf("created: %+v", shop)
	}
	if _, err := svc.Create(ctx, actor, apps.AppInput{Name: "old", Runtime: apps.RuntimeNode, RuntimeVersion: "18.0.0"}, false); !errors.Is(err, apps.ErrRuntimeNotInstalled) {
		t.Fatalf("missing runtime: %v", err)
	}
	v1, err := upload("shop", "v1", true)
	if err != nil {
		t.Fatal(err)
	}
	if d := wait(shop.ID, v1.ID); d.Stage != apps.DeployDone {
		t.Fatalf("v1 deploy: %+v", d)
	}
	view := get("shop")
	p1 := view.Port
	if view.Active == nil || view.Active.ID != v1.ID || view.Active.Status != apps.VersionReady || view.State.State != apps.StateRunning || p1 < apps.PortFirst {
		t.Fatalf("after v1: %+v", view)
	}
	if j.index("change "+strconv.Itoa(p1), 0) < 0 {
		t.Fatalf("ChangeApps did not store %d: %v", p1, j.all())
	}
	if c := j.index("clean tmp shop", 0); c < 0 || c > j.index("start "+strconv.Itoa(p1), 0) {
		t.Fatalf("tmp not emptied before the lone start: %v", j.all())
	}
	eventually(t, "health marker", func() bool { _, err := os.Stat(layout.MarkerPath(shop.ID)); return err == nil })
	if pub.find(events.AppDeployed, "version_id", v1.ID) == nil {
		t.Fatal("no app.deployed for v1")
	}
	// The runtime of a running app cannot change: nginx would switch to FastCGI while the Node.js instance serves.
	if _, err := svc.Update(ctx, actor, "shop", apps.AppInput{Runtime: apps.RuntimePHP, RuntimeVersion: "8.4.23"}, false); !errors.Is(err, apps.ErrRunning) {
		t.Fatalf("runtime change while running: %v", err)
	}

	// Zero-downtime deploy of v2: start B → healthy → ChangeApps → stop A.
	mark := len(j.all())
	v2, err := upload("shop", "v2", true)
	if err != nil {
		t.Fatal(err)
	}
	if d := wait(shop.ID, v2.ID); d.Stage != apps.DeployDone {
		t.Fatalf("v2 deploy: %+v", d)
	}
	view = get("shop")
	p2 := view.Port
	if p2 == p1 || view.Active.ID != v2.ID || view.PreviousVersionID != v1.ID {
		t.Fatalf("after v2: port %d (was %d) %+v", p2, p1, view.App)
	}
	sB := j.index("start "+strconv.Itoa(p2), mark)
	hB := j.index("healthy "+strconv.Itoa(p2), sB)
	cB := j.index("change "+strconv.Itoa(p2), hB)
	sA := j.index("stop "+strconv.Itoa(p1), cB)
	if sB < 0 || hB < 0 || cB < 0 || sA < 0 {
		t.Fatalf("deploy order: %v", j.all()[mark:])
	}
	if j.index("target app "+shop.ID, cB) < 0 {
		t.Fatalf("no TargetChanged after the switch: %v", j.all()[mark:])
	}
	if j.index("clean tmp shop", mark) >= 0 {
		t.Fatalf("tmp emptied while the old instance served: %v", j.all()[mark:])
	}

	// Rollback to v1 on a third port; nginx does not reload, so the v2 instance keeps running (nginx still routes to it).
	hs.mu.Lock()
	hs.reloadFails = true
	hs.mu.Unlock()
	if _, err := svc.Rollback(ctx, actor, "shop", false); err != nil {
		t.Fatal(err)
	}
	wait(shop.ID, v1.ID)
	view = get("shop")
	p3 := view.Port
	if p3 == p2 || view.Active.ID != v1.ID || view.PreviousVersionID != v2.ID || view.State.State != apps.StateRunning {
		t.Fatalf("after rollback: port %d %+v", p3, view.App)
	}
	time.Sleep(50 * time.Millisecond) // longer than the drain
	if j.index("stop "+strconv.Itoa(p2), 0) >= 0 {
		t.Fatalf("old instance stopped although nginx still routes to it: %v", j.all())
	}

	// A version whose instance never gets healthy leaves the live version alone; its instance is stopped.
	mark = len(j.all())
	v3, err := upload("shop", "broken", true)
	if err != nil {
		t.Fatal(err)
	}
	if d := wait(shop.ID, v3.ID); d.Stage != apps.DeployFailed || d.Error == "" {
		t.Fatalf("broken deploy: %+v", d)
	}
	view = get("shop")
	if view.Port != p3 || view.Active.ID != v1.ID || view.State.State != apps.StateRunning {
		t.Fatalf("after broken deploy: %+v", view)
	}
	pB := 0
	for _, l := range j.all()[mark:] {
		if p, ok := strings.CutPrefix(l, "start "); ok && p != strconv.Itoa(p3) {
			pB, _ = strconv.Atoi(p)
		}
	}
	if pB == 0 || j.index("stop "+strconv.Itoa(pB), mark) < 0 {
		t.Fatalf("broken instance not stopped: %v", j.all()[mark:])
	}
	if e := pub.find(events.AppDeployFailed, "version_id", v3.ID); e == nil || e.Fields["stage"] != apps.StageHealth || e.Fields["app_name"] != "shop" {
		t.Fatalf("deploy_failed: %+v", e)
	}
	if vs, err := svc.Versions(ctx, "shop"); err != nil || vs[0].ID != v3.ID || vs[0].Status != apps.VersionReady {
		t.Fatalf("v3 after failed deploy: %+v %v", vs, err)
	}

	// A start that read the app row before a zero-downtime switch was stored must not keep serving the old version on
	// a port nginx no longer routes to: the deploy restarts the app from the stored row.
	if _, err := svc.Create(ctx, actor, apps.AppInput{Name: "race", Runtime: apps.RuntimeNode, RuntimeVersion: "24.11.0"}, false); err != nil {
		t.Fatal(err)
	}
	r1, err := upload("race", "race-old", true)
	if err != nil {
		t.Fatal(err)
	}
	raceID := r1.AppID
	if d := wait(raceID, r1.ID); d.Stage != apps.DeployDone {
		t.Fatalf("race v1 deploy: %+v", d)
	}
	holdNew.Store(true)
	r2, err := upload("race", "race-new", true)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "race deploy in health", func() bool { d := get("race").Deploy; return d != nil && d.Stage == apps.DeployHealth })
	holdOld.Store(true)
	if _, err := svc.Stop(ctx, actor, "race", false); err != nil {
		t.Fatal(err)
	}
	eventually(t, "race stopped", func() bool { return get("race").State.State == apps.StateStopped })
	if _, err := svc.Start(ctx, actor, "race", false); err != nil {
		t.Fatal(err)
	}
	eventually(t, "race starting", func() bool { s := get("race").State; return s.State == apps.StateStarting && s.PID != 0 })
	holdNew.Store(false)
	if d := wait(raceID, r2.ID); d.Stage != apps.DeployDone {
		t.Fatalf("race v2 deploy: %+v", d)
	}
	holdOld.Store(false)
	serves := func(port int) string {
		res, err := http.Get("http://127.0.0.1:" + strconv.Itoa(port) + "/")
		if err != nil {
			return err.Error()
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	eventually(t, "race serves the stored version on the stored port", func() bool {
		v := get("race")
		return v.State.State == apps.StateRunning && v.State.InstancePort == v.Port && serves(v.Port) == "race-new"
	})

	// Builds: a failing build, ErrBusy while it runs.
	cfg := view.Config
	cfg.BuildCommand = "sleep 1; false"
	if _, err := svc.Update(ctx, actor, "shop", apps.AppInput{Config: cfg}, false); err != nil {
		t.Fatal(err)
	}
	// The build slot is shared with git builds: while another build holds it, the upload build waits in the queue.
	releaseSlot, err := slot.Acquire(ctx, "site blog #1")
	if err != nil {
		t.Fatal(err)
	}
	v4, err := upload("shop", "v4", false)
	if err != nil || v4.Status != apps.VersionBuilding {
		t.Fatalf("upload with build: %+v %v", v4, err)
	}
	time.Sleep(100 * time.Millisecond)
	if d := get("shop").Deploy; d == nil || d.Stage != apps.DeployQueued {
		t.Fatalf("build ran while the slot was held: %+v", d)
	}
	releaseSlot()
	if _, err := upload("shop", "v5", false); !errors.Is(err, apps.ErrBusy) {
		t.Fatalf("upload while building: %v", err)
	}
	// Stopping the app while its build runs must not sweep the app uid (the build runs as that uid).
	eventually(t, "build running", func() bool { d := get("shop").Deploy; return d != nil && d.Stage == apps.DeployBuilding })
	time.Sleep(50 * time.Millisecond)
	mark = len(j.all())
	if _, err := svc.Stop(ctx, actor, "shop", false); err != nil {
		t.Fatal(err)
	}
	eventually(t, "shop stopped", func() bool { return get("shop").State.State == apps.StateStopped })
	eventually(t, "kept instance stopped", func() bool { return j.index("stop "+strconv.Itoa(p2), 0) >= 0 })
	time.Sleep(100 * time.Millisecond)
	if j.index(fmt.Sprintf("sweep %d", shop.UID), mark) >= 0 {
		t.Fatalf("app uid swept during a build: %v", j.all()[mark:])
	}
	// A runtime change of a stopped app is stored through ChangeApps, so nginx renders the new kind at once.
	mark = len(j.all())
	if a, err := svc.Update(ctx, actor, "shop", apps.AppInput{Runtime: apps.RuntimePHP, RuntimeVersion: "8.4.23"}, false); err != nil || a.Runtime != apps.RuntimePHP {
		t.Fatalf("runtime change while stopped: %+v %v", a, err)
	}
	if j.index("change "+strconv.Itoa(p3), mark) < 0 {
		t.Fatalf("runtime change not stored through ChangeApps: %v", j.all()[mark:])
	}
	// An nginx-relevant change that is stored but that nginx did not load: the error comes back with the stored app.
	phpCfg := get("shop").App.Config
	phpCfg.PHP.DocumentRoot = "web"
	hs.mu.Lock()
	hs.reloadFails = true
	hs.mu.Unlock()
	if a, err := svc.Update(ctx, actor, "shop", apps.AppInput{Config: phpCfg}, false); err == nil || a.Config.PHP.DocumentRoot != "web" {
		t.Fatalf("update with a failed reload: %+v %v", a.Config.PHP, err)
	}
	if got := get("shop").App.Config.PHP.DocumentRoot; got != "web" {
		t.Fatalf("document root after a failed reload: %q", got)
	}
	if _, err := svc.Update(ctx, actor, "shop", apps.AppInput{Runtime: apps.RuntimeNode, RuntimeVersion: "24.11.0", Config: cfg}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, actor, "shop", false); err != nil {
		t.Fatal(err)
	}
	eventually(t, "shop running", func() bool { return get("shop").State.State == apps.StateRunning })
	if d := wait(shop.ID, v4.ID); d.Stage != apps.DeployFailed {
		t.Fatalf("failed build: %+v", d)
	}
	if vs, _ := svc.Versions(ctx, "shop"); vs[0].ID != v4.ID || vs[0].Status != apps.VersionFailed || vs[0].Stage != apps.StageBuild {
		t.Fatalf("v4: %+v", vs[0])
	}
	if e := pub.find(events.AppDeployFailed, "version_id", v4.ID); e == nil || e.Fields["stage"] != apps.StageBuild {
		t.Fatalf("build deploy_failed: %+v", e)
	}

	// Environment: a secret keeps its value with a nil Value; the audit lists names only.
	secret, other := "fake-secret-value-1", "debug"
	if _, err := svc.PutEnv(ctx, actor, "shop", []apps.EnvInput{{Name: "API_KEY", Value: &secret, Secret: true}, {Name: "LOG_LEVEL", Value: &other}}, false); err != nil {
		t.Fatal(err)
	}
	env, err := svc.PutEnv(ctx, actor, "shop", []apps.EnvInput{{Name: "API_KEY", Secret: true}, {Name: "LOG_LEVEL", Value: &other}}, false)
	if err != nil || env[0].Value != "" {
		t.Fatalf("PutEnv keep: %+v %v", env, err)
	}
	if stored, err := svc.StoredEnv(ctx, "shop"); err != nil || stored[0].Value != secret {
		t.Fatalf("secret not kept: %+v %v", stored, err)
	}
	if a, _ := svc.Resolve(ctx, "shop"); a.Env[0].Value != "" {
		t.Fatalf("Resolve returns a secret value: %+v", a.Env)
	}
	if a, err := svc.Update(ctx, actor, "shop", apps.AppInput{Config: cfg}, false); err != nil || a.Env[0].Value != "" {
		t.Fatalf("Update returns a secret value: %+v %v", a.Env, err)
	}
	if a, err := svc.Update(ctx, actor, "shop", apps.AppInput{Config: cfg}, true); err != nil || a.Env[0].Value != "" {
		t.Fatalf("Update (dry run) returns a secret value: %+v %v", a.Env, err)
	}
	rows, err := st.DB.QueryContext(ctx, st.Rebind("SELECT details_json FROM audit_log WHERE action = ?"), "app.env_updated")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(d, secret) || !strings.Contains(d, "API_KEY") {
			t.Fatalf("audit details: %s", d)
		}
		n++
	}
	rows.Close()
	if n != 2 {
		t.Fatalf("env audit entries: %d", n)
	}

	// Prebuilt (a Git build's packed output): no build although the app has a build command; the archive keeps its
	// layout (a single top folder is not stripped).
	preCfg := apps.DefaultConfig(apps.RuntimeNode)
	preCfg.BuildCommand = "exit 1"
	if _, err := svc.Create(ctx, actor, apps.AppInput{Name: "pre", Runtime: apps.RuntimeNode, RuntimeVersion: "24.11.0", Config: preCfg}, false); err != nil {
		t.Fatal(err)
	}
	mark = len(j.all())
	pre1, err := svc.Upload(ctx, actor, "pre", bytes.NewReader(tarGz(t, map[string]string{"apps/server.js": "// prebuilt"})),
		apps.DeployOptions{Source: sites.SourceGit, Label: "main@abc1234", Activate: true, Prebuilt: true})
	if err != nil || pre1.Status != apps.VersionReady {
		t.Fatalf("prebuilt upload: %+v %v", pre1, err)
	}
	if d := wait(pre1.AppID, pre1.ID); d.Stage != apps.DeployDone {
		t.Fatalf("prebuilt deploy: %+v", d)
	}
	if _, err := os.Stat(filepath.Join(layout.VersionDir(pre1.AppID, pre1.ID), "app", "apps", "server.js")); err != nil {
		t.Fatalf("prebuilt layout not kept: %v", err)
	}
	if j.index("start "+strconv.Itoa(get("pre").Port), mark) < 0 {
		t.Fatalf("prebuilt version not started: %v", j.all()[mark:])
	}
	if _, err := os.Stat(filepath.Join(layout.LogsDir(pre1.AppID), "build-"+pre1.ID+".log")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("prebuilt version was built: %v", err)
	}

	// Previews: their own uid and folders, only the preview variables, stopped and started with the app.
	webCfg := apps.DefaultConfig(apps.RuntimeNode)
	webCfg.KeepVersions = 1
	web, err := svc.Create(ctx, actor, apps.AppInput{Name: "web", Runtime: apps.RuntimeNode, RuntimeVersion: "24.11.0", Config: webCfg}, false)
	if err != nil {
		t.Fatal(err)
	}
	dbURL, mode := "postgres://fake-user:fake-pass@db.example.test/web", "preview"
	if _, err := svc.PutEnv(ctx, actor, "web", []apps.EnvInput{{Name: "DB_URL", Value: &dbURL, Secret: true}, {Name: "PUBLIC_MODE", Value: &mode, Preview: true}}, false); err != nil {
		t.Fatal(err)
	}
	w1, err := upload("web", "w1", true)
	if err != nil {
		t.Fatal(err)
	}
	wait(web.ID, w1.ID)
	deployPreview := func(slug, label string) (apps.Version, error) {
		f, err := os.CreateTemp(t.TempDir(), "spool")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		b := tarGz(t, map[string]string{"package.json": `{"name":"web"}`, "server.js": "// " + label})
		if _, err := f.Write(b); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		return svc.DeployPreview(ctx, actor, "web", slug, "feature/"+slug, f, int64(len(b)), "0000", apps.DeployOptions{Source: sites.SourceGit, Label: label})
	}
	previewOf := func(slug string) (apps.Preview, bool) {
		t.Helper()
		ps, err := svc.Previews(ctx, "web")
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range ps {
			if p.Slug == slug {
				return p, true
			}
		}
		return apps.Preview{}, false
	}
	hasVersion := func(id string) (apps.Version, bool) {
		vs, err := svc.Versions(ctx, "web")
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(vs, func(v apps.Version) bool { return v.ID == id })
		if i < 0 {
			return apps.Version{}, false
		}
		return vs[i], true
	}
	featDir := layout.PreviewDir(web.ID, "feat")
	mark = len(j.all())
	f1, err := deployPreview("feat", "feat-1")
	if err != nil || f1.PreviewSlug != "feat" || f1.Status != apps.VersionReady {
		t.Fatalf("preview deploy: %+v %v", f1, err)
	}
	pr, _ := previewOf("feat")
	if pr.State != apps.StateRunning || pr.Port == 0 || pr.Port == get("web").Port || pr.VersionID != f1.ID || pr.UID == web.UID || pr.UID <= apps.UIDBase {
		t.Fatalf("preview: %+v (app uid %d)", pr, web.UID)
	}
	call := rec.started(pr.Port)
	if call.uid != pr.UID || !slices.Contains(call.env, "PUBLIC_MODE=preview") || slices.ContainsFunc(call.env, func(e string) bool { return strings.HasPrefix(e, "DB_URL=") }) {
		t.Fatalf("preview instance uid %d, env %v", call.uid, call.env)
	}
	if call.dirs.Data != filepath.Join(featDir, "data") || call.dirs.Home != filepath.Join(featDir, "home") || call.dirs.Tmp != filepath.Join(featDir, "tmp") ||
		call.dirs.Version != filepath.Join(featDir, "versions", f1.ID) || call.dirs.Marker != filepath.Join(layout.RunDir, "apps", web.ID+"~feat.up") {
		t.Fatalf("preview dirs: %+v", call.dirs)
	}
	eventually(t, "preview marker", func() bool { _, err := os.Stat(call.dirs.Marker); return err == nil })
	if j.index(fmt.Sprintf("preview feat %d", pr.Port), mark) < 0 {
		t.Fatalf("ChangeApps did not see the preview port %d: %v", pr.Port, j.all()[mark:])
	}
	if _, err := os.Stat(filepath.Join(layout.VersionDir(web.ID, f1.ID), "app", "server.js")); err != nil {
		t.Fatalf("promotable copy of the preview version: %v", err)
	}

	// A new head: the old instance stops before the new one starts; the old preview version is gone.
	mark = len(j.all())
	f2, err := deployPreview("feat", "feat-2")
	if err != nil {
		t.Fatal(err)
	}
	pr2, _ := previewOf("feat")
	stopOld, startNew := j.index(fmt.Sprintf("stop %d", pr.Port), mark), j.index(fmt.Sprintf("start %d", pr2.Port), mark)
	if pr2.VersionID != f2.ID || pr2.UID != pr.UID || stopOld < 0 || startNew < stopOld {
		t.Fatalf("second preview deploy: %+v, %v", pr2, j.all()[mark:])
	}
	if _, ok := hasVersion(f1.ID); ok {
		t.Fatal("old preview version row kept")
	}
	for _, d := range []string{layout.VersionDir(web.ID, f1.ID), filepath.Join(featDir, "versions", f1.ID)} {
		if _, err := os.Stat(d); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("old preview version files kept: %s %v", d, err)
		}
	}
	// keep_versions 1: production deploys never prune a preview version.
	for _, l := range []string{"w2", "w3", "w4"} {
		v, err := upload("web", l, true)
		if err != nil {
			t.Fatal(err)
		}
		wait(web.ID, v.ID)
	}
	if _, ok := hasVersion(f2.ID); !ok {
		t.Fatal("prune removed the preview version")
	}
	if _, ok := hasVersion(w1.ID); ok {
		t.Fatal("prune kept w1")
	}

	// Stop and Start of the app stop and start its previews.
	mark = len(j.all())
	if _, err := svc.Stop(ctx, actor, "web", false); err != nil {
		t.Fatal(err)
	}
	eventually(t, "app and preview stopped", func() bool {
		p, _ := previewOf("feat")
		return p.State == apps.StateStopped && get("web").State.State == apps.StateStopped
	})
	if j.index(fmt.Sprintf("stop %d", pr2.Port), mark) < 0 {
		t.Fatalf("preview instance not stopped: %v", j.all()[mark:])
	}
	if _, err := svc.Start(ctx, actor, "web", false); err != nil {
		t.Fatal(err)
	}
	eventually(t, "preview running again", func() bool { p, _ := previewOf("feat"); return p.State == apps.StateRunning })

	// DeletePreview: instance stopped, row, files and version gone.
	pr3, _ := previewOf("feat")
	mark = len(j.all())
	if err := svc.DeletePreview(ctx, "web", "feat"); err != nil {
		t.Fatal(err)
	}
	if _, ok := previewOf("feat"); ok {
		t.Fatal("preview row kept")
	}
	if _, ok := hasVersion(f2.ID); ok || j.index(fmt.Sprintf("stop %d", pr3.Port), mark) < 0 {
		t.Fatalf("deleted preview: version kept %v, %v", ok, j.all()[mark:])
	}
	if _, err := os.Stat(featDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preview folder kept: %v", err)
	}
	// P14-U (A-C1): a git build of a preview runs as the preview's own uid in <preview>/build, never as the app uid;
	// its first deploy keeps the slot; deleting the preview removes the build folder.
	pb, err := svc.PrepareBuild(ctx, "web", "gb", "feature/gb")
	if err != nil {
		t.Fatal(err)
	}
	gbDir := layout.PreviewDir(web.ID, "gb")
	if pb.UID == web.UID || pb.UID <= apps.UIDBase || pb.Root != filepath.Join(gbDir, "build") || pb.Home != filepath.Join(pb.Root, "home") {
		t.Fatalf("preview build %+v (app uid %d)", pb, web.UID)
	}
	for _, d := range []string{pb.Src, pb.Home, pb.Tmp} {
		if fi, err := os.Stat(d); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("build folder %s: %v %v", d, fi, err)
		}
	}
	if _, err := svc.RunPreviewBuild(ctx, web.ID, "gb", sandbox.Spec{Mode: sandbox.ModeDU, Target: pb.Home}, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if uids := rec.ranAs(pb.Home); !slices.Equal(uids, []int{pb.UID}) {
		t.Fatalf("preview build ran as %v, want %d", uids, pb.UID)
	}
	if _, err := deployPreview("gb", "gb-1"); err != nil {
		t.Fatal(err)
	}
	if p, _ := previewOf("gb"); p.UID != pb.UID {
		t.Fatalf("deployed preview uid %d, build uid %d", p.UID, pb.UID)
	}
	if err := svc.DeletePreview(ctx, "web", "gb"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(gbDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preview build folder kept: %v", err)
	}
	// Promote: a preview version goes live with Activate and stays when its preview is deleted.
	fx, err := deployPreview("fix", "fix-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Activate(ctx, actor, "web", fx.ID, false); err != nil {
		t.Fatal(err)
	}
	if d := wait(web.ID, fx.ID); d.Stage != apps.DeployDone {
		t.Fatalf("promote: %+v", d)
	}
	if err := svc.DeletePreview(ctx, "web", "fix"); err != nil {
		t.Fatal(err)
	}
	if v, ok := hasVersion(fx.ID); !ok || v.PreviewSlug != "" || get("web").Active.ID != fx.ID {
		t.Fatalf("promoted version: %+v %v", v, ok)
	}

	// Lockfile hook: a version with a build command is reported once, when its build made it ready, with its app folder.
	gate := filepath.Join(t.TempDir(), "gate")
	lbCfg := apps.DefaultConfig(apps.RuntimeNode)
	lbCfg.BuildCommand = "until [ -e " + gate + " ]; do sleep 0.05; done"
	if _, err := svc.Create(ctx, actor, apps.AppInput{Name: "lockb", Runtime: apps.RuntimeNode, RuntimeVersion: "24.11.0", Config: lbCfg}, false); err != nil {
		t.Fatal(err)
	}
	lb, err := upload("lockb", "lb1", false)
	if err != nil || lb.Status != apps.VersionBuilding {
		t.Fatalf("lockb upload: %+v %v", lb, err)
	}
	eventually(t, "lockb build running", func() bool { d := get("lockb").Deploy; return d != nil && d.Stage == apps.DeployBuilding })
	if r := lh.readyOf(lb.ID); len(r) != 0 {
		t.Fatalf("VersionReady before the build finished: %+v", r)
	}
	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if d := wait(lb.AppID, lb.ID); d.Stage != apps.DeployDone {
		t.Fatalf("lockb build: %+v", d)
	}
	if r := lh.readyOf(lb.ID); len(r) != 1 || r[0].TargetKind != lockfile.KindApp || r[0].TargetID != lb.AppID || r[0].Files != nil ||
		r[0].Dir != filepath.Join(layout.VersionDir(lb.AppID, lb.ID), "app") {
		t.Fatalf("VersionReady after the build: %+v", r)
	}

	// 20 builds wait or run in the instance; the 21st is refused.
	slow := apps.DefaultConfig(apps.RuntimeNode)
	slow.BuildCommand = "exec sleep 30"
	for i := range 21 {
		name := fmt.Sprintf("b%d", i)
		if _, err := svc.Create(ctx, actor, apps.AppInput{Name: name, Runtime: apps.RuntimeNode, RuntimeVersion: "24.11.0", Config: slow}, false); err != nil {
			t.Fatal(err)
		}
		_, err := upload(name, name, false)
		if i < 20 && err != nil {
			t.Fatalf("build %d: %v", i, err)
		}
		if i == 20 && !errors.Is(err, apps.ErrBuildBusy) {
			t.Fatalf("21st build: %v", err)
		}
	}

	// Restart of npme: a new service on the same store starts shop on its stored port.
	stop1()
	if s := j.index("stop "+strconv.Itoa(p3), 0); s < 0 {
		t.Fatalf("shutdown did not stop shop: %v", j.all())
	}
	mark = len(j.all())
	svc, _ = start(opts(true))
	svc.SetLockfileHook(lh)
	eventually(t, "shop restarted", func() bool { return get("shop").State.State == apps.StateRunning })
	if j.index("start "+strconv.Itoa(p3), mark) < 0 {
		t.Fatalf("not started on the stored port %d: %v", p3, j.all()[mark:])
	}
	if vs, _ := svc.Versions(ctx, "b0"); vs[0].Status != apps.VersionFailed {
		t.Fatalf("interrupted build: %+v", vs[0])
	}

	// Delete: refused while a host serves the app (also when only the ChangeApps guard sees the host).
	appHost := hosts.Host{ID: "0193f0a0-0000-7000-8000-000000000001", Kind: hosts.KindApp, Domains: []string{"shop.example.test"}, App: &hosts.AppConfig{AppID: shop.ID}}
	hs.set([]hosts.Host{appHost}, []hosts.Host{appHost})
	if _, err := svc.Delete(ctx, actor, "shop", false); !errors.Is(err, hosts.ErrInUse) || !errors.Is(err, apps.ErrInUse) {
		t.Fatalf("delete in use: %v", err)
	}
	hs.set(nil, []hosts.Host{appHost})
	if _, err := svc.Delete(ctx, actor, "shop", false); !errors.Is(err, hosts.ErrInUse) {
		t.Fatalf("delete in use (guard): %v", err)
	}
	eventually(t, "shop running again", func() bool { return get("shop").State.State == apps.StateRunning })
	hs.set(nil, nil)
	mark = len(j.all())
	if _, err := svc.Delete(ctx, actor, "shop", false); err != nil {
		t.Fatal(err)
	}
	if j.index("target app "+shop.ID, mark) < 0 {
		t.Fatalf("no TargetChanged after the delete: %v", j.all()[mark:])
	}
	if _, err := svc.Resolve(ctx, "shop"); !errors.Is(err, apps.ErrNotFound) {
		t.Fatalf("deleted app: %v", err)
	}
	var left int
	if err := st.DB.QueryRowContext(ctx, st.Rebind("SELECT COUNT(*) FROM app_versions WHERE app_id = ?"), shop.ID).Scan(&left); err != nil || left != 0 {
		t.Fatalf("version rows left: %d %v", left, err)
	}
	if _, err := os.Stat(layout.AppDir(shop.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("app folder left: %v", err)
	}
	// A deleted app whose files could not be removed keeps its uid slot: the next app gets another one.
	if os.Geteuid() != 0 {
		gone, err := svc.Create(ctx, actor, apps.AppInput{Name: "gone", Runtime: apps.RuntimeNode, RuntimeVersion: "24.11.0"}, false)
		if err != nil {
			t.Fatal(err)
		}
		stuck := layout.AppDir(gone.ID) // npme cannot unlink its folders (the clean as the app uid empties only them)
		if err := os.Chmod(stuck, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(stuck, 0o700) })
		if _, err := svc.Delete(ctx, actor, "gone", false); err != nil {
			t.Fatal(err)
		}
		next, err := svc.Create(ctx, actor, apps.AppInput{Name: "next", Runtime: apps.RuntimeNode, RuntimeVersion: "24.11.0"}, false)
		if err != nil || next.UID == gone.UID {
			t.Fatalf("uid of a deleted app with files left reused: %d %d %v", next.UID, gone.UID, err)
		}
	}

	// Outside apps mode every change is refused.
	off := apps.New(opts(false))
	val := "x"
	for name, err := range map[string]error{
		"create": func() error {
			_, err := off.Create(ctx, actor, apps.AppInput{Name: "x", Runtime: apps.RuntimeNode}, false)
			return err
		}(),
		"update": func() error { _, err := off.Update(ctx, actor, "b0", apps.AppInput{}, false); return err }(),
		"delete": func() error { _, err := off.Delete(ctx, actor, "b0", false); return err }(),
		"env": func() error {
			_, err := off.PutEnv(ctx, actor, "b0", []apps.EnvInput{{Name: "A", Value: &val}}, false)
			return err
		}(),
		"start":   func() error { _, err := off.Start(ctx, actor, "b0", false); return err }(),
		"stop":    func() error { _, err := off.Stop(ctx, actor, "b0", false); return err }(),
		"restart": func() error { _, err := off.Restart(ctx, actor, "b0", false); return err }(),
		"upload": func() error {
			_, err := off.Upload(ctx, actor, "b0", archive("x"), apps.DeployOptions{Source: sites.SourceUpload})
			return err
		}(),
		"build":          func() error { _, err := off.Build(ctx, actor, "b0", "1", false); return err }(),
		"activate":       func() error { _, err := off.Activate(ctx, actor, "b0", "1", false); return err }(),
		"rollback":       func() error { _, err := off.Rollback(ctx, actor, "b0", false); return err }(),
		"delete_version": func() error { _, err := off.DeleteVersion(ctx, actor, "b0", "1", false); return err }(),
		"settings":       func() error { _, err := off.UpdateSettings(ctx, actor, apps.DefaultSettings(), false); return err }(),
	} {
		if !errors.Is(err, apps.ErrDisabled) {
			t.Errorf("%s while disabled: %v", name, err)
		}
	}

	// The php-fpm config of an instance.
	php := apps.App{ID: "0193f0a0-0000-7000-8000-0000000000aa", Runtime: apps.RuntimePHP, Config: apps.DefaultConfig(apps.RuntimePHP)}
	if err := php.Config.Normalize(apps.RuntimePHP, 8081); err != nil {
		t.Fatal(err)
	}
	appDir := filepath.Join(layout.AppsDir, php.ID)
	conf, err := apps.PHPFPMConfig(php, layout.Dirs(php, "0193f0a0-0000-7000-8000-0000000000bb"), 20005, []string{"DB_HOST=db.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"listen = 127.0.0.1:20005",
		"open_basedir] = \"" + appDir + "/versions/0193f0a0-0000-7000-8000-0000000000bb/app:" + appDir + "/data:" + appDir + "/tmp\"",
		"ping.path = /__npme_ping",
		`env[DB_HOST] = "db.example.test"`,
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("php-fpm config lacks %q:\n%s", want, conf)
		}
	}
	if _, err := apps.PHPFPMConfig(php, layout.Dirs(php, "v"), 20005, []string{"X=${HOME}"}); err == nil {
		t.Error("php-fpm config accepted ${…}")
	}
}
