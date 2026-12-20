package fleet_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/notify"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
)

// fakeRunner stands in for the uptime remote runner of the instance.
type fakeRunner struct {
	mu      sync.Mutex
	defs    []uptime.ProbeDef
	sets    int
	running bool
	pauses  int
	checks  []string
	out     chan []uptime.RemoteResult
}

func (f *fakeRunner) Set(defs []uptime.ProbeDef) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.defs, f.sets = slices.Clone(defs), f.sets+1
}
func (f *fakeRunner) Pause() { f.mu.Lock(); f.running = false; f.pauses++; f.mu.Unlock() }
func (f *fakeRunner) Resume() {
	f.mu.Lock()
	f.running = true
	f.mu.Unlock()
}
func (f *fakeRunner) Results() <-chan []uptime.RemoteResult { return f.out }
func (f *fakeRunner) CheckNow(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checks = append(f.checks, id)
	return slices.ContainsFunc(f.defs, func(d uptime.ProbeDef) bool { return d.ID == id })
}
func (f *fakeRunner) state() ([]uptime.ProbeDef, int, bool, int, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.defs), f.sets, f.running, f.pauses, slices.Clone(f.checks)
}

// fakeSink stands in for the controller's uptime service.
type fakeSink struct {
	mu      sync.Mutex
	reports map[string][]uptime.RemoteResult
	gone    []string
}

func (s *fakeSink) ReportRemote(id string, rs []uptime.RemoteResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reports[id] = append(s.reports[id], rs...)
}
func (s *fakeSink) RemoteGone(id string) { s.mu.Lock(); s.gone = append(s.gone, id); s.mu.Unlock() }
func (s *fakeSink) got(id string) ([]uptime.RemoteResult, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, g := range s.gone {
		if g == id {
			n++
		}
	}
	return slices.Clone(s.reports[id]), n
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *logBuf) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// TestProbesOverFleet runs remote probes over a real fleet connection: a monitor that checks from selected [B]
// reaches B's runner with its secrets; B's results reach the controller's sink; a disconnect reports the instance gone
// and pauses the runner; Check now asks B to probe. Review Focus 5: the instance's state, skipped texts, the controller's
// instance status and every log line hold neither secret; a fleet preset without uptime:write empties the runner and
// the controller shows the reason for B's location.
func TestProbesOverFleet(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const headerSecret, passSecret = "key-secret-7f3a", "pw-secret-91bc"
	logs := &logBuf{}
	log := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	host, ctrlKey := testKey(t), testKey(t)

	// the instance's clock is 10 minutes behind: its results still count on the controller's clock
	instNow := func() time.Time { return time.Now().Add(-10 * time.Minute) }
	is := open(t)
	in, _, instRepo := notifyOn(t, is, nil)
	runner := &fakeRunner{out: make(chan []uptime.RemoteResult, 1)}
	applier := fleet.NewShareApplier(fleet.ShareApplierOptions{Repo: instRepo, Notify: in, Probes: runner, Log: log})
	m := fleet.NewMember(fleet.MemberOptions{
		Repo: instRepo, Identity: host, Tokens: authz.NewTokens(is, time.Now), Version: "dev", Shares: applier, Probes: runner,
		Now: instNow,
		Log: log, Health: func(context.Context) fleet.Health { return fleet.Health{NginxRunning: true, DataFreeBytes: 5 << 30} },
	})
	sock := fleet.NewSocket(fleet.SocketOptions{Repo: instRepo, Identity: host, Limiter: auth.NewLoginLimiter(time.Now), Pair: m.Pair, Member: m})
	srv := httptest.NewTLSServer(sock.Handler())
	defer srv.Close()
	mctx, mstop := context.WithCancel(ctx)
	mran := make(chan struct{})
	go func() { m.Run(mctx); close(mran) }()
	defer func() { mstop(); <-mran }()

	cs := open(t)
	cn, _, crepo := notifyOn(t, cs, nil)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	up := uptime.New(uptime.Options{Store: cs, Box: box, Log: log})
	sink := &fakeSink{reports: map[string][]uptime.RemoteResult{}}
	ctrl := fleet.NewController(fleet.ControllerOptions{
		Repo: crepo, Identity: ctrlKey, Version: "dev", HTTPClient: srv.Client(), Log: log, Probes: sink,
		Name: func(context.Context) string { return "home" },
		Shares: fleet.NewShareSource(fleet.ShareSourceOptions{Notify: cn, Uptime: up, Repo: crepo,
			HostKeys: fleet.HostKeysFunc(hostList(nil)), Identity: ctrlKey, Log: log}),
	})
	up.SetOnProbesChanged(ctrl.SharesChanged)
	cctx, cstop := context.WithCancel(ctx)
	cran := make(chan struct{})
	go func() { ctrl.Run(cctx); close(cran) }()
	defer func() { cstop(); <-cran }()

	secret, _, err := fleet.NewPairing(ctx, instRepo, time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := ctrl.Add(ctx, userActor.Principal, fleet.ConnText{URL: srv.URL + "/api/fleet/connect",
		HostKeyFP: fleet.Fingerprint(host.PublicKey()), Secret: secret}.Encode(), "edge")
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	waitFor(t, ctx, "connected", func() bool { _, ok, _, _ := ctrl.Lookup(inst.ID); return ok })

	mon := uptime.DefaultMonitor(uptime.TypeHTTP)
	mon.Name = "Shop"
	mon.HTTP.URL = "https://shop.example.test/health"
	mon.HTTP.Headers = []uptime.HTTPHeader{{Name: "X-Api-Key", Value: headerSecret, Secret: true}}
	mon.HTTP.BasicAuthUser, mon.HTTP.BasicAuthPassword = "probe", passSecret
	mon.CheckFrom = uptime.CheckFrom{Mode: uptime.CheckSelected, Instances: []string{uptime.LocalLocation, inst.ID}}
	view, err := up.CreateMonitor(ctx, userActor, mon, false)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, "the probe on B's runner", func() bool { d, _, run, _, _ := runner.state(); return len(d) == 1 && run })
	defs, _, _, _, _ := runner.state()
	if d := defs[0]; d.ID != view.ID || d.HTTP == nil || d.HTTP.Headers[0].Value != headerSecret || d.HTTP.BasicAuthPassword != passSecret {
		t.Fatalf("definition on the instance %+v", d)
	}

	// results of B reach the controller
	at := instNow().UTC().Truncate(time.Millisecond)
	runner.out <- []uptime.RemoteResult{{MonitorID: view.ID, At: at, OK: true, MS: 7, StatusCode: 200}}
	waitFor(t, ctx, "B's result on the controller", func() bool { rs, _ := sink.got(inst.ID); return len(rs) == 1 })
	if rs, _ := sink.got(inst.ID); rs[0].MonitorID != view.ID || !rs[0].OK || rs[0].MS != 7 ||
		time.Since(rs[0].At).Abs() > 5*time.Second {
		t.Fatalf("result %+v", rs[0])
	}

	// Check now asks B
	ctrl.ProbeNow(view.ID, []string{inst.ID})
	waitFor(t, ctx, "check now on B", func() bool { _, _, _, _, c := runner.state(); return slices.Contains(c, view.ID) })

	// Review Focus 5: no secret in the instance's state, the /fleet/shares answer, the controller's status or the logs
	copies, skipped, err := applier.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "/fleet/shares", nil)
	resp, err := ctrl.Do(ctx, inst.ID, req)
	if err != nil {
		t.Fatal(err)
	}
	answer, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(answer), fleet.KindProbe) {
		t.Fatalf("the instance does not report its probe copy: %s", answer)
	}
	noSecret := func(what string, v any) {
		t.Helper()
		b, _ := json.Marshal(v)
		if s := string(b); strings.Contains(s, headerSecret) || strings.Contains(s, passSecret) {
			t.Fatalf("%s holds a secret: %s", what, s)
		}
	}
	noSecret("state", copies)
	noSecret("skipped", skipped)
	noSecret("GET /fleet/shares", string(answer))
	noSecret("instance status", ctrl.Status())

	// disconnect: B is gone at once and its runner pauses
	_, _, _, pauses, _ := runner.state()
	ctrl.Reconnect(inst.ID)
	waitFor(t, ctx, "RemoteGone(B)", func() bool { _, n := sink.got(inst.ID); return n >= 1 })
	waitFor(t, ctx, "runner paused", func() bool { _, _, _, p, _ := runner.state(); return p > pauses })
	waitFor(t, ctx, "reconnected", func() bool { _, ok, _, _ := ctrl.Lookup(inst.ID); return ok })

	// rights without uptime:write: the probes are dropped and the controller names the reason for B
	if err := m.SetPreset(ctx, userActor.Principal, "analytics-readonly"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, "runner emptied", func() bool { d, _, _, _, _ := runner.state(); return len(d) == 0 })
	ctrl.SharesChanged()
	waitFor(t, ctx, "the reason on the controller", func() bool {
		for _, st := range ctrl.Status() {
			if st.ID == inst.ID && strings.Contains(st.ProbeSkips[view.ID], "uptime:write") {
				return true
			}
		}
		return false
	})
	if d, _, _, _, _ := runner.state(); len(d) != 0 {
		t.Fatalf("probes applied without uptime:write: %+v", d)
	}
	_, skipped, _ = applier.State(ctx)
	if !slices.ContainsFunc(skipped, func(s string) bool { return strings.Contains(s, "do not include uptime:write") }) {
		t.Fatalf("skipped %q", skipped)
	}
	noSecret("skipped without the right", skipped)
	noSecret("instance status without the right", ctrl.Status())

	// probes_allowed is false: the next sync that writes (a new shared channel) carries no probe definitions, so no
	// secret goes to the instance (an apply with probes would list the rights text again and call the runner)
	_, setsBefore, _, _, _ := runner.state()
	if _, err := cn.CreateChannel(ctx, userActor, notify.Channel{Name: "Hook", Type: "webhook", Enabled: true,
		Config: map[string]string{"format": "json"}, Secrets: map[string]string{"url": "https://hooks.example.test/a"}}, false); err != nil {
		t.Fatal(err)
	}
	ctrl.SharesChanged()
	waitFor(t, ctx, "the channel copy", func() bool { l, _ := in.ListChannels(ctx); return len(l) == 1 })
	_, skipped, _ = applier.State(ctx)
	if _, sets, _, _, _ := runner.state(); sets != setsBefore || slices.ContainsFunc(skipped, func(s string) bool {
		return strings.Contains(s, "uptime:write")
	}) {
		t.Fatalf("probe definitions were sent to an instance without uptime:write: sets %d→%d, skipped %q", setsBefore, sets, skipped)
	}
	for _, x := range ctrl.Status() {
		if x.ID == inst.ID && !strings.Contains(x.ProbeSkips[view.ID], "uptime:write") {
			t.Fatalf("reason after the sync: %q", x.ProbeSkips[view.ID])
		}
	}
	if out := logs.String(); strings.Contains(out, headerSecret) || strings.Contains(out, passSecret) {
		t.Fatalf("a log line holds a secret:\n%s", out)
	}
}
