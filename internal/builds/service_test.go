package builds

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/gitsrc"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	svcShop = "0193f000-0000-7000-8000-000000000011"
	svcAPI  = "0193f000-0000-7000-8000-000000000012"
	hostKey = "SHA256:presentedFingerprintOfTheTestServer"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type headsGit struct {
	mu    sync.Mutex
	heads map[string]string
	err   error
	lists int
}

func (g *headsGit) set(heads map[string]string, err error) {
	g.mu.Lock()
	g.heads, g.err = heads, err
	g.mu.Unlock()
}

func (g *headsGit) ListHeads(_ context.Context, r gitsrc.Remote) (map[string]string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.lists++
	if r.Auth.Kind == AuthSSHKey && r.Auth.HostKey == "" {
		return nil, &gitsrc.HostKeyError{Host: "git.example.test", Port: 22, Status: gitsrc.HostKeyUnknown, Fingerprint: hostKey,
			Line: "git.example.test ssh-ed25519 AAAAfake"}
	}
	if g.err != nil {
		return nil, g.err
	}
	return maps.Clone(g.heads), nil
}

func (g *headsGit) Snapshot(context.Context, gitsrc.Remote, string, int64) (*gitsrc.Snapshot, error) {
	return nil, errors.New("not used")
}

type stubTargets struct {
	mu       sync.Mutex
	previews map[TargetKind]bool
	deleted  []string
	hold     chan struct{} // when set, DeletePreview waits for it to close
}

func (f *stubTargets) Resolve(_ context.Context, kind TargetKind, ref string) (Target, error) {
	switch {
	case kind == TargetSite && (ref == "shop" || ref == svcShop):
		return Target{Kind: kind, ID: svcShop, Name: "shop", SandboxAvailable: true}, nil
	case kind == TargetApp && (ref == "api" || ref == svcAPI):
		return Target{Kind: kind, ID: svcAPI, Name: "api", UID: 200001, SandboxAvailable: true}, nil
	}
	return Target{}, errors.New("target not found")
}

func (f *stubTargets) HostsOf(context.Context, TargetKind, string) ([]string, []string, error) {
	return []string{"host-1"}, []string{"*.preview.example.test"}, nil
}

func (f *stubTargets) DeletePreview(_ context.Context, _ TargetKind, _, slug string) error {
	f.mu.Lock()
	f.deleted = append(f.deleted, slug)
	hold := f.hold
	f.mu.Unlock()
	if hold != nil {
		<-hold
	}
	return nil
}

func (f *stubTargets) PreviewsAvailable(kind TargetKind) (bool, string) {
	if f.previews[kind] {
		return true, ""
	}
	return false, "app previews are off in this test"
}

func (f *stubTargets) SetStartCommand(context.Context, Actor, string, string) error { return nil }

func (f *stubTargets) deletedSlugs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.deleted)
}

type recPublisher struct {
	mu       sync.Mutex
	events   []events.Event
	resolved []string
}

func (p *recPublisher) Publish(e events.Event) {
	p.mu.Lock()
	p.events = append(p.events, e)
	p.mu.Unlock()
}

func (p *recPublisher) Resolve(t, key string) {
	p.mu.Lock()
	p.resolved = append(p.resolved, t+"/"+key)
	p.mu.Unlock()
}

func (p *recPublisher) ofType(t string) []events.Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []events.Event
	for _, e := range p.events {
		if e.Type == t {
			out = append(out, e)
		}
	}
	return out
}

// stubRun replaces the pipeline: it records the builds and returns result (succeeded by default). With block set it
// waits for the end of ctx and returns cancelled, like the pipeline.
type stubRun struct {
	mu      sync.Mutex
	builds  []Build
	result  func(b Build) Result
	block   bool
	started chan string
}

func (f *stubRun) run(ctx context.Context, _ Source, _ Target, b Build, _ gitsrc.Remote) Result {
	f.mu.Lock()
	f.builds = append(f.builds, b)
	block, result := f.block, f.result
	f.mu.Unlock()
	if block {
		f.started <- b.ID
		<-ctx.Done()
		return Result{Status: StatusCancelled, Stage: StageBuild, Error: "the build was cancelled"}
	}
	if result != nil {
		return result(b)
	}
	return Result{Status: StatusSucceeded, Stage: StageDone, Commit: gitsrc.CommitInfo{SHA: b.Commit.SHA, Subject: "test"}, VersionID: "v-" + b.Commit.SHA}
}

func (f *stubRun) ran() []Build {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.builds)
}

type svcFixture struct {
	st      *store.Store
	box     *secretbox.Box
	clock   *fakeClock
	git     *headsGit
	targets *stubTargets
	pub     *recPublisher
	runner  *stubRun
	svc     *Service
	dir     string
}

func newSvcFixture(t *testing.T) *svcFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(dir, "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, "INSERT INTO sites (id, name, keep_versions, active_version_id, previous_version_id, next_number, created_at, updated_at) VALUES (?, 'shop', 10, '', '', 1, 0, 0)", svcShop); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, "INSERT INTO apps (id, name, uid, runtime_kind, runtime_version, config_json, env_sealed, port, desired_state, stop_reason, "+
		"active_version_id, previous_version_id, next_number, disk_bytes, created_at, updated_at) VALUES (?, 'api', 200001, 'node', '24.11.0', '{}', '', 0, 'stopped', '', '', '', 1, 0, 0, 0)", svcAPI); err != nil {
		t.Fatal(err)
	}
	f := &svcFixture{st: st, box: box, clock: &fakeClock{t: testNow}, git: &headsGit{}, targets: &stubTargets{previews: map[TargetKind]bool{TargetSite: true}},
		pub: &recPublisher{}, runner: &stubRun{started: make(chan string, 1)}, dir: dir}
	f.svc = f.newService()
	if err := f.svc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *svcFixture) newService() *Service {
	svc := New(Options{Store: f.st, Box: f.box, Audit: audit.NewLogger(f.st, f.clock.now), Events: f.pub, Git: f.git,
		Targets: f.targets, BuildsDir: filepath.Join(f.dir, "builds"), Now: f.clock.now})
	svc.run = f.runner.run
	return svc
}

var testActor = Actor{Principal: authz.SessionPrincipal("user-1", "admin"), IP: "192.0.2.10"}

func ptrTo(s string) *string { return &s }

func siteInput() SourceInput {
	return SourceInput{TargetKind: TargetSite, TargetRef: "shop", RepoURL: "https://git.example.test/octo-org/octo-site.git",
		AuthKind: AuthToken, Token: ptrTo("fake-token-123"), Branch: "main", Enabled: true, AutoDeploy: true, AutoInstallRuntime: true,
		PollIntervalSeconds: 120}
}

func (f *svcFixture) create(t *testing.T, in SourceInput) Created {
	t.Helper()
	c, err := f.svc.Create(context.Background(), testActor, in, false)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// builds returns the builds of the source, oldest first.
func (f *svcFixture) builds(t *testing.T, sourceID string) []Build {
	t.Helper()
	list, _, err := f.svc.Builds(context.Background(), BuildFilter{SourceID: sourceID, Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(list)
	return list
}

func (f *svcFixture) source(t *testing.T, id string) Source {
	t.Helper()
	src, err := f.svc.repo.GetSource(context.Background(), f.st.DB, id)
	if err != nil {
		t.Fatal(err)
	}
	return src
}

func (f *svcFixture) branches(t *testing.T, id string) map[string]Branch {
	t.Helper()
	rows, err := f.svc.repo.Branches(context.Background(), f.st.DB, id)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Branch{}
	for _, r := range rows {
		out[r.Name] = r
	}
	return out
}

// pollNow advances the clock past every next_poll_at and runs one scheduler tick.
func (f *svcFixture) pollNow() {
	f.clock.add(3 * time.Minute)
	f.svc.tick(context.Background())
}

func (f *svcFixture) drain() {
	for f.svc.runNext(context.Background()) {
	}
}

func summary(list []Build) string {
	var parts []string
	for _, b := range list {
		parts = append(parts, fmt.Sprintf("%s:%s:%s:%s:%s", b.Branch, b.PreviewSlug, b.Commit.SHA, b.Trigger, b.Status))
	}
	return strings.Join(parts, " ")
}

func signedPush(secret, branch string) (http.Header, []byte) {
	body := []byte(fmt.Sprintf(`{"ref":"refs/heads/%s","after":"%s"}`, branch, strings.Repeat("b", 40)))
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	h := http.Header{}
	h.Set("X-GitHub-Event", "push")
	h.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(m.Sum(nil)))
	return h, body
}

func TestBuildsService(t *testing.T) {
	ctx := context.Background()

	t.Run("create", func(t *testing.T) {
		f := newSvcFixture(t)
		in := siteInput()
		in.Webhook = true
		c := f.create(t, in)
		if len(c.WebhookSecret) != 43 || c.Source.Token != "" || !c.Source.TokenSet || !c.Source.WebhookEnabled || c.Source.BuildUID != 210001 {
			t.Fatalf("created: secret %d chars, view %+v", len(c.WebhookSecret), c.Source)
		}
		var details string
		if err := f.st.DB.QueryRowContext(ctx, "SELECT details_json FROM audit_log WHERE action = 'git_source.created'").Scan(&details); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(details, "fake-token-123") || strings.Contains(details, c.WebhookSecret) || !strings.Contains(details, `"token_set":true`) {
			t.Fatalf("audit details: %s", details)
		}
		if _, err := f.svc.Create(ctx, testActor, siteInput(), false); !errors.Is(err, ErrSourceExists) {
			t.Fatalf("second source: %v", err)
		}
	})

	t.Run("poll", func(t *testing.T) {
		f := newSvcFixture(t)
		id := f.create(t, siteInput()).Source.ID
		f.git.set(map[string]string{"main": "a1"}, nil)
		f.svc.tick(ctx) // due right after create
		f.drain()
		if got := summary(f.builds(t, id)); got != "main::a1:poll:succeeded" {
			t.Fatalf("first poll: %s", got)
		}
		f.pollNow()
		f.drain()
		if n := len(f.builds(t, id)); n != 1 {
			t.Fatalf("same head built again: %s", summary(f.builds(t, id)))
		}
		// A newer head replaces a queued build (the worker is not running).
		f.git.set(map[string]string{"main": "a2"}, nil)
		f.pollNow()
		f.git.set(map[string]string{"main": "a3"}, nil)
		f.pollNow()
		if got := summary(f.builds(t, id)); got != "main::a1:poll:succeeded main::a2:poll:superseded main::a3:poll:queued" {
			t.Fatalf("supersede: %s", got)
		}
		f.drain()
		if ran := f.runner.ran(); len(ran) != 2 || ran[1].Commit.SHA != "a3" {
			t.Fatalf("ran: %s", summary(ran))
		}
	})

	t.Run("webhook", func(t *testing.T) {
		f := newSvcFixture(t)
		in := siteInput()
		in.Webhook = true
		c := f.create(t, in)
		id := c.Source.ID
		f.git.set(map[string]string{"main": "a1"}, nil)
		f.svc.tick(ctx)
		f.drain()
		f.git.set(map[string]string{"main": "a2"}, nil)
		h, body := signedPush(c.WebhookSecret, "main")
		push, err := f.svc.Webhook(ctx, c.Source.WebhookID, h, body)
		if err != nil || push.Branch != "main" || !f.source(t, id).PollNow {
			t.Fatalf("webhook: %+v %v", push, err)
		}
		before := f.git.lists
		f.svc.tick(ctx) // no clock change: only poll_now makes it due
		f.drain()
		if f.git.lists != before+1 || f.source(t, id).PollNow {
			t.Fatalf("lists %d → %d", before, f.git.lists)
		}
		if got := summary(f.builds(t, id)); got != "main::a1:poll:succeeded main::a2:webhook:succeeded" {
			t.Fatalf("webhook build: %s", got)
		}
		// A replayed delivery costs one more ls-remote, no build.
		if _, err := f.svc.Webhook(ctx, c.Source.WebhookID, h, body); err != nil {
			t.Fatal(err)
		}
		f.svc.tick(ctx)
		f.drain()
		if f.git.lists != before+2 || len(f.builds(t, id)) != 2 {
			t.Fatalf("replay: lists %d, builds %s", f.git.lists, summary(f.builds(t, id)))
		}
		h.Set("X-Hub-Signature-256", "sha256="+strings.Repeat("0", 64))
		if _, err := f.svc.Webhook(ctx, c.Source.WebhookID, h, body); !errors.Is(err, gitsrc.ErrSignature) {
			t.Fatalf("wrong signature: %v", err)
		}
	})

	t.Run("previews", func(t *testing.T) {
		f := newSvcFixture(t)
		in := siteInput()
		in.Previews = PreviewSettings{Enabled: true, Max: 2}
		id := f.create(t, in).Source.ID
		f.git.set(map[string]string{"main": "m1", "feature/a": "f1", "feature-a": "f2", "fix/b": "x1"}, nil)
		f.svc.tick(ctx)
		sum := sha256.Sum256([]byte("feature/a"))
		hexSlug := "feature-a-" + hex.EncodeToString(sum[:])[:6]
		want := "main::m1:poll:queued feature-a:feature-a:f2:poll:queued feature/a:" + hexSlug + ":f1:poll:queued"
		if got := summary(f.builds(t, id)); got != want {
			t.Fatalf("preview builds:\n got %s\nwant %s", got, want)
		}
		br := f.branches(t, id)
		if br["fix/b"].Status != BranchSkippedLimit || br["main"].PreviewSlug != "" {
			t.Fatalf("branches: %+v", br)
		}
		f.drain()
		if ran := f.runner.ran(); len(ran) != 3 || ran[0].Branch != "main" {
			t.Fatalf("production first: %s", summary(ran))
		}

		f.git.set(map[string]string{"main": "m1", "feature-a": "f2", "fix/b": "x1"}, nil)
		f.pollNow()
		if del := f.targets.deletedSlugs(); !slices.Equal(del, []string{hexSlug}) {
			t.Fatalf("deleted previews: %v", del)
		}
		if _, ok := f.branches(t, id)["feature/a"]; ok {
			t.Fatal("vanished branch row kept")
		}
		f.pollNow()
		f.drain()
		if b := f.builds(t, id); b[len(b)-1].Branch != "fix/b" || b[len(b)-1].PreviewSlug != "fix-b" || b[len(b)-1].Status != StatusSucceeded {
			t.Fatalf("fix/b after a free slot: %s", summary(b))
		}

		// No new head for 15 days: the TTL removes the rest; the same heads do not bring them back.
		f.clock.add(15 * 24 * time.Hour)
		f.svc.housekeeping(ctx)
		if del := f.targets.deletedSlugs(); !slices.Equal(del, []string{hexSlug, "feature-a", "fix-b"}) {
			t.Fatalf("expired previews: %v", del)
		}
		n := len(f.builds(t, id))
		f.pollNow()
		if len(f.builds(t, id)) != n || slices.Contains(f.targets.deletedSlugs(), "main") {
			t.Fatalf("after the TTL: %s", summary(f.builds(t, id)))
		}

		app := SourceInput{TargetKind: TargetApp, TargetRef: "api", RepoURL: "https://git.example.test/octo-org/octo-site.git", AuthKind: AuthNone,
			Branch: "main", Enabled: true, Previews: PreviewSettings{Enabled: true}}
		if _, err := f.svc.Create(ctx, testActor, app, false); !errors.Is(err, ErrPreviewUnavailable) {
			t.Fatalf("app previews: %v", err)
		}
	})

	t.Run("poll failures", func(t *testing.T) {
		f := newSvcFixture(t)
		id := f.create(t, siteInput()).Source.ID
		f.git.set(nil, fmt.Errorf("%w: dial tcp 192.0.2.1:443: i/o timeout", gitsrc.ErrUnreachable))
		var waits []time.Duration
		for range 3 {
			f.clock.add(time.Hour)
			f.svc.tick(ctx)
			src := f.source(t, id)
			waits = append(waits, src.NextPollAt.Sub(f.clock.now()))
		}
		if waits[0] != 240*time.Second || waits[1] != 480*time.Second || waits[2] != 960*time.Second {
			t.Fatalf("backoff: %v", waits)
		}
		ev := f.pub.ofType(events.GitSourceFailed)
		if len(ev) != 1 || ev[0].Key != id || ev[0].Fields["failures"] != "3" || !slices.Equal(ev[0].HostIDs, []string{"host-1"}) {
			t.Fatalf("events: %+v", ev)
		}
		f.git.set(map[string]string{"main": "a1"}, nil)
		f.clock.add(time.Hour)
		f.svc.tick(ctx)
		if !slices.Contains(f.pub.resolved, events.GitSourceFailed+"/"+id) || f.source(t, id).PollFailures != 0 {
			t.Fatalf("resolve: %v", f.pub.resolved)
		}
	})

	t.Run("failure events", func(t *testing.T) {
		f := newSvcFixture(t)
		f.targets.previews[TargetApp] = true
		appSent := true // apps published app.deploy_failed itself (extract or switch failure)
		f.runner.result = func(b Build) Result {
			stage := StageBuild
			if b.TargetKind == TargetApp {
				stage = StageDeploy
			}
			return Result{Status: StatusFailed, Stage: stage, Error: "build command exited with code 1", Commit: gitsrc.CommitInfo{SHA: b.Commit.SHA},
				EventSent: b.TargetKind == TargetApp && appSent}
		}
		in := siteInput()
		in.Previews = PreviewSettings{Enabled: true}
		f.create(t, in)
		app := f.create(t, SourceInput{TargetKind: TargetApp, TargetRef: "api", RepoURL: "https://git.example.test/octo-org/octo-api.git",
			AuthKind: AuthNone, Branch: "main", Enabled: true, PollIntervalSeconds: 120})
		f.git.set(map[string]string{"main": strings.Repeat("c", 40), "feature": "f1"}, nil)
		f.svc.tick(ctx)
		f.drain()
		if n := len(f.runner.ran()); n != 3 {
			t.Fatalf("ran %d builds", n)
		}
		ev := f.pub.ofType(events.SiteDeployFailed)
		if len(ev) != 1 || ev[0].Key != svcShop || ev[0].Fields["stage"] != "build" || ev[0].Fields["build_number"] != "1" ||
			ev[0].Fields["commit"] != strings.Repeat("c", 40) || ev[0].Fields["source"] != "git" {
			t.Fatalf("site events: %+v", ev)
		}
		if ev := f.pub.ofType(events.AppDeployFailed); len(ev) != 0 {
			t.Fatalf("app event from the builds service: %+v", ev)
		}
		// A deploy failure apps did not publish (busy claim, full disk, timeout): the builds service sends it once (B-I4).
		appSent = false
		if _, err := f.svc.Trigger(ctx, testActor, app.Source.ID, ""); err != nil {
			t.Fatal(err)
		}
		f.drain()
		if ev := f.pub.ofType(events.AppDeployFailed); len(ev) != 1 || ev[0].Key != svcAPI || ev[0].Fields["stage"] != "deploy" {
			t.Fatalf("app events: %+v", ev)
		}
	})

	t.Run("cancel", func(t *testing.T) {
		f := newSvcFixture(t)
		id := f.create(t, siteInput()).Source.ID
		f.git.set(map[string]string{"main": "a1"}, nil)
		f.svc.tick(ctx)
		queued := f.builds(t, id)[0]
		if b, err := f.svc.Cancel(ctx, testActor, queued.ID); err != nil || b.Status != StatusCancelled {
			t.Fatalf("cancel queued: %+v %v", b, err)
		}
		if _, err := f.svc.Cancel(ctx, testActor, queued.ID); !errors.Is(err, ErrNotCancellable) {
			t.Fatalf("cancel finished: %v", err)
		}
		b, err := f.svc.Trigger(ctx, testActor, id, "")
		if err != nil || b.Trigger != TriggerManual || b.Commit.SHA != "a1" {
			t.Fatalf("trigger: %+v %v", b, err)
		}
		f.runner.block = true
		done := make(chan struct{})
		go func() {
			f.svc.runNext(ctx)
			close(done)
		}()
		<-f.runner.started
		if err := f.svc.BeforeTargetDelete(ctx, "site", svcShop); err != nil {
			t.Fatal(err)
		}
		<-done
		got, err := f.svc.Build(ctx, b.ID)
		if err != nil || got.Status != StatusCancelled || !strings.Contains(got.Error, "target is being deleted") {
			t.Fatalf("running build: %+v %v", got, err)
		}
	})

	t.Run("disable and delete", func(t *testing.T) {
		f := newSvcFixture(t)
		in := siteInput()
		in.Previews = PreviewSettings{Enabled: true}
		id := f.create(t, in).Source.ID
		f.git.set(map[string]string{"main": "a1", "feature": "f1"}, nil)
		f.svc.tick(ctx)
		f.drain()
		// Disabling cancels queued builds.
		f.git.set(map[string]string{"main": "a2", "feature": "f1"}, nil)
		f.pollNow()
		off := in
		off.Enabled, off.Token = false, nil
		if _, err := f.svc.Update(ctx, testActor, id, off, false); err != nil {
			t.Fatal(err)
		}
		if b := f.builds(t, id); b[len(b)-1].Commit.SHA != "a2" || b[len(b)-1].Status != StatusCancelled {
			t.Fatalf("after disable: %s", summary(b))
		}
		on := in
		on.Token = nil
		if _, err := f.svc.Update(ctx, testActor, id, on, false); err != nil {
			t.Fatal(err)
		}
		// A poll and a trigger while Delete removes the previews start nothing.
		f.targets.hold = make(chan struct{})
		f.git.set(map[string]string{"main": "a3", "feature": "f2"}, nil)
		deleted := make(chan error, 1)
		go func() { deleted <- f.svc.Delete(ctx, testActor, id, false) }()
		for len(f.targets.deletedSlugs()) == 0 {
			time.Sleep(time.Millisecond)
		}
		n := len(f.builds(t, id))
		f.pollNow()
		if _, err := f.svc.Trigger(ctx, testActor, id, ""); !errors.Is(err, ErrNotFound) {
			t.Fatalf("trigger during delete: %v", err)
		}
		if len(f.builds(t, id)) != n || f.svc.runNext(ctx) {
			t.Fatalf("build during delete: %s", summary(f.builds(t, id)))
		}
		close(f.targets.hold)
		if err := <-deleted; err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.Get(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("source after delete: %v", err)
		}
	})

	t.Run("restart", func(t *testing.T) {
		f := newSvcFixture(t)
		id := f.create(t, siteInput()).Source.ID
		f.git.set(map[string]string{"main": "a1"}, nil)
		if err := f.svc.repo.PutBranch(ctx, f.st.DB, &Branch{SourceID: id, Name: "main", HeadSHA: "r0", BuiltSHA: "r0"}); err != nil {
			t.Fatal(err)
		}
		var running, queued Build
		for i, st := range []Status{StatusRunning, StatusQueued} {
			b := Build{SourceID: id, Branch: "main", Commit: gitsrc.CommitInfo{SHA: fmt.Sprint("r", i)}, Trigger: TriggerPoll, Status: st, Stage: StageQueued}
			if err := f.svc.repo.InsertBuild(ctx, f.st.DB, &b); err != nil {
				t.Fatal(err)
			}
			if st == StatusRunning {
				running = b
			} else {
				queued = b
			}
		}
		svc := f.newService()
		if err := svc.Load(ctx); err != nil {
			t.Fatal(err)
		}
		if b, _ := svc.Build(ctx, running.ID); b.Status != StatusFailed || b.Error != "interrupted by a restart" {
			t.Fatalf("running after restart: %+v", b)
		}
		// The interrupted production head is built again by the next poll.
		if br := f.branches(t, id)["main"]; br.BuiltSHA != "" || !f.source(t, id).PollNow {
			t.Fatalf("interrupted head not retried: %+v", br)
		}
		rctx, cancel := context.WithCancel(ctx)
		stopped := make(chan struct{})
		go func() {
			svc.Run(rctx)
			close(stopped)
		}()
		deadline := time.Now().Add(5 * time.Second)
		for {
			if b, _ := svc.Build(ctx, queued.ID); b.Status == StatusSucceeded {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the queued build did not run after the restart")
			}
			time.Sleep(10 * time.Millisecond)
		}
		svc.Shutdown(ctx)
		cancel()
		<-stopped
	})

	t.Run("preview build uid", func(t *testing.T) {
		// P14-U: site preview builds run as the source's second build uid, never as the production build uid.
		f := newSvcFixture(t)
		src := f.source(t, f.create(t, siteInput()).Source.ID)
		prod, err1 := f.svc.target(ctx, src, false)
		prev, err2 := f.svc.target(ctx, src, true)
		if err1 != nil || err2 != nil || prod.UID != src.BuildUID || prev.UID != src.BuildUID+PreviewBuildUIDOffset || prev.UID > apps.BuildUIDLast {
			t.Fatalf("uids %d %d (build uid %d) %v %v", prod.UID, prev.UID, src.BuildUID, err1, err2)
		}
	})

	t.Run("crash loop", func(t *testing.T) {
		// A commit interrupted by a restart a second time (it may crash npme) is not queued again (A-I3).
		f := newSvcFixture(t)
		id := f.create(t, siteInput()).Source.ID
		if err := f.svc.repo.PutBranch(ctx, f.st.DB, &Branch{SourceID: id, Name: "main", HeadSHA: "c1", BuiltSHA: "c1"}); err != nil {
			t.Fatal(err)
		}
		var running Build
		for i := 0; i < 2; i++ {
			if i == 1 { // the retry queued the commit again
				if err := f.svc.repo.PutBranch(ctx, f.st.DB, &Branch{SourceID: id, Name: "main", HeadSHA: "c1", BuiltSHA: "c1"}); err != nil {
					t.Fatal(err)
				}
				if _, err := f.st.DB.ExecContext(ctx, "UPDATE git_sources SET poll_now = 0"); err != nil {
					t.Fatal(err)
				}
			}
			running = Build{SourceID: id, Branch: "main", Commit: gitsrc.CommitInfo{SHA: "c1"}, Trigger: TriggerPoll, Status: StatusRunning, Stage: StageInstall}
			if err := f.svc.repo.InsertBuild(ctx, f.st.DB, &running); err != nil {
				t.Fatal(err)
			}
			if err := f.newService().Load(ctx); err != nil { // a restart while the build ran
				t.Fatal(err)
			}
		}
		b, _ := f.svc.Build(ctx, running.ID)
		if b.Status != StatusFailed || !strings.HasPrefix(b.Error, "interrupted by a restart again") {
			t.Fatalf("second interruption: %+v", b)
		}
		if f.source(t, id).PollNow || f.branches(t, id)["main"].BuiltSHA != "c1" {
			t.Fatal("the commit is retried again")
		}
		if ev := f.pub.ofType(events.SiteDeployFailed); len(ev) != 1 || ev[0].Fields["stage"] != "install" {
			t.Fatalf("events: %+v", ev)
		}
	})

	t.Run("trust host key", func(t *testing.T) {
		f := newSvcFixture(t)
		in := siteInput()
		in.RepoURL, in.AuthKind, in.Token = "git@git.example.test:octo-org/octo-site.git", AuthSSHKey, nil
		c := f.create(t, in)
		if !strings.HasPrefix(c.Source.SSHPublic, "ssh-ed25519 ") || c.Source.SSHSeed != nil {
			t.Fatalf("deploy key: %+v", c.Source)
		}
		var he *gitsrc.HostKeyError
		err := f.svc.TrustHostKey(ctx, testActor, c.Source.ID, "SHA256:somethingElse")
		if !errors.As(err, &he) || he.Status != gitsrc.HostKeyMismatch || f.source(t, c.Source.ID).HostKey != "" {
			t.Fatalf("wrong fingerprint: %v", err)
		}
		if err := f.svc.TrustHostKey(ctx, testActor, c.Source.ID, hostKey); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := f.st.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_log WHERE action = 'git_source.host_key_trusted'").Scan(&n); err != nil || n != 1 {
			t.Fatalf("audit: %d %v", n, err)
		}
		if got := f.source(t, c.Source.ID).HostKey; got != "git.example.test ssh-ed25519 AAAAfake" {
			t.Fatalf("stored host key %q", got)
		}
	})
}
