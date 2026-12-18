package builds

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/gitsrc"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/runtimes"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
)

type fakeGit struct{ fs fstest.MapFS }

func (g *fakeGit) ListHeads(context.Context, gitsrc.Remote) (map[string]string, error) {
	return map[string]string{"main": "c0ffee"}, nil
}

func (g *fakeGit) Snapshot(context.Context, gitsrc.Remote, string, int64) (*gitsrc.Snapshot, error) {
	return gitsrc.NewTestSnapshot(gitsrc.CommitInfo{SHA: "c0ffee", Subject: "init", Author: "Octo", Time: time.Unix(1700000000, 0)}, g.fs), nil
}

// fakeSandbox runs the Go modes in process on the real workspace paths; builds call build (nil = exit 0), the
// output check runs as a real shell.
type fakeSandbox struct {
	mu          sync.Mutex
	specs       []sandbox.Spec
	uids        []int
	swept       int
	sweptUIDs   []int
	previewRoot string // PrepareAppPreview creates the preview workspaces below it
	duBytes     int64
	duOnly      string // base name of the one folder duBytes is reported for ("" = every folder)
	extractErr  error
	build       func(ctx context.Context, s sandbox.Spec, out io.Writer) (apps.Exit, error)
}

func (f *fakeSandbox) Run(ctx context.Context, t Target, s sandbox.Spec, stdin *os.File, out io.Writer) (apps.Exit, error) {
	f.mu.Lock()
	f.specs, f.uids = append(f.specs, s), append(f.uids, t.UID)
	f.mu.Unlock()
	switch s.Mode {
	case sandbox.ModeExtract:
		if f.extractErr != nil {
			return apps.Exit{Code: sandbox.ExitMode}, f.extractErr
		}
	case sandbox.ModeDU:
		if f.duBytes > 0 && (f.duOnly == "" || filepath.Base(s.Target) == f.duOnly) {
			fmt.Fprintf(out, `{"bytes":%d,"files":1}`+"\n", f.duBytes)
			return apps.Exit{}, nil
		}
	case sandbox.ModeBuild:
		if s.Argv[2] == outputCheck {
			cmd := exec.CommandContext(ctx, s.Argv[0], s.Argv[1:]...)
			cmd.Stdout = out
			_ = cmd.Run()
			return apps.Exit{Code: cmd.ProcessState.ExitCode()}, nil
		}
		if f.build == nil {
			return apps.Exit{}, nil
		}
		return f.build(ctx, s, out)
	}
	if err := sandbox.RunGoMode(ctx, s, stdin, out, apps.PackNotes(out)); err != nil {
		return apps.Exit{Code: sandbox.ExitMode}, &apps.LaunchError{Code: sandbox.ExitMode, Text: err.Error()}
	}
	return apps.Exit{}, nil
}

func (f *fakeSandbox) Sweep(_ context.Context, t Target) (int, error) {
	f.mu.Lock()
	f.swept++
	f.sweptUIDs = append(f.sweptUIDs, t.UID)
	f.mu.Unlock()
	return 0, nil
}

// PrepareAppPreview gives the preview uid 200002 and a workspace in previewRoot/<slug>/build.
func (f *fakeSandbox) PrepareAppPreview(_ context.Context, _, slug, _ string) (apps.PreviewBuild, error) {
	root := filepath.Join(f.previewRoot, slug, "build")
	pb := apps.PreviewBuild{UID: 200002, Root: root, Src: filepath.Join(root, "src"), Home: filepath.Join(root, "home"), Tmp: filepath.Join(root, "tmp")}
	for _, d := range []string{pb.Src, pb.Home, pb.Tmp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return apps.PreviewBuild{}, err
		}
	}
	return pb, nil
}

func (f *fakeSandbox) buildSpecs() []sandbox.Spec {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []sandbox.Spec
	for _, s := range f.specs {
		if s.Mode == sandbox.ModeBuild && s.Argv[2] != outputCheck {
			out = append(out, s)
		}
	}
	return out
}

type fakeHandoff struct {
	calls     int
	kind      TargetKind
	activate  bool
	files     map[string]string
	lockfiles []lockfile.File
}

func (h *fakeHandoff) take(kind TargetKind, r io.Reader, activate bool, lockfiles []lockfile.File) (string, error) {
	h.calls++
	h.kind, h.activate, h.files, h.lockfiles = kind, activate, map[string]string{}, lockfiles
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return "v1", nil
		}
		if err != nil {
			return "", err
		}
		if hdr.Typeflag == tar.TypeReg {
			b, err := io.ReadAll(tr)
			if err != nil {
				return "", err
			}
			h.files[strings.TrimPrefix(hdr.Name, "./")] = string(b)
		}
	}
}

func (h *fakeHandoff) DeploySite(_ context.Context, _ Build, _ string, r io.Reader, activate bool, lockfiles []lockfile.File) (string, error) {
	return h.take(TargetSite, r, activate, lockfiles)
}

func (h *fakeHandoff) DeployApp(_ context.Context, _ Build, _ string, r io.Reader, activate bool, lockfiles []lockfile.File) (string, error) {
	return h.take(TargetApp, r, activate, lockfiles)
}

type fakeRuntimes struct {
	mu        sync.Mutex
	dir       string
	installed map[string]bool // node versions
	avail     []runtimes.Available
	installs  []string
}

func (f *fakeRuntimes) Dir(kind runtimes.Kind, v string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return filepath.Join(f.dir, string(kind)+"-"+v), f.installed[v]
}

func (f *fakeRuntimes) Available(context.Context, bool) ([]runtimes.Available, error) {
	return f.avail, nil
}

func (f *fakeRuntimes) List(context.Context) ([]runtimes.Installed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []runtimes.Installed
	for v := range f.installed {
		out = append(out, runtimes.Installed{Kind: runtimes.KindNode, Version: v, Status: runtimes.StatusInstalled, Dir: filepath.Join(f.dir, "node-"+v)})
	}
	return out, nil
}

func (f *fakeRuntimes) Install(_ context.Context, _ runtimes.Kind, v string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.installs = append(f.installs, v)
	f.installed[v] = true
	return nil
}

type pipeEnv struct {
	p   *Pipeline
	sb  *fakeSandbox
	h   *fakeHandoff
	rt  *fakeRuntimes
	set Settings
	src Source
	t   Target
}

func newPipeEnv(t *testing.T, repo fstest.MapFS) *pipeEnv {
	dir := t.TempDir()
	e := &pipeEnv{sb: &fakeSandbox{previewRoot: filepath.Join(dir, "previews")}, h: &fakeHandoff{}, set: DefaultSettings(),
		rt: &fakeRuntimes{dir: filepath.Join(dir, "runtimes"), installed: map[string]bool{"24.11.1": true},
			avail: []runtimes.Available{{Kind: runtimes.KindNode, Version: "24.11.1", LTS: "Krypton"}, {Kind: runtimes.KindNode, Version: "22.21.0", LTS: "Jod"}}},
		src: Source{ID: "src1", AutoDeploy: true, AutoInstallRuntime: true, Token: "fake-token-123"},
		t:   Target{Kind: TargetSite, ID: "site1", UID: 210001, SandboxAvailable: true}}
	builds := filepath.Join(dir, "builds")
	e.p = &Pipeline{Git: &fakeGit{fs: repo}, Sandbox: e.sb, Runtimes: e.rt, Handoff: e.h,
		Logs: NewLogStore(filepath.Join(builds, "logs"), nil), BuildsDir: builds,
		Settings: func() Settings { return e.set }, Chown: func(string, int, int) error { return nil },
		Statfs: func(string) (uint64, error) { return 10 << 30, nil }}
	return e
}

func (e *pipeEnv) run(ctx context.Context, id string) Result {
	return e.p.Run(ctx, e.src, e.t, Build{ID: id, Number: 1, Branch: "main"}, gitsrc.Remote{})
}

func (e *pipeEnv) log(t *testing.T, id string) string {
	t.Helper()
	text, _, err := e.p.Logs.Tail(id, 0)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// stages lists the stages of the log lines in order, without repeats.
func (e *pipeEnv) stages(t *testing.T, id string) []string {
	var out []string
	for _, l := range strings.Split(e.log(t, id), "\n") {
		f := strings.Fields(l)
		if len(f) > 1 && (len(out) == 0 || out[len(out)-1] != f[1]) {
			out = append(out, f[1])
		}
	}
	return out
}

func writeDist(dir, name string) {
	_ = os.MkdirAll(filepath.Join(dir, name), 0o755)
	_ = os.WriteFile(filepath.Join(dir, name, "index.html"), []byte("built"), 0o644)
}

func blockUntilCancel(saw *atomic.Bool) func(ctx context.Context, s sandbox.Spec, out io.Writer) (apps.Exit, error) {
	return func(ctx context.Context, s sandbox.Spec, _ io.Writer) (apps.Exit, error) {
		<-ctx.Done()
		saw.Store(true)
		return apps.Exit{Code: -1, Signal: "SIGKILL"}, ctx.Err()
	}
}

func TestPipeline(t *testing.T) {
	viteRepo := func(extra ...string) fstest.MapFS {
		return files(append([]string{"package.json", `{"scripts":{"build":"vite build"},"devDependencies":{"vite":"7"}}`,
			"package-lock.json", "{}", "index.html", "<h1>source</h1>"}, extra...)...)
	}
	buildDist := func(_ context.Context, s sandbox.Spec, _ io.Writer) (apps.Exit, error) {
		if strings.Contains(s.Argv[2], "run build") {
			writeDist(s.Dir, "dist")
		}
		return apps.Exit{}, nil
	}
	ctx := context.Background()

	t.Run("static no build", func(t *testing.T) {
		e := newPipeEnv(t, files("index.html", "<h1>hi</h1>"))
		e.t.SandboxAvailable = false
		e.p.Runtimes = nil
		res := e.run(ctx, "b-static")
		if res.Status != StatusSucceeded || res.VersionID != "v1" {
			t.Fatalf("result %+v", res)
		}
		if len(e.sb.specs) != 0 {
			t.Errorf("sandbox called: %+v", e.sb.specs)
		}
		if e.h.files["index.html"] != "<h1>hi</h1>" || !e.h.activate {
			t.Errorf("handoff files %v activate %v", e.h.files, e.h.activate)
		}
	})

	t.Run("vite", func(t *testing.T) {
		e := newPipeEnv(t, viteRepo())
		e.sb.build = buildDist
		res := e.run(ctx, "b-vite")
		if res.Status != StatusSucceeded {
			t.Fatalf("result %+v\n%s", res, e.log(t, "b-vite"))
		}
		want := []string{"fetch", "prepare", "runtime", "install", "build", "package", "deploy", "done"}
		if got := e.stages(t, "b-vite"); !slices.Equal(got, want) {
			t.Errorf("stages %v, want %v", got, want)
		}
		for _, u := range e.sb.uids {
			if u != 210001 {
				t.Fatalf("uid %d", u)
			}
		}
		ws := e.p.workspace("src1")
		specs := e.sb.buildSpecs()
		if len(specs) != 2 {
			t.Fatalf("build specs %d", len(specs))
		}
		for _, s := range specs {
			if s.Nice != 10 || s.OOMScoreAdj != 1000 || !s.IOPrio || !slices.Equal(s.RWDirs, []string{ws.Src, ws.Home, ws.Tmp}) {
				t.Errorf("spec %+v", s)
			}
			if !slices.Contains(s.Env, "CI=true") || !slices.Contains(s.Env, "NPME_GIT_SHA=c0ffee") ||
				slices.ContainsFunc(s.Env, func(v string) bool { return strings.HasPrefix(v, "NODE_ENV=") }) {
				t.Errorf("env %v", s.Env)
			}
		}
		if res.Plan == nil || res.Plan.NodeVersion != "24.11.1" {
			t.Errorf("plan %+v", res.Plan)
		}
		if len(e.h.files) != 1 || e.h.files["index.html"] != "built" {
			t.Errorf("deployed %v", e.h.files)
		}
	})

	t.Run("needs sandbox", func(t *testing.T) {
		e := newPipeEnv(t, viteRepo())
		e.t.SandboxAvailable = false
		res := e.run(ctx, "b-nosb")
		if res.Status != StatusFailed || res.Stage != StagePrepare || res.Error != NeedsSandboxText || e.h.calls != 0 {
			t.Fatalf("result %+v, handoff %d", res, e.h.calls)
		}
	})

	t.Run("server on site", func(t *testing.T) {
		e := newPipeEnv(t, files("package.json", `{"scripts":{"build":"next build"},"dependencies":{"next":"15"}}`))
		res := e.run(ctx, "b-next")
		if res.Status != StatusFailed || res.Stage != StageFetch || !strings.Contains(res.Error, "This project needs a server (next-server)") {
			t.Fatalf("result %+v", res)
		}
	})

	t.Run("build fails", func(t *testing.T) {
		e := newPipeEnv(t, viteRepo())
		e.sb.build = func(_ context.Context, s sandbox.Spec, _ io.Writer) (apps.Exit, error) {
			if strings.Contains(s.Argv[2], "run build") {
				return apps.Exit{Code: 1}, nil
			}
			return apps.Exit{}, nil
		}
		res := e.run(ctx, "b-fail")
		if res.Status != StatusFailed || res.Stage != StageBuild || res.Error != "build command exited with code 1" || e.h.calls != 0 {
			t.Fatalf("result %+v, handoff %d", res, e.h.calls)
		}
		if ents, err := os.ReadDir(e.p.workspace("src1").Src); err != nil || len(ents) != 0 {
			t.Errorf("src not cleaned: %v %v", ents, err)
		}
	})

	t.Run("missing output", func(t *testing.T) {
		e := newPipeEnv(t, viteRepo())
		e.sb.build = func(_ context.Context, s sandbox.Spec, _ io.Writer) (apps.Exit, error) {
			if strings.Contains(s.Argv[2], "run build") {
				writeDist(s.Dir, "out")
			}
			return apps.Exit{}, nil
		}
		res := e.run(ctx, "b-missing")
		if res.Status != StatusFailed || res.Stage != StagePackage || !strings.Contains(res.Error, "output folder dist does not exist") ||
			!strings.Contains(res.Error, "out") || e.h.calls != 0 {
			t.Fatalf("result %+v", res)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		e := newPipeEnv(t, viteRepo())
		e.p.minute, e.set.TimeoutMinutes = 100*time.Millisecond, 2
		var saw atomic.Bool
		e.sb.build = blockUntilCancel(&saw)
		res := e.run(ctx, "b-timeout")
		if res.Status != StatusFailed || !strings.Contains(res.Error, "2 minutes") || !saw.Load() {
			t.Fatalf("result %+v, cancel seen %v", res, saw.Load())
		}
	})

	t.Run("disk", func(t *testing.T) {
		// The dependency cache (home) counts too (A-I4): workspace_max_mb + cache_max_mb over src, tmp and home.
		e := newPipeEnv(t, viteRepo())
		e.p.minute, e.set.TimeoutMinutes, e.set.WorkspaceMaxMB, e.set.CacheMaxMB = 100*time.Millisecond, 180, 512, 0
		e.sb.duBytes, e.sb.duOnly = 600<<20, "home"
		var saw atomic.Bool
		e.sb.build = blockUntilCancel(&saw)
		res := e.run(ctx, "b-disk")
		if res.Status != StatusFailed || res.Error != "the build used more than 512 MB of disk (workspace_max_mb + cache_max_mb)" {
			t.Fatalf("result %+v", res)
		}
	})

	t.Run("cancel", func(t *testing.T) {
		e := newPipeEnv(t, viteRepo())
		cctx, cancel := context.WithCancel(ctx)
		defer cancel()
		e.sb.build = func(ctx context.Context, s sandbox.Spec, _ io.Writer) (apps.Exit, error) {
			cancel()
			<-ctx.Done()
			return apps.Exit{Code: -1, Signal: "SIGKILL"}, ctx.Err()
		}
		res := e.run(cctx, "b-cancel")
		if res.Status != StatusCancelled || res.Stage != StageInstall {
			t.Fatalf("result %+v", res)
		}
	})

	t.Run("extract rejected", func(t *testing.T) {
		e := newPipeEnv(t, viteRepo())
		e.sb.extractErr = &apps.LaunchError{Code: sandbox.ExitMode, Text: `entry "../x" escapes the root`}
		res := e.run(ctx, "b-extract")
		if res.Status != StatusFailed || res.Stage != StagePrepare || !strings.Contains(res.Error, `entry "../x" escapes the root`) {
			t.Fatalf("result %+v", res)
		}
	})

	t.Run("runtime auto-install", func(t *testing.T) {
		e := newPipeEnv(t, viteRepo(".nvmrc", "22\n"))
		e.rt.installed = map[string]bool{}
		e.sb.build = buildDist
		res := e.run(ctx, "b-rt")
		if res.Status != StatusSucceeded || !slices.Equal(e.rt.installs, []string{"22.21.0"}) || res.Plan.NodeVersion != "22.21.0" {
			t.Fatalf("result %+v, installs %v", res, e.rt.installs)
		}
		if !slices.Contains(e.stages(t, "b-rt"), "runtime") || !strings.Contains(e.log(t, "b-rt"), "installing Node 22.21.0") {
			t.Errorf("log:\n%s", e.log(t, "b-rt"))
		}

		e = newPipeEnv(t, viteRepo(".nvmrc", "22\n"))
		e.rt.installed = map[string]bool{}
		e.src.AutoInstallRuntime = false
		res = e.run(ctx, "b-rt2")
		if res.Status != StatusFailed || res.Stage != StageRuntime || res.Error != "Install Node 22 under Apps → Runtimes" || len(e.rt.installs) != 0 {
			t.Fatalf("result %+v", res)
		}
	})

	t.Run("secret", func(t *testing.T) {
		e := newPipeEnv(t, files("package.json", `{"scripts":{"start":"node server.js","build":"node build.js"}}`, "server.js", "//"))
		e.t = Target{Kind: TargetApp, ID: "app1", UID: 200001, RuntimeKind: "node", RuntimeVersion: "24.11.1", SandboxAvailable: true,
			ConnectPorts: []int{443}, Env: []apps.EnvVar{{Name: "API_KEY", Value: "s3cr3t-value", Secret: true}}}
		e.sb.build = func(_ context.Context, s sandbox.Spec, out io.Writer) (apps.Exit, error) {
			for _, v := range s.Env {
				if strings.HasPrefix(v, "API_KEY=") && strings.Contains(s.Argv[2], "run build") {
					fmt.Fprintf(out, "key=%s\n", strings.TrimPrefix(v, "API_KEY="))
				}
			}
			return apps.Exit{}, nil
		}
		res := e.run(ctx, "b-secret")
		if res.Status != StatusSucceeded || e.h.kind != TargetApp || e.h.files["server.js"] != "//" {
			t.Fatalf("result %+v, handoff %+v", res, e.h)
		}
		log := e.log(t, "b-secret")
		if !strings.Contains(log, "key=***") || strings.Contains(log, "s3cr3t-value") {
			t.Errorf("log:\n%s", log)
		}
		if e.sb.swept != 0 {
			t.Error("an app uid was swept")
		}
	})

	t.Run("lockfiles", func(t *testing.T) {
		// A monorepo: the lockfile is at the repository root, the site in apps/web.
		e := newPipeEnv(t, files("pnpm-lock.yaml", "lockfileVersion: '9.0'\n",
			"apps/web/package.json", `{"scripts":{"build":"vite build"},"devDependencies":{"vite":"7"}}`, "apps/web/index.html", "<h1>web</h1>"))
		root := "apps/web"
		e.src.Build.RootDir = &root
		e.sb.build = buildDist
		res := e.run(ctx, "b-lock")
		if res.Status != StatusSucceeded || len(e.h.lockfiles) != 1 || e.h.lockfiles[0].Path != "pnpm-lock.yaml" {
			t.Fatalf("result %+v, lockfiles %+v\n%s", res, e.h.lockfiles, e.log(t, "b-lock"))
		}

		e = newPipeEnv(t, files("index.html", "<h1>hi</h1>", "package-lock.json", "{}"))
		res = e.p.Run(ctx, e.src, e.t, Build{ID: "b-lock-pv", Number: 1, Branch: "feat", PreviewSlug: "feat"}, gitsrc.Remote{})
		if res.Status != StatusSucceeded || e.h.calls != 1 || len(e.h.lockfiles) != 1 || e.h.lockfiles[0].Path != "package-lock.json" {
			t.Fatalf("preview: result %+v, lockfiles %+v", res, e.h.lockfiles) // handed over like production (P17b)
		}

		// No lockfile in the tree: nil, so the version's own files are read (site and app alike).
		e = newPipeEnv(t, files("index.html", "<h1>hi</h1>"))
		res = e.run(ctx, "b-lock-none")
		if res.Status != StatusSucceeded || e.h.calls != 1 || e.h.lockfiles != nil {
			t.Fatalf("no lockfile: result %+v, lockfiles %#v", res, e.h.lockfiles)
		}
		e = newPipeEnv(t, files("package.json", `{"scripts":{"start":"node server.js"}}`, "server.js", "//"))
		e.t = Target{Kind: TargetApp, ID: "app1", UID: 200001, RuntimeKind: "node", RuntimeVersion: "24.11.1", SandboxAvailable: true}
		res = e.run(ctx, "b-lock-app")
		if res.Status != StatusSucceeded || e.h.kind != TargetApp || e.h.lockfiles != nil {
			t.Fatalf("app without lockfile: result %+v, lockfiles %#v\n%s", res, e.h.lockfiles, e.log(t, "b-lock-app"))
		}
	})

	// P14-U (A-C1): a preview build never runs as the production uid nor in the production workspace.
	t.Run("preview isolation", func(t *testing.T) {
		prod := func(e *pipeEnv) Workspace { return e.p.workspace("src1") }
		check := func(t *testing.T, e *pipeEnv, uid int, ws Workspace) {
			t.Helper()
			for _, u := range e.sb.uids {
				if u != uid {
					t.Fatalf("sandbox uid %d, want %d", u, uid)
				}
			}
			for _, s := range e.sb.specs {
				for _, p := range slices.Concat(s.RWDirs, []string{s.Target, s.ExtractDst}) {
					if p != "" && !strings.HasPrefix(p, ws.Root+string(filepath.Separator)) {
						t.Errorf("mode %s writes %s outside %s", s.Mode, p, ws.Root)
					}
				}
			}
			if !slices.Contains(e.sb.sweptUIDs, uid) {
				t.Errorf("preview uid not swept: %v", e.sb.sweptUIDs)
			}
			if _, err := os.Stat(prod(e).Home); err == nil {
				t.Error("the production workspace was created")
			}
		}

		// Site: the service gives the preview build uid; the pipeline uses <source>/preview.
		e := newPipeEnv(t, viteRepo())
		e.sb.build = buildDist
		e.t.UID = 210001 + PreviewBuildUIDOffset
		res := e.p.Run(ctx, e.src, e.t, Build{ID: "b-sp", Number: 1, Branch: "feat", PreviewSlug: "feat"}, gitsrc.Remote{})
		if res.Status != StatusSucceeded {
			t.Fatalf("site preview %+v\n%s", res, e.log(t, "b-sp"))
		}
		check(t, e, 215001, newWorkspace(filepath.Join(prod(e).Root, previewWorkspace)))

		// App: the preview's own uid and build folder from apps.
		e = newPipeEnv(t, files("package.json", `{"scripts":{"start":"node server.js","build":"node build.js"}}`, "server.js", "//"))
		e.t = Target{Kind: TargetApp, ID: "app1", UID: 200001, RuntimeKind: "node", RuntimeVersion: "24.11.1", SandboxAvailable: true}
		res = e.p.Run(ctx, e.src, e.t, Build{ID: "b-ap", Number: 1, Branch: "feat", PreviewSlug: "feat"}, gitsrc.Remote{})
		if res.Status != StatusSucceeded || e.h.kind != TargetApp {
			t.Fatalf("app preview %+v\n%s", res, e.log(t, "b-ap"))
		}
		check(t, e, 200002, newWorkspace(filepath.Join(e.sb.previewRoot, "feat", "build")))
	})
}

func TestEnsureWorkspaceRetriesChown(t *testing.T) {
	p := &Pipeline{BuildsDir: filepath.Join(t.TempDir(), "builds")}
	src, tg := Source{ID: "src1"}, Target{Kind: TargetSite, UID: 210001}
	p.Chown = func(string, int, int) error { return errors.New("interrupted") }
	if _, err := p.ensureWorkspace(context.Background(), src, tg, false); err == nil {
		t.Fatal("chown error not returned")
	}
	var chowned []string
	p.Chown = func(path string, uid, gid int) error {
		if uid != 210001 || gid != 210001 {
			t.Errorf("chown %s to %d:%d", path, uid, gid)
		}
		chowned = append(chowned, filepath.Base(path))
		return nil
	}
	if _, err := p.ensureWorkspace(context.Background(), src, tg, false); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(chowned, []string{"src", "home", "tmp"}) {
		t.Errorf("chowned %v", chowned)
	}
}
