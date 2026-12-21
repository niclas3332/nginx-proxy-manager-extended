package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps/appstest"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/backup"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/buildq"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/builds"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/crowdsec"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/domainexp"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/errorlog"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/gitsrc"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/notify"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/npmimport"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/osv"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/runtimes"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/security"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/segments"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
)

type fixture struct {
	handler http.Handler
	deps    Deps
	userID  string
	applier *fakeApplier
	logs    *bytes.Buffer
	appsOpt apps.Options // the options of deps.Apps (newApps builds another service from them)
	git     *fixtureGit
	// buildsOpt are the options of deps.Builds (a test builds another service from them).
	buildsOpt builds.Options
	// restarts counts the calls of the backup service's Restart; backupDir is its backup folder (its parent is the data dir).
	restarts  *atomic.Int32
	backupDir string
}

type testOut struct {
	Body struct {
		OK bool `json:"ok"`
	}
}

type testIn struct {
	Body struct {
		Name string `json:"name" minLength:"3"`
	}
}

func newFixture(t *testing.T) *fixture { return newFixtureWith(t, true) }

// newFixtureWith builds the API on a fresh SQLite store; withUser creates the admin user.
func newFixtureWith(t *testing.T, withUser bool) *fixture { return newFixtureEvents(t, withUser, nil) }

// newFixtureEvents is newFixtureWith with a publisher for Deps.Events (nil: the notify service).
func newFixtureEvents(t *testing.T, withUser bool, pub events.Publisher) *fixture {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "npme.db")
	s, err := store.Open(ctx, config.DriverSQLite, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	now := func() time.Time { return time.Now() }
	users := auth.NewUsers(s)
	var userID string
	if withUser {
		user, err := users.Create(ctx, "admin", "correct horse battery")
		if err != nil {
			t.Fatal(err)
		}
		userID = user.ID
	}
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	ap := &fakeApplier{}
	logs := &bytes.Buffer{}
	log := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	d := Deps{
		Store:    s,
		Users:    users,
		Setup:    auth.NewSetup(s, users),
		Sessions: auth.NewSessions(s, now),
		Limiter:  auth.NewLoginLimiter(now),
		TOTP:     auth.NewTOTP(s, box, now),
		Passkeys: auth.NewPasskeys(s, users, now),
		Tokens:   authz.NewTokens(s, now),
		Audit:    audit.NewLogger(s, now),
		Proxy:    proxy.NewService(s, hosts.NewRepo(s, now), ap, audit.NewLogger(s, now), []int{8080, 8081}),
		Certs:    certs.NewService(s, certs.NewRepo(s, box, now), nil, t.TempDir(), noReload{}, audit.NewLogger(s, now), now),
		Now:      now,
		Log:      log,
		LoginIPs: auth.NewLoginIPs(s, now),
		Events:   pub,
	}
	d.Proxy.SetLogger(log)
	d.Certs.SetLogger(log)
	d.Notify = notify.New(notify.Options{Store: s, Box: box, Audit: d.Audit, Hosts: d.Proxy, Certs: d.Certs, Now: now, Log: log})
	if pub == nil {
		d.Events = d.Notify
	}
	hostRepo := hosts.NewRepo(s, now)
	d.Uptime = uptime.New(uptime.Options{Store: s, Audit: d.Audit, Events: d.Events, Now: now, Log: log,
		Hosts: func(ctx context.Context) (hosts.State, error) { return hostRepo.LoadState(ctx, s.DB) }})
	d.Domains = domainexp.New(domainexp.Options{Store: s, Audit: d.Audit, Hosts: d.Proxy, Now: now, Log: log})
	// No Sink: tests store error rows through Deps.Analytics (analyticsHosts sets it after the fixture).
	d.Errors = errorlog.New(errorlog.Options{Store: s, Audit: d.Audit, Events: d.Events, Now: now, Log: log})
	if err := d.Errors.Load(ctx); err != nil {
		t.Fatal(err)
	}
	d.Scanner = scanner.New(scanner.Options{Store: s, Audit: d.Audit, Events: d.Events, BlockDir: t.TempDir(), Now: now, Log: log})
	if err := d.Scanner.Load(ctx); err != nil {
		t.Fatal(err)
	}
	d.CrowdSec = crowdsec.New(crowdsec.Options{Store: s, Box: box, Dir: filepath.Join(t.TempDir(), "blocks-cs"), Blocker: d.Scanner,
		Events: d.Events, Version: "test", Now: now, Log: log})
	if err := d.CrowdSec.Load(ctx); err != nil {
		t.Fatal(err)
	}
	d.Import = npmimport.New(npmimport.Deps{Proxy: d.Proxy, Certs: d.Certs, Audit: d.Audit,
		WorkDir: filepath.Join(t.TempDir(), "import"), ImportPath: t.TempDir(), Now: now, Log: log})
	sitesDir := t.TempDir()
	d.Sites = sites.New(sites.Options{Store: s, Box: box, Audit: d.Audit, Events: d.Events, Hosts: d.Proxy,
		Dir: sitesDir, Now: now, Log: log})
	if err := d.Sites.Load(ctx); err != nil {
		t.Fatal(err)
	}
	appsOpt := fixtureApps(t, s, box, d, log)
	d.Runtimes = appsOpt.Runtimes
	d.Apps = apps.New(appsOpt)
	if err := d.Apps.Load(ctx); err != nil {
		t.Fatal(err)
	}
	git := &fixtureGit{}
	buildsOpt := fixtureBuilds(t, s, box, d, log, git)
	d.Builds, d.BuildLogs = builds.New(buildsOpt), buildsOpt.Logs
	if err := d.Builds.Load(ctx); err != nil {
		t.Fatal(err)
	}
	d.Security = security.New(security.Options{Store: s, Audit: d.Audit, Events: d.Events, OSV: fixtureOSV{},
		Targets: &fixtureSecTargets{sites: d.Sites, apps: d.Apps, sitesDir: sitesDir, appsDir: appsOpt.Layout.AppsDir}, Now: now, Log: log})
	if err := fleetstore.Migrate(ctx, s.DB, s.Dialect); err != nil {
		t.Fatal(err)
	}
	fleetKey, err := fleet.LoadIdentity(ctx, s, box)
	if err != nil {
		t.Fatal(err)
	}
	d.Fleet = fleet.NewService(fleet.ServiceOptions{Repo: fleetstore.NewRepo(s, now), Identity: fleetKey,
		Controller: fleet.NewController(fleet.ControllerOptions{Repo: fleetstore.NewRepo(s, now), Identity: fleetKey, Audit: d.Audit, Log: log}),
		Audit:      d.Audit, Now: now, AdminHost: d.AdminHostDomain})
	d.Segments = segments.New(segments.Options{Store: s, Audit: d.Audit, Events: d.Events, Role: d.Fleet.Role, Now: now, Log: log})
	restarts := &atomic.Int32{}
	d.Backups = fixtureBackups(t, s, dbPath, d, log, restarts)
	h, a := New(d)
	ok := func(context.Context, *struct{}) (*testOut, error) { return &testOut{}, nil }
	Register(a, huma.Operation{OperationID: "test-read", Method: http.MethodGet, Path: "/api/v1/test/audit"},
		OpMeta{Scope: authz.ScopeAuditRead}, ok)
	Register(a, huma.Operation{OperationID: "test-write", Method: http.MethodPost, Path: "/api/v1/test/audit"},
		OpMeta{Scope: authz.ScopeAuditRead}, ok)
	Register(a, huma.Operation{OperationID: "test-body", Method: http.MethodPost, Path: "/api/v1/test/body"},
		OpMeta{}, func(context.Context, *testIn) (*testOut, error) { return &testOut{}, nil })
	return &fixture{handler: h, deps: d, userID: userID, applier: ap, logs: logs, appsOpt: appsOpt, git: git, buildsOpt: buildsOpt, restarts: restarts, backupDir: d.Backups.Directory()}
}

// fixtureSHA is the head of branch main in fixtureGit.
const fixtureSHA = "0123456789abcdef0123456789abcdef01234567"

// fixtureGit answers like a repository with one branch main whose tree is files (default: a plain index.html).
// An SSH source without a trusted host key gets an unknown host key; listErr and snapErr replace the answers.
type fixtureGit struct {
	mu               sync.Mutex
	listErr, snapErr error
	files            fstest.MapFS
}

func (g *fixtureGit) set(listErr, snapErr error, files fstest.MapFS) {
	g.mu.Lock()
	g.listErr, g.snapErr, g.files = listErr, snapErr, files
	g.mu.Unlock()
}

func (g *fixtureGit) ListHeads(_ context.Context, r gitsrc.Remote) (map[string]string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if r.Auth.Kind == builds.AuthSSHKey && r.Auth.HostKey == "" {
		return nil, &gitsrc.HostKeyError{Host: "git.example.test", Port: 22, Status: gitsrc.HostKeyUnknown,
			Fingerprint: "SHA256:fakeFingerprintOfTheTestGitServer", Line: "git.example.test ssh-ed25519 AAAAfake"}
	}
	if g.listErr != nil {
		return nil, g.listErr
	}
	return map[string]string{"main": fixtureSHA}, nil
}

func (g *fixtureGit) Snapshot(context.Context, gitsrc.Remote, string, int64) (*gitsrc.Snapshot, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.snapErr != nil {
		return nil, g.snapErr
	}
	files := g.files
	if files == nil {
		files = fstest.MapFS{"index.html": {Data: []byte("<h1>shop</h1>")}}
	}
	return gitsrc.NewTestSnapshot(gitsrc.CommitInfo{SHA: fixtureSHA, Subject: "first", Author: "Octo"}, files), nil
}

// fixtureTargets resolves git targets over the fixture's sites and apps; the sandbox is available when apps are.
type fixtureTargets struct {
	sites *sites.Service
	apps  *apps.Service
}

func (t *fixtureTargets) Resolve(ctx context.Context, kind builds.TargetKind, ref string) (builds.Target, error) {
	ok, _, prot := t.apps.Status()
	if kind == builds.TargetApp {
		a, err := t.apps.Resolve(ctx, ref)
		if err != nil {
			return builds.Target{}, err
		}
		return builds.Target{Kind: kind, ID: a.ID, Name: a.Name, UID: a.UID, ConnectPorts: a.Config.ConnectPorts,
			RuntimeKind: string(a.Runtime), RuntimeVersion: a.RuntimeVersion, Env: a.Env, SandboxAvailable: ok, Protections: prot}, nil
	}
	s, err := t.sites.Resolve(ctx, ref)
	if err != nil {
		return builds.Target{}, err
	}
	return builds.Target{Kind: kind, ID: s.ID, Name: s.Name, SandboxAvailable: ok, Protections: prot}, nil
}

func (t *fixtureTargets) HostsOf(context.Context, builds.TargetKind, string) ([]string, []string, error) {
	return nil, nil, nil
}

func (t *fixtureTargets) DeletePreview(context.Context, builds.TargetKind, string, string) error {
	return builds.ErrPreviewNotFound
}

func (t *fixtureTargets) PreviewsAvailable(builds.TargetKind) (bool, string) { return true, "" }

func (t *fixtureTargets) SetStartCommand(context.Context, builds.Actor, string, string) error {
	return nil
}

// fixtureBuilds returns the options of a builds service over the fixture's sites and apps with a fake git and a
// pipeline that never runs (Run is not started: triggered builds stay queued). file:// URLs are refused.
func fixtureBuilds(t *testing.T, s *store.Store, box *secretbox.Box, d Deps, log *slog.Logger, git *fixtureGit) builds.Options {
	t.Helper()
	dir := t.TempDir()
	logs := builds.NewLogStore(filepath.Join(dir, "logs"), nil)
	return builds.Options{
		Store: s, Box: box, Audit: d.Audit, Events: d.Events, Git: git, Slot: buildq.New(), Logs: logs,
		Pipeline:  &builds.Pipeline{Git: git, Logs: logs, BuildsDir: dir},
		Targets:   &fixtureTargets{sites: d.Sites, apps: d.Apps},
		BuildsDir: dir, AllowFileURLs: false, Log: log,
	}
}

// fixtureSecTargets lists the fixture's sites and apps with their live version folders for the security service
// (preflight R8: the server's secTargets is not reachable from package api).
type fixtureSecTargets struct {
	sites             *sites.Service
	apps              *apps.Service
	sitesDir, appsDir string
}

func (t *fixtureSecTargets) ListTargets(ctx context.Context) ([]security.Target, error) {
	sl, err := t.sites.List(ctx)
	if err != nil {
		return nil, err
	}
	al, err := t.apps.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []security.Target
	for _, s := range sl {
		tg := security.Target{Kind: "site", ID: s.ID, Name: s.Name}
		if s.Active != nil {
			tg.VersionID, tg.Dir = s.Active.ID, filepath.Join(t.sitesDir, s.ID, "versions", s.Active.ID)
		}
		out = append(out, tg)
	}
	for _, a := range al {
		tg := security.Target{Kind: "app", ID: a.ID, Name: a.Name}
		if a.Active != nil {
			tg.VersionID, tg.Dir = a.Active.ID, filepath.Join(apps.Layout{AppsDir: t.appsDir}.VersionDir(a.ID, a.Active.ID), "app")
		}
		out = append(out, tg)
	}
	return out, nil
}

// fixtureOSV answers like OSV.dev with one record: GHSA-35jh-r3h4-6jhm for npm lodash below 4.17.21.
type fixtureOSV struct{}

func (fixtureOSV) QueryBatch(_ context.Context, qs []osv.Query) ([][]osv.Ref, error) {
	out := make([][]osv.Ref, len(qs))
	for i, q := range qs {
		if q.Ecosystem == "npm" && q.Name == "lodash" && lockfile.CompareVersions(q.Version, "4.17.21") < 0 {
			out[i] = []osv.Ref{{ID: "GHSA-35jh-r3h4-6jhm", Modified: "2024-01-01T00:00:00Z"}}
		}
	}
	return out, nil
}

func (fixtureOSV) Vuln(_ context.Context, id string) (osv.Vuln, error) {
	if id != "GHSA-35jh-r3h4-6jhm" {
		return osv.Vuln{}, osv.ErrNotFound
	}
	v := osv.Vuln{ID: id, Summary: "Command Injection in lodash", Aliases: []string{"CVE-2021-23337"}, DatabaseSeverity: "HIGH",
		Published: time.Date(2021, 2, 15, 0, 0, 0, 0, time.UTC), Modified: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)}
	a := osv.Affected{Ranges: []osv.Range{{Type: "SEMVER", Events: []osv.Event{{Introduced: "0"}, {Fixed: "4.17.21"}}}}}
	a.Package.Ecosystem, a.Package.Name = "npm", "lodash"
	v.Affected = []osv.Affected{a}
	return v, nil
}

// fixtureNode is the Node.js version the fixture's runtime table has installed (and the fake index lists).
const fixtureNode = "26.15.0"

// fixtureApps returns the options of an available apps service that runs apps in process (appstest) with a Node.js
// runtime row "installed" and a fake nodejs.org index. Nothing runs until runApps.
func fixtureApps(t *testing.T, s *store.Store, box *secretbox.Box, d Deps, log *slog.Logger) apps.Options {
	t.Helper()
	data := t.TempDir()
	if _, err := s.DB.ExecContext(context.Background(), s.Rebind("INSERT INTO runtimes (kind, version, arch, status, error, size_bytes, sha256, source_url, installed_at) VALUES (?, ?, ?, ?, '', 0, '', '', ?)"),
		"node", fixtureNode, runtime.GOARCH, runtimes.StatusInstalled, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	index := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dist/index.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`[{"version":"v` + fixtureNode + `","lts":false,"files":["linux-x64","linux-arm64"]}]`))
	}))
	t.Cleanup(index.Close)
	rtDir := filepath.Join(data, "runtimes")
	rts := runtimes.New(runtimes.Options{Dir: rtDir, Store: s, HTTP: index.Client(), NodeBaseURL: index.URL + "/dist", Arch: runtime.GOARCH, Log: log})
	return apps.Options{
		Store: s, Box: box, Audit: d.Audit, Events: d.Events, Hosts: d.Proxy, Runtimes: rts,
		Layout:    apps.Layout{AppsDir: filepath.Join(data, "apps"), RunDir: filepath.Join(data, "run"), RuntimesDir: rtDir, GID: os.Getgid(), Chown: appstest.Chown},
		AdminPort: 8081, ReservedPorts: []int{8080, 8443}, Available: true,
		Exec:    &appstest.Exec{},
		Checker: func(apps.App) apps.Checker { return okChecker{} },
		Log:     log,
	}
}

type okChecker struct{}

func (okChecker) Check(context.Context, int) error { return nil }

// runApps starts Run of the fixture's apps service; the test's cleanup shuts it down (every instance stopped).
func (f *fixture) runApps(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan struct{})
	go func() { f.deps.Apps.Run(ctx); close(ran) }()
	var once sync.Once
	t.Cleanup(func() {
		once.Do(func() {
			sctx, c := context.WithTimeout(context.Background(), 20*time.Second)
			defer c()
			f.deps.Apps.Shutdown(sctx)
			cancel()
			<-ran
		})
	})
}

type noReload struct{}

func (noReload) Apply(context.Context) error { return nil }

func (f *fixture) do(method, path, body string, hdr map[string]string, cookie string) *httptest.ResponseRecorder {
	return f.doFrom("", method, path, body, hdr, cookie)
}

// doFrom is do with a chosen client address ("ip:port"); "" keeps httptest's default.
func (f *fixture) doFrom(remoteAddr, method, path, body string, hdr map[string]string, cookie string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func decode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return m
}

func TestVersionIsPublic(t *testing.T) {
	f := newFixture(t)
	rec := f.do("GET", "/api/v1/system/version", "", nil, "")
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if _, ok := decode(t, rec)["version"]; !ok {
		t.Fatalf("no version field: %s", rec.Body)
	}
}

func TestOpenAPIServed(t *testing.T) {
	f := newFixture(t)
	rec := f.do("GET", "/api/v1/openapi.json", "", nil, "")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	if v, _ := decode(t, rec)["openapi"].(string); !strings.HasPrefix(v, "3.1") {
		t.Fatalf("openapi version %q", v)
	}
	rec = f.do("GET", "/api/docs", "", nil, "")
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("docs: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
}

func TestUnknownAPIPathIsProblem(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		method, path string
		status       int
		code         string
	}{
		{"GET", "/api/v1/nope", 404, "not_found"},
		{"PATCH", "/api/v1/hosts", 405, "method_not_allowed"},
	} {
		rec := f.do(tc.method, tc.path, "", nil, "")
		if rec.Code != tc.status || rec.Header().Get("Content-Type") != "application/problem+json" {
			t.Errorf("%s %s: %d %q", tc.method, tc.path, rec.Code, rec.Header().Get("Content-Type"))
			continue
		}
		if c := decode(t, rec)["code"]; c != tc.code {
			t.Errorf("%s %s: code %v", tc.method, tc.path, c)
		}
	}
}

func TestUnauthenticated(t *testing.T) {
	f := newFixture(t)
	rec := f.do("GET", "/api/v1/test/audit", "", nil, "")
	if rec.Code != 401 {
		t.Fatalf("status %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("content type %q", ct)
	}
	if c := decode(t, rec)["code"]; c != "unauthenticated" {
		t.Fatalf("code %v", c)
	}
	if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer realm=\"npme\"" {
		t.Fatalf("WWW-Authenticate %q", got)
	}
}

func (f *fixture) token(t *testing.T, scope authz.Scope) string {
	t.Helper()
	plain, _, err := f.deps.Tokens.Create(context.Background(),
		authz.SessionPrincipal(f.userID, "admin"), "t",
		[]authz.Grant{{Scope: scope, Kind: authz.KindAll, ID: "*"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

func TestMissingScope(t *testing.T) {
	f := newFixture(t)
	tok := f.token(t, authz.ScopeAnalyticsRead)
	rec := f.do("GET", "/api/v1/test/audit", "", map[string]string{"Authorization": "Bearer " + tok}, "")
	if rec.Code != 403 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	m := decode(t, rec)
	if m["code"] != "missing_scope" {
		t.Fatalf("code %v", m["code"])
	}
	if hint, _ := m["hint"].(string); !strings.Contains(hint, "audit:read") {
		t.Fatalf("hint %q", hint)
	}
}

func TestCSRFHeader(t *testing.T) {
	f := newFixture(t)
	cookie, _, err := f.deps.Sessions.Create(context.Background(), f.userID, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	rec := f.do("POST", "/api/v1/test/audit", "", nil, cookie)
	if rec.Code != 403 || decode(t, rec)["code"] != "csrf_header_missing" {
		t.Fatalf("without header: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("POST", "/api/v1/test/audit", "", map[string]string{"X-NPME-Request": "1"}, cookie)
	if rec.Code != 200 {
		t.Fatalf("with header: %d %s", rec.Code, rec.Body)
	}
	tok := f.token(t, authz.ScopeAuditRead)
	rec = f.do("POST", "/api/v1/test/audit", "", map[string]string{"Authorization": "Bearer " + tok}, "")
	if rec.Code != 200 {
		t.Fatalf("bearer: %d %s", rec.Code, rec.Body)
	}
}

func TestValidationErrorHasCode(t *testing.T) {
	f := newFixture(t)
	cookie, _, err := f.deps.Sessions.Create(context.Background(), f.userID, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	rec := f.do("POST", "/api/v1/test/body", `{"name":"x"}`, map[string]string{"X-NPME-Request": "1"}, cookie)
	if rec.Code != 422 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if c := decode(t, rec)["code"]; c != "validation_failed" {
		t.Fatalf("code %v", c)
	}

	// Submitted values must not be echoed back: bodies can carry passwords and codes.
	rec = f.do("POST", "/api/v1/test/body", `{"name":"zq"}`, map[string]string{"X-NPME-Request": "1"}, cookie)
	if rec.Code != 422 || strings.Contains(rec.Body.String(), "zq") {
		t.Fatalf("422 body echoes the submitted value: %d %s", rec.Code, rec.Body)
	}
}

func TestOpenAPIFileUpToDate(t *testing.T) {
	_, h := New(Deps{})
	got, err := OpenAPIYAML(h)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatalf("read api/openapi.yaml: %v (run `make openapi`)", err)
	}
	if string(got) != string(want) {
		t.Fatal("api/openapi.yaml is out of date: run `make openapi`")
	}
}

func TestLimitKey(t *testing.T) {
	if a, b := limitKey("2001:db8:1:2::1"), limitKey("2001:db8:1:2:ffff::9"); a != b {
		t.Errorf("same /64: keys %q and %q differ", a, b)
	}
	if a, b := limitKey("2001:db8:1:2::1"), limitKey("2001:db8:1:3::1"); a == b {
		t.Errorf("different /64: both keys are %q", a)
	}
}

func TestCredentialEdgeCases(t *testing.T) {
	f := newFixture(t)
	cookie, _, err := f.deps.Sessions.Create(context.Background(), f.userID, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{"Authorization": "Bearer npme_garbage"}

	lower := map[string]string{"Authorization": "bearer " + f.token(t, authz.ScopeAuditRead)}
	rec := f.do("GET", "/api/v1/test/audit", "", lower, "")
	if rec.Code != 200 {
		t.Errorf("lowercase bearer scheme: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("GET", "/api/v1/test/audit", "", bad, cookie)
	if rec.Code != 401 || decode(t, rec)["code"] != "unauthenticated" {
		t.Errorf("invalid bearer + valid cookie: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("GET", "/api/v1/system/version", "", bad, "")
	if rec.Code != 200 {
		t.Errorf("public op with garbage bearer: %d %s", rec.Code, rec.Body)
	}

	if err := f.deps.Store.Close(); err != nil {
		t.Fatal(err)
	}
	rec = f.do("GET", "/api/v1/test/audit", "", nil, cookie)
	if rec.Code != 500 || decode(t, rec)["code"] != "internal_error" {
		t.Errorf("closed store: %d %s", rec.Code, rec.Body)
	}
}

const fixtureMasterKey = "npme-api-test-master-key-0123456789"

// fixtureBackups is a real backup service on a temp data dir; Restart only counts.
func fixtureBackups(t *testing.T, s *store.Store, dbPath string, d Deps, log *slog.Logger, restarts *atomic.Int32) *backup.Service {
	t.Helper()
	k, err := secretbox.KeyFromSecret(fixtureMasterKey)
	if err != nil {
		t.Fatal(err)
	}
	box, err := secretbox.New(k)
	if err != nil {
		t.Fatal(err)
	}
	if err := secretbox.VerifyOrInit(context.Background(), s, box); err != nil {
		t.Fatal(err)
	}
	data := t.TempDir()
	e := &backup.Engine{Paths: backup.Paths{DataDir: data, BackupDir: filepath.Join(data, "backups")},
		DB: backup.DBConfig{Driver: config.DriverSQLite, DSN: "file:" + dbPath}, MasterKey: fixtureMasterKey,
		Free: func(string) (int64, error) { return 1 << 40, nil }}
	return backup.NewService(backup.Options{Engine: e, Store: s, Audit: d.Audit, Restart: func() { restarts.Add(1) }, Log: log})
}
