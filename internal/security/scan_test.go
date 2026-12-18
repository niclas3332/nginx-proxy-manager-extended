package security

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/osv"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

type fakeOSV struct {
	mu      sync.Mutex
	queries [][]osv.Query
	fetched []string
	refs    map[string][]osv.Ref // "<name>@<version>"
	vulns   map[string]osv.Vuln
	err     error
}

func (f *fakeOSV) QueryBatch(_ context.Context, qs []osv.Query) ([][]osv.Ref, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, slices.Clone(qs))
	if f.err != nil {
		return nil, f.err
	}
	out := make([][]osv.Ref, len(qs))
	for i, q := range qs {
		out[i] = f.refs[q.Name+"@"+q.Version]
	}
	return out, nil
}

func (f *fakeOSV) Vuln(_ context.Context, id string) (osv.Vuln, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fetched = append(f.fetched, id)
	v, ok := f.vulns[id]
	if !ok {
		return osv.Vuln{}, osv.ErrNotFound
	}
	return v, nil
}

func (f *fakeOSV) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.queries) + len(f.fetched)
}

type fakeTargets struct {
	mu   sync.Mutex
	list []Target
}

func (f *fakeTargets) ListTargets(context.Context) ([]Target, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.list), nil
}

func (f *fakeTargets) set(ts ...Target) {
	f.mu.Lock()
	f.list = ts
	f.mu.Unlock()
}

type recPub struct {
	mu  sync.Mutex
	evs []events.Event
}

func (p *recPub) Publish(e events.Event) {
	p.mu.Lock()
	p.evs = append(p.evs, e)
	p.mu.Unlock()
}
func (p *recPub) Resolve(string, string) {}

func (p *recPub) take() []events.Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.evs
	p.evs = nil
	return out
}

func lockJSON(lodash string) string {
	return `{"name":"shop","lockfileVersion":3,"requires":true,"packages":{
"":{"name":"shop","dependencies":{"lodash":"^4.17.0","local":"file:../local","@octo-org/ui":"1.0.0"},"devDependencies":{"vite":"5.0.0"}},
"node_modules/lodash":{"version":"` + lodash + `"},
"node_modules/vite":{"version":"5.0.0","dev":true},
"node_modules/local":{"resolved":"../local","link":true},
"../local":{"name":"local","version":"1.0.0"},
"node_modules/@octo-org/ui":{"version":"1.0.0"}}}`
}

func ghsa(id, sev, fixed string, modified time.Time, aliases ...string) osv.Vuln {
	v := osv.Vuln{ID: id, Summary: "summary of " + id, Aliases: aliases, DatabaseSeverity: sev, Modified: modified}
	a := osv.Affected{Ranges: []osv.Range{{Type: "SEMVER", Events: []osv.Event{{Introduced: "0"}, {Fixed: fixed}}}}}
	a.Package.Ecosystem, a.Package.Name = "npm", "lodash"
	if fixed != "" {
		v.Affected = []osv.Affected{a}
	}
	return v
}

type env struct {
	ctx     context.Context
	s       *Service
	osv     *fakeOSV
	targets *fakeTargets
	pub     *recPub
	st      *store.Store
	now     *time.Time
	root    string
	onRand  func() // called by the service's Rand (once per target state written by a successful pass)
}

func newEnv(t *testing.T, forcedOff bool) *env {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := testNow
	e := &env{ctx: ctx, osv: &fakeOSV{refs: map[string][]osv.Ref{}, vulns: map[string]osv.Vuln{}}, targets: &fakeTargets{},
		pub: &recPub{}, st: st, now: &now, root: t.TempDir()}
	e.s = e.service(forcedOff)
	return e
}

// service returns a service on the env's store, fakes and clock (a restart with another NPME_SECURITY_SCAN).
func (e *env) service(forcedOff bool) *Service {
	clock := func() time.Time { return *e.now }
	return New(Options{Store: e.st, Audit: audit.NewLogger(e.st, clock), Events: e.pub, OSV: e.osv, Targets: e.targets,
		ForcedOff: forcedOff, Now: clock, Rand: func() float64 {
			if e.onRand != nil {
				e.onRand()
			}
			return 0
		}})
}

// version writes a site version folder with .npme/package-lock.json (lodash version given; "" = no lockfile).
func (e *env) version(t *testing.T, vid, lodash string) string {
	t.Helper()
	dir := filepath.Join(e.root, vid)
	if err := os.MkdirAll(filepath.Join(dir, ".npme"), 0o755); err != nil {
		t.Fatal(err)
	}
	if lodash != "" {
		if err := os.WriteFile(filepath.Join(dir, ".npme", "package-lock.json"), []byte(lockJSON(lodash)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func (e *env) site(vid, dir string) Target {
	return Target{Kind: "site", ID: "s1", Name: "shop", VersionID: vid, VersionLabel: vid, Dir: dir, HostIDs: []string{"h1"}}
}

func (e *env) tick(t *testing.T, advance time.Duration) {
	t.Helper()
	*e.now = e.now.Add(advance)
	if err := e.s.tick(e.ctx); err != nil {
		t.Fatal(err)
	}
}

func (e *env) state(t *testing.T) TargetState {
	t.Helper()
	states, err := e.s.repo.TargetStates(e.ctx, e.st.DB)
	if err != nil || len(states) != 1 {
		t.Fatalf("states %+v %v", states, err)
	}
	return states[0]
}

func (e *env) findings(t *testing.T, status string) []Finding {
	t.Helper()
	fs, _, err := e.s.Findings(e.ctx, FindingFilter{Status: status, IncludeDev: true})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func findingOf(fs []Finding, vuln string) (Finding, bool) {
	i := slices.IndexFunc(fs, func(f Finding) bool { return f.VulnID == vuln })
	if i < 0 {
		return Finding{}, false
	}
	return fs[i], true
}

const (
	highID = "GHSA-35jh-r3h4-6jhm"
	medID  = "GHSA-p6mc-m468-83gw"
)

func (e *env) defaultOSV() {
	m1 := testNow.Format(time.RFC3339)
	e.osv.refs["lodash@4.17.15"] = []osv.Ref{{ID: highID, Modified: m1}, {ID: medID, Modified: m1}}
	e.osv.refs["lodash@4.17.20"] = []osv.Ref{{ID: highID, Modified: m1}}
	e.osv.refs["vite@5.0.0"] = []osv.Ref{{ID: "GHSA-dev1", Modified: m1}}
	e.osv.vulns[highID] = ghsa(highID, "HIGH", "4.17.21", testNow, "CVE-2021-23337")
	e.osv.vulns[medID] = ghsa(medID, "MODERATE", "4.17.19", testNow)
	e.osv.vulns["GHSA-dev1"] = osv.Vuln{ID: "GHSA-dev1", DatabaseSeverity: "CRITICAL", Modified: testNow}
}

func TestScan(t *testing.T) {
	t.Run("privacy", func(t *testing.T) {
		e := newEnv(t, false)
		e.defaultOSV()
		dir := e.version(t, "v1", "4.17.15")
		e.targets.set(e.site("v1", dir))
		set := DefaultSettings()
		set.ExcludePackages = []string{"@octo-org/*"}
		if _, err := e.s.UpdateSettings(e.ctx, Actor{}, set, false); err != nil {
			t.Fatal(err)
		}
		e.tick(t, 0)
		if len(e.osv.queries) != 1 {
			t.Fatalf("querybatch calls %d", len(e.osv.queries))
		}
		want := []osv.Query{{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}, {Ecosystem: "npm", Name: "vite", Version: "5.0.0"}}
		if got := e.osv.queries[0]; !reflect.DeepEqual(got, want) {
			t.Fatalf("queries %+v", got)
		}
		sent := fmt.Sprint(e.osv.queries, e.osv.fetched)
		for _, bad := range []string{"local", "@octo-org/ui", "shop", dir} {
			if strings.Contains(sent, bad) {
				t.Fatalf("%q sent to OSV: %s", bad, sent)
			}
		}
	})

	t.Run("events", func(t *testing.T) {
		e := newEnv(t, false)
		e.defaultOSV()
		e.targets.set(e.site("v1", e.version(t, "v1", "4.17.15")))
		e.tick(t, 0)
		open := e.findings(t, "open")
		if len(open) != 3 {
			t.Fatalf("open findings %+v", open)
		}
		evs := e.pub.take()
		if len(evs) != 1 {
			t.Fatalf("events %+v", evs)
		}
		ev := evs[0]
		if ev.Type != events.SecurityVulnerabilitiesFound || ev.Fields["count"] != "1" || !strings.HasPrefix(ev.Key, "site:s1:") ||
			!reflect.DeepEqual(ev.HostIDs, []string{"h1"}) || ev.Title != "1 new vulnerability in shop: "+highID+" (high)" ||
			ev.Fields["fixable"] != "1" {
			t.Fatalf("event %+v", ev)
		}
		high, _ := findingOf(open, highID)
		if high.FixedVersion != "4.17.21" || !reflect.DeepEqual(high.Versions, []string{"4.17.15"}) {
			t.Fatalf("high finding %+v", high)
		}

		e.tick(t, 25*time.Hour) // daily rescan, nothing changed
		again, _ := findingOf(e.findings(t, "open"), highID)
		if evs := e.pub.take(); len(evs) != 0 || !again.FirstSeenAt.Equal(high.FirstSeenAt) {
			t.Fatalf("rescan: events %+v, first seen %v", evs, again.FirstSeenAt)
		}

		e.targets.set(e.site("v2", e.version(t, "v2", "4.17.20"))) // bump, still affected
		e.tick(t, time.Minute)
		bumped, ok := findingOf(e.findings(t, "open"), highID)
		if evs := e.pub.take(); len(evs) != 0 || !ok || bumped.ID != high.ID || !reflect.DeepEqual(bumped.Versions, []string{"4.17.20"}) {
			t.Fatalf("bump: events %+v, finding %+v", evs, bumped)
		}

		refs := e.osv.refs["lodash@4.17.20"]
		e.osv.refs["lodash@4.17.20"] = nil
		e.tick(t, 25*time.Hour)
		if f, _ := findingOf(e.findings(t, "all"), highID); f.ResolvedAt.IsZero() {
			t.Fatalf("not resolved: %+v", f)
		}
		e.osv.refs["lodash@4.17.20"] = refs
		e.tick(t, 25*time.Hour)
		f, ok := findingOf(e.findings(t, "open"), highID)
		if evs := e.pub.take(); len(evs) != 1 || !ok || f.ID != high.ID {
			t.Fatalf("reopen: events %+v, finding %+v", evs, f)
		}
	})

	t.Run("alias", func(t *testing.T) {
		e := newEnv(t, false)
		m := testNow.Format(time.RFC3339)
		e.osv.refs["lodash@4.17.15"] = []osv.Ref{{ID: "OSV-b", Modified: m}, {ID: "GHSA-a", Modified: m}}
		e.osv.vulns["GHSA-a"] = osv.Vuln{ID: "GHSA-a", Aliases: []string{"CVE-1"}, DatabaseSeverity: "HIGH"}
		e.osv.vulns["OSV-b"] = osv.Vuln{ID: "OSV-b", Aliases: []string{"CVE-1"}}
		e.targets.set(e.site("v1", e.version(t, "v1", "4.17.15")))
		e.tick(t, 0)
		if fs := e.findings(t, "open"); len(fs) != 1 || fs[0].VulnID != "GHSA-a" {
			t.Fatalf("findings %+v", fs)
		}
	})

	t.Run("withdrawn", func(t *testing.T) {
		e := newEnv(t, false)
		e.defaultOSV()
		gone := testNow.Add(-time.Hour)
		e.osv.refs["lodash@4.17.15"] = []osv.Ref{{ID: highID, Modified: "m1"}, {ID: "GHSA-w", Modified: "m1"}}
		e.osv.vulns["GHSA-w"] = osv.Vuln{ID: "GHSA-w", DatabaseSeverity: "HIGH", Withdrawn: &gone}
		e.targets.set(e.site("v1", e.version(t, "v1", "4.17.15")))
		e.tick(t, 0)
		if _, ok := findingOf(e.findings(t, "all"), "GHSA-w"); ok {
			t.Fatal("finding for a withdrawn record")
		}
		v := e.osv.vulns[highID]
		v.Withdrawn = &gone
		e.osv.vulns[highID] = v
		e.osv.refs["lodash@4.17.15"] = []osv.Ref{{ID: highID, Modified: "m2"}}
		e.tick(t, 25*time.Hour)
		if f, _ := findingOf(e.findings(t, "all"), highID); f.ResolvedAt.IsZero() {
			t.Fatalf("withdrawn record not resolved: %+v", f)
		}
	})

	t.Run("osv down", func(t *testing.T) {
		e := newEnv(t, false)
		e.defaultOSV()
		e.targets.set(e.site("v1", e.version(t, "v1", "4.17.15")))
		e.tick(t, 0)
		e.osv.err = &osv.RequestError{Class: "timeout"}
		e.tick(t, 25*time.Hour)
		st := e.state(t)
		if st.Status != StatusFailed || st.LastError != "timeout" || !st.NextScanAt.Equal(e.now.Add(time.Hour)) || len(e.findings(t, "open")) != 3 {
			t.Fatalf("first failure %+v", st)
		}
		e.tick(t, time.Hour)
		if st := e.state(t); st.Status != StatusFailed || !st.NextScanAt.Equal(e.now.Add(2*time.Hour)) {
			t.Fatalf("second failure %+v", st)
		}
	})

	t.Run("off", func(t *testing.T) {
		e := newEnv(t, true)
		e.defaultOSV()
		e.targets.set(e.site("v1", e.version(t, "v1", "4.17.15")))
		e.tick(t, 0)
		if e.osv.calls() != 0 || e.state(t).Status != StatusDisabled {
			t.Fatalf("osv calls %d, state %+v", e.osv.calls(), e.state(t))
		}
		if err := e.s.ScanNow(e.ctx, Actor{}, nil, false); !errors.Is(err, ErrDisabled) {
			t.Fatalf("scan now: %v", err)
		}
	})

	t.Run("switch", func(t *testing.T) {
		e := newEnv(t, false)
		e.defaultOSV()
		e.targets.set(e.site("v1", e.version(t, "v1", "4.17.15")))
		e.tick(t, 0)
		e.targets.set(e.site("v2", e.version(t, "v2", "")))
		if err := e.s.handleHook(e.ctx, hookOp{kind: "site", id: "s1"}); err != nil {
			t.Fatal(err)
		}
		e.tick(t, 10*time.Second)
		if st := e.state(t); st.Status != StatusNoLockfile || st.Note != noLockfileNote || len(e.findings(t, "open")) != 0 {
			t.Fatalf("no lockfile: %+v", st)
		}

		v3 := e.version(t, "v3", "") // empty: must not be read
		files := []lockfile.File{{Path: "package-lock.json", Data: []byte(lockJSON("4.17.15"))}}
		if err := e.s.handleHook(e.ctx, hookOp{version: &lockfile.VersionInfo{TargetKind: "site", TargetID: "s1", VersionID: "v3", Files: files},
			kind: "site", id: "s1"}); err != nil {
			t.Fatal(err)
		}
		e.targets.set(e.site("v3", v3))
		if err := e.s.handleHook(e.ctx, hookOp{kind: "site", id: "s1"}); err != nil {
			t.Fatal(err)
		}
		e.tick(t, 10*time.Second)
		inv, ok, err := e.s.repo.Inventory(e.ctx, e.st.DB, "site", "v3")
		if st := e.state(t); err != nil || !ok || inv.Origin != originBuild || st.Status != StatusOK || st.VersionID != "v3" || len(e.findings(t, "open")) != 3 {
			t.Fatalf("git version: %+v %v %v, state %+v", inv, ok, err, st)
		}
		if len(inv.Lockfiles) != 1 || inv.Lockfiles[0].Note != "" {
			t.Fatalf("build lockfile at the repository root got a note: %+v", inv.Lockfiles)
		}
	})

	t.Run("delete", func(t *testing.T) {
		e := newEnv(t, false)
		e.defaultOSV()
		e.targets.set(e.site("v1", e.version(t, "v1", "4.17.15")))
		e.tick(t, 0)
		calls := e.osv.calls()
		e.targets.set()
		if err := e.s.handleHook(e.ctx, hookOp{kind: "site", id: "s1"}); err != nil {
			t.Fatal(err)
		}
		states, _ := e.s.repo.TargetStates(e.ctx, e.st.DB)
		_, ok, _ := e.s.repo.Inventory(e.ctx, e.st.DB, "site", "v1")
		if len(states) != 0 || len(e.findings(t, "all")) != 0 || ok || e.osv.calls() != calls {
			t.Fatalf("after delete: states %+v, inventory %v, osv calls %d → %d", states, ok, calls, e.osv.calls())
		}
	})

	t.Run("missed hook", func(t *testing.T) {
		e := newEnv(t, false)
		e.defaultOSV()
		e.targets.set(e.site("v1", e.version(t, "v1", "4.17.15")))
		e.tick(t, 0)
		e.targets.set(e.site("v4", e.version(t, "v4", "4.17.20")))
		e.tick(t, time.Minute)
		if st := e.state(t); st.VersionID != "v4" || st.Status != StatusOK {
			t.Fatalf("state %+v", st)
		}
		if f, _ := findingOf(e.findings(t, "open"), highID); !reflect.DeepEqual(f.Versions, []string{"4.17.20"}) {
			t.Fatalf("finding %+v", f)
		}
	})

	t.Run("import check", func(t *testing.T) { // P18
		e := newEnv(t, false)
		e.defaultOSV()
		app := filepath.Join(e.root, "a1")
		if err := os.MkdirAll(filepath.Join(app, "src"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(app, "package-lock.json"), []byte(lockJSON("4.17.15")), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(app, "src", "index.js"), []byte("import { defineConfig } from 'vite'\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		e.targets.set(e.site("v1", e.version(t, "v1", "4.17.15")),
			Target{Kind: "app", ID: "a1", Name: "api", VersionID: "av1", Dir: app})
		e.tick(t, 0)
		usage := map[string]string{}
		for _, f := range e.findings(t, "open") {
			usage[f.TargetKind+":"+f.Package+":"+f.VulnID] = f.Usage
		}
		want := map[string]string{
			"app:lodash:" + highID: lockfile.UsageNotImported, "app:lodash:" + medID: lockfile.UsageNotImported, "app:vite:GHSA-dev1": lockfile.UsageImported,
			"site:lodash:" + highID: lockfile.UsageUnknown, "site:lodash:" + medID: lockfile.UsageUnknown, "site:vite:GHSA-dev1": lockfile.UsageUnknown,
		}
		if !reflect.DeepEqual(usage, want) {
			t.Fatalf("usage %v, want %v", usage, want)
		}
		fs, _, err := e.s.Findings(e.ctx, FindingFilter{IncludeDev: true, Usage: lockfile.UsageImported})
		if err != nil || len(fs) != 1 || fs[0].VulnID != "GHSA-dev1" || fs[0].TargetKind != "app" {
			t.Fatalf("usage filter %+v %v", fs, err)
		}
		if f, _, err := e.s.Finding(e.ctx, fs[0].ID); err != nil || f.Usage != lockfile.UsageImported {
			t.Fatalf("finding %+v %v", f, err)
		}
	})

	t.Run("scan now and settings", func(t *testing.T) {
		e := newEnv(t, false)
		a := Actor{Principal: authz.SessionPrincipal("u1", "admin"), IP: "192.0.2.1"}
		tok := Actor{Principal: authz.Principal{Kind: authz.PrincipalToken, UserID: "u1", TokenID: "t1"}, IP: "192.0.2.2"}
		other := Actor{Principal: authz.Principal{Kind: authz.PrincipalToken, UserID: "u1", TokenID: "t2"}, IP: "192.0.2.3"}
		refs := []TargetRef{{Kind: "site", ID: "s1"}}
		// P18: 5 per principal, 10 on the instance
		for _, actor := range []Actor{a, tok} {
			for i := range 5 {
				if err := e.s.ScanNow(e.ctx, actor, refs, false); err != nil {
					t.Fatalf("scan now %d: %v", i+1, err)
				}
			}
			if err := e.s.ScanNow(e.ctx, actor, refs, false); !errors.Is(err, ErrRateLimited) {
				t.Fatalf("6th scan now of one principal: %v", err)
			}
		}
		if err := e.s.ScanNow(e.ctx, other, refs, false); !errors.Is(err, ErrRateLimited) {
			t.Fatalf("11th scan now on the instance: %v", err)
		}
		entries, err := audit.NewLogger(e.st, time.Now).List(e.ctx, 50, nil)
		if err != nil || len(entries) != 10 || entries[0].Action != "security.scan_requested" {
			t.Fatalf("audit %+v %v", entries, err)
		}
		set := DefaultSettings()
		set.EventMinSeverity = "low"
		if _, err := e.s.UpdateSettings(e.ctx, a, set, true); err != nil {
			t.Fatal(err)
		}
		if got, invalid, err := e.s.Settings(e.ctx); err != nil || invalid || got.EventMinSeverity != "high" {
			t.Fatalf("dry run saved: %+v %v %v", got, invalid, err)
		}
	})

	t.Run("cancel after commit", func(t *testing.T) { // review I-1
		e := newEnv(t, false)
		e.defaultOSV()
		s1 := e.site("v1", e.version(t, "v1", "4.17.15"))
		s2 := Target{Kind: "site", ID: "s2", Name: "blog", VersionID: "v2", Dir: e.version(t, "v2", "4.17.15"), HostIDs: []string{"h2"}}
		e.targets.set(s1, s2)
		ctx, cancel := context.WithCancel(e.ctx)
		calls := 0
		e.onRand = func() { // second target: s1 is committed, the pass is cancelled before s2 commits
			if calls++; calls == 2 {
				cancel()
			}
		}
		if err := e.s.tick(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled pass: %v", err)
		}
		evs := e.pub.take()
		if len(evs) != 1 || evs[0].Fields["target_id"] != "s1" {
			t.Fatalf("events after cancel %+v", evs)
		}
		e.onRand = nil
		e.tick(t, time.Minute)
		if evs := e.pub.take(); len(evs) != 1 || evs[0].Fields["target_id"] != "s2" {
			t.Fatalf("events of the next pass %+v", evs)
		}
	})

	t.Run("env off then on", func(t *testing.T) { // review I-2
		e := newEnv(t, true)
		e.defaultOSV()
		e.targets.set(e.site("v1", e.version(t, "v1", "4.17.15")))
		e.tick(t, 0)
		if st := e.state(t); st.Status != StatusDisabled {
			t.Fatalf("off: %+v", st)
		}
		e.s = e.service(false) // restart with NPME_SECURITY_SCAN on
		e.tick(t, 5*time.Minute)
		if st := e.state(t); st.Status != StatusOK || e.osv.calls() == 0 || len(e.findings(t, "open")) != 3 {
			t.Fatalf("on again: %+v, osv calls %d", st, e.osv.calls())
		}
	})

	t.Run("invalid stored settings", func(t *testing.T) { // review M-4
		e := newEnv(t, false)
		e.defaultOSV()
		e.targets.set(e.site("v1", e.version(t, "v1", "4.17.15")))
		if err := e.st.KVSet(e.ctx, settingsKey, "{not json"); err != nil {
			t.Fatal(err)
		}
		e.tick(t, 0)
		set, invalid, err := e.s.Settings(e.ctx)
		if err != nil || !invalid || set.Enabled || e.osv.calls() != 0 || e.state(t).Status != StatusDisabled {
			t.Fatalf("settings %+v %v %v, osv calls %d, state %+v", set, invalid, err, e.osv.calls(), e.state(t))
		}
	})
}

func (e *env) preview(slug, vid, dir string) Target {
	return Target{Kind: "site", ID: "s1", Name: "shop", Preview: slug, VersionID: vid, VersionLabel: vid, Dir: dir, HostIDs: []string{"h1"}}
}

func (e *env) previewFindings(t *testing.T, status string) []Finding {
	t.Helper()
	fs, _, err := e.s.Findings(e.ctx, FindingFilter{Status: status, IncludeDev: true, Previews: true})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestPreviewTargetScanned(t *testing.T) {
	e := newEnv(t, false)
	e.defaultOSV()
	e.targets.set(e.site("v1", e.version(t, "v1", "")), e.preview("feature-x", "pv1", e.version(t, "pv1", "4.17.15")))
	e.tick(t, 0)
	key := PreviewKey("s1", "feature-x")
	stored, err := e.s.repo.OpenFindings(e.ctx, e.st.DB, "site", key)
	if err != nil || len(stored) != 3 {
		t.Fatalf("findings stored under %s: %+v %v", key, stored, err)
	}
	if evs := e.pub.take(); len(evs) != 0 {
		t.Fatalf("events of a preview %+v", evs)
	}
	for sev, n := range e.s.FindingCounts() {
		if n != 0 {
			t.Fatalf("metrics count preview findings: %s=%d", sev, n)
		}
	}
	ov, err := e.s.Overview(e.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for sev, n := range ov.Counts {
		if n != 0 {
			t.Fatalf("overview counts preview findings: %s=%d", sev, n)
		}
	}
	if len(ov.Targets) != 2 || ov.Targets[0].Preview != "" || ov.Targets[1].Preview != "feature-x" || ov.Targets[1].State.Status != StatusOK {
		t.Fatalf("overview targets %+v", ov.Targets)
	}
	if fs := e.findings(t, "open"); len(fs) != 0 {
		t.Fatalf("preview findings listed without previews: %+v", fs)
	}
	fs := e.previewFindings(t, "open")
	if len(fs) != 3 {
		t.Fatalf("findings with previews %+v", fs)
	}
	for _, f := range fs {
		if f.Preview != "feature-x" || f.TargetID != "s1" {
			t.Fatalf("preview finding %+v", f)
		}
	}
	byTarget, _, err := e.s.Findings(e.ctx, FindingFilter{Kind: "site", TargetID: "s1", IncludeDev: true, Previews: true})
	if err != nil || len(byTarget) != 3 {
		t.Fatalf("findings of s1 with previews %+v %v", byTarget, err)
	}
}

func TestPromotedPreviewKeepsInventory(t *testing.T) {
	e := newEnv(t, false)
	e.defaultOSV()
	dir := e.version(t, "pv1", "") // the served files have no lockfile: only the build's lockfiles know the packages
	files := []lockfile.File{{Path: "package-lock.json", Data: []byte(lockJSON("4.17.15"))}}
	e.s.VersionReady(lockfile.VersionInfo{TargetKind: "site", TargetID: "s1", VersionID: "pv1", Preview: "feature-x", Files: files})
	if err := e.s.handleHook(e.ctx, <-e.s.hooks); err != nil {
		t.Fatal(err)
	}
	e.targets.set(e.site("", ""), e.preview("feature-x", "pv1", dir))
	e.tick(t, 10*time.Second)

	e.targets.set(e.site("pv1", dir)) // promoted, then the preview was deleted
	e.tick(t, time.Minute)
	inv, ok, err := e.s.repo.Inventory(e.ctx, e.st.DB, "site", "pv1")
	if err != nil || !ok || inv.Origin != originBuild {
		t.Fatalf("inventory of the promoted version %+v %v %v", inv, ok, err)
	}
	st := e.state(t)
	if st.ID != "s1" || st.VersionID != "pv1" || st.Status != StatusOK || st.Packages == 0 || len(e.findings(t, "open")) != 3 {
		t.Fatalf("promoted version: state %+v", st)
	}
}

func TestPreviewGoneRowsDeleted(t *testing.T) {
	e := newEnv(t, false)
	e.defaultOSV()
	prod := e.site("v1", e.version(t, "v1", "4.17.20"))
	e.targets.set(prod, e.preview("feature-x", "pv1", e.version(t, "pv1", "4.17.15")))
	e.tick(t, 0)
	if fs := e.previewFindings(t, "all"); len(fs) != 5 {
		t.Fatalf("findings before %+v", fs)
	}
	e.targets.set(prod)
	e.tick(t, time.Minute)
	if st := e.state(t); st.ID != "s1" {
		t.Fatalf("state left %+v", st)
	}
	fs := e.previewFindings(t, "all")
	if len(fs) != 2 || slices.ContainsFunc(fs, func(f Finding) bool { return f.Preview != "" }) {
		t.Fatalf("findings after the preview is gone %+v", fs)
	}
}
