package sites

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// stubHosts serves hosts from memory; GuardSites runs fn in a real transaction.
type stubHosts struct {
	st *store.Store
	mu sync.Mutex
	hs []hosts.Host
}

func (h *stubHosts) set(hs ...hosts.Host) { h.mu.Lock(); h.hs = hs; h.mu.Unlock() }

func (h *stubHosts) ListHosts(context.Context) ([]hosts.Host, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.hs), nil
}

func (h *stubHosts) GuardSites(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx, st hosts.State) error) error {
	hs, _ := h.ListHosts(ctx)
	tx, err := h.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(ctx, tx, hosts.State{Hosts: hs}); err != nil {
		return err
	}
	return tx.Commit()
}

type recPub struct {
	mu        sync.Mutex
	published []events.Event
	resolved  [][2]string
}

func (r *recPub) Publish(e events.Event) {
	r.mu.Lock()
	r.published = append(r.published, e)
	r.mu.Unlock()
}
func (r *recPub) Resolve(typ, key string) {
	r.mu.Lock()
	r.resolved = append(r.resolved, [2]string{typ, key})
	r.mu.Unlock()
}

// recHook records the lockfile hook calls in their order.
type recHook struct {
	mu    sync.Mutex
	calls []string
	ready []lockfile.VersionInfo
}

func (h *recHook) VersionReady(v lockfile.VersionInfo) {
	h.mu.Lock()
	h.calls, h.ready = append(h.calls, "ready "+v.VersionID), append(h.ready, v)
	h.mu.Unlock()
}

func (h *recHook) TargetChanged(kind, id string) {
	h.mu.Lock()
	h.calls = append(h.calls, "changed "+kind+" "+id)
	h.mu.Unlock()
}

// take returns the recorded calls and forgets them.
func (h *recHook) take() ([]string, []lockfile.VersionInfo) {
	h.mu.Lock()
	defer h.mu.Unlock()
	calls, ready := h.calls, h.ready
	h.calls, h.ready = nil, nil
	return calls, ready
}

// gateReader blocks its first Read until release is closed; started is closed when the first Read begins.
type gateReader struct {
	data             io.Reader
	started, release chan struct{}
	once             sync.Once
}

func newGate(data []byte) *gateReader {
	return &gateReader{data: bytes.NewReader(data), started: make(chan struct{}), release: make(chan struct{})}
}

func (g *gateReader) Read(p []byte) (int, error) {
	g.once.Do(func() { close(g.started) })
	<-g.release
	return g.data.Read(p)
}

func TestSitesService(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := func() time.Time { return testNow }
	dir := t.TempDir()
	hs := &stubHosts{st: st}
	pub := &recPub{}
	al := audit.NewLogger(st, now)
	opts := Options{Store: st, Audit: al, Events: pub, Hosts: hs, Dir: dir, Now: now, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	svc := New(opts)
	if err := svc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	actor := Actor{Principal: authz.Principal{Kind: authz.PrincipalToken, TokenID: "t1", Label: "ci"}, IP: "192.0.2.1"}
	site := func(body string) []byte {
		return zipOf(t, zent{name: "index.html", body: body}, zent{name: "assets/app-BXk2a9Zq.js", body: "x"})
	}
	deploy := func(ref, body string, activate bool) Version {
		t.Helper()
		res, err := svc.Deploy(ctx, actor, ref, bytes.NewReader(site(body)), DeployOptions{Source: SourceUpload, Label: body, Activate: activate})
		if err != nil {
			t.Fatalf("deploy %s: %v", body, err)
		}
		return res.Version
	}
	current := func(siteID string) string {
		t.Helper()
		l, err := os.Readlink(filepath.Join(dir, siteID, "current"))
		if err != nil {
			t.Fatalf("current: %v", err)
		}
		return l
	}
	get := func(ref string) Site {
		t.Helper()
		s, err := svc.Resolve(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	actions := func(prefix string) []audit.Entry {
		t.Helper()
		es, err := al.Find(ctx, audit.ListOptions{Limit: 500, ActionPrefix: prefix})
		if err != nil {
			t.Fatal(err)
		}
		return es
	}

	shop, err := svc.Create(ctx, actor, SiteInput{Name: "shop"}, false)
	if err != nil || shop.KeepVersions != 10 {
		t.Fatalf("create: %+v %v", shop, err)
	}
	if _, err := os.Stat(filepath.Join(dir, shop.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("site dir exists before the first deploy: %v", err)
	}
	host := hosts.Host{ID: "h1", Kind: hosts.KindSite, Enabled: true, Domains: []string{"www.example.test"}, Site: &hosts.SiteConfig{SiteID: shop.ID}}
	hs.set(host)

	// First deploy goes live.
	v1 := deploy("shop", "one", true)
	if current(shop.ID) != "versions/"+v1.ID {
		t.Fatalf("current after v1: %s", current(shop.ID))
	}
	if b, err := os.ReadFile(filepath.Join(dir, shop.ID, "current", "index.html")); err != nil || string(b) != "one" {
		t.Fatalf("index.html: %q %v", b, err)
	}
	if es := actions("site.version_deployed"); len(es) != 1 || es[0].TargetID != shop.ID {
		t.Fatalf("audit: %+v", es)
	}
	pub.mu.Lock()
	ev := pub.published[len(pub.published)-1]
	pub.mu.Unlock()
	if ev.Type != events.SiteDeployed || !slices.Equal(ev.HostIDs, []string{"h1"}) || ev.Fields["activated"] != "true" || ev.Key != shop.ID+":"+v1.ID {
		t.Fatalf("event: %+v", ev)
	}

	// Stored without activation, then activate and roll back.
	v2 := deploy(shop.ID, "two", false)
	if current(shop.ID) != "versions/"+v1.ID {
		t.Fatal("current moved without activation")
	}
	if _, err := svc.Activate(ctx, actor, "shop", "2", false); err != nil {
		t.Fatal(err)
	}
	if s := get("shop"); current(shop.ID) != "versions/"+v2.ID || s.ActiveVersionID != v2.ID || s.PreviousVersionID != v1.ID {
		t.Fatalf("after activate: %s %+v", current(shop.ID), s)
	}
	if _, err := svc.Rollback(ctx, actor, "shop", false); err != nil {
		t.Fatal(err)
	}
	if s := get("shop"); current(shop.ID) != "versions/"+v1.ID || s.ActiveVersionID != v1.ID || s.PreviousVersionID != v2.ID {
		t.Fatalf("after rollback: %s %+v", current(shop.ID), s)
	}

	t.Run("prune", func(t *testing.T) {
		p, err := svc.Create(ctx, actor, SiteInput{Name: "prune", KeepVersions: 2}, false)
		if err != nil {
			t.Fatal(err)
		}
		n1 := deploy("prune", "p1", true)
		n2 := deploy("prune", "p2", true)
		n3 := deploy("prune", "p3", false)
		n4 := deploy("prune", "p4", false)
		ids := func() []string {
			vs, err := svc.Versions(ctx, "prune")
			if err != nil {
				t.Fatal(err)
			}
			var out []string
			for _, v := range vs {
				out = append(out, v.ID)
			}
			return out
		}
		if got := ids(); !slices.Equal(got, []string{n4.ID, n3.ID, n2.ID, n1.ID}) {
			t.Fatalf("after v4: %v", got)
		}
		n5 := deploy("prune", "p5", false)
		if got := ids(); !slices.Equal(got, []string{n5.ID, n4.ID, n2.ID, n1.ID}) {
			t.Fatalf("after v5: %v", got)
		}
		if _, err := os.Stat(filepath.Join(dir, p.ID, "versions", n3.ID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("pruned dir still there: %v", err)
		}

		if _, err := svc.DeleteVersion(ctx, actor, "prune", n2.ID, false); !errors.Is(err, ErrVersionActive) {
			t.Fatalf("delete active: %v", err)
		}
		if _, err := svc.DeleteVersion(ctx, actor, "prune", n1.ID, false); err != nil {
			t.Fatalf("delete previous: %v", err)
		}
		if _, err := svc.Rollback(ctx, actor, "prune", false); !errors.Is(err, ErrNoPrevious) {
			t.Fatalf("rollback without previous: %v", err)
		}
	})

	t.Run("concurrency", func(t *testing.T) {
		for _, n := range []string{"bravo", "charlie"} {
			if _, err := svc.Create(ctx, actor, SiteInput{Name: n}, false); err != nil {
				t.Fatal(err)
			}
		}
		start := func(ref string, g *gateReader) chan error {
			done := make(chan error, 1)
			go func() {
				_, err := svc.Deploy(ctx, actor, ref, g, DeployOptions{Source: SourceUpload})
				done <- err
			}()
			<-g.started
			return done
		}
		ga, gb := newGate(site("a")), newGate(site("b"))
		doneA := start("shop", ga)
		if _, err := svc.Deploy(ctx, actor, "shop", bytes.NewReader(site("x")), DeployOptions{Source: SourceUpload}); !errors.Is(err, ErrDeployInProgress) {
			t.Fatalf("second deploy of shop: %v", err)
		}
		if _, err := svc.Delete(ctx, actor, "shop", false); !errors.Is(err, ErrDeployInProgress) {
			t.Fatalf("delete during deploy: %v", err)
		}
		if _, err := svc.Rollback(ctx, actor, "shop", false); err != nil {
			t.Fatalf("rollback during deploy: %v", err)
		}
		doneB := start("bravo", gb)
		if _, err := svc.Deploy(ctx, actor, "charlie", bytes.NewReader(site("c")), DeployOptions{Source: SourceUpload}); !errors.Is(err, ErrBusy) {
			t.Fatalf("third parallel deploy: %v", err)
		}
		close(ga.release)
		close(gb.release)
		for _, d := range []chan error{doneA, doneB} {
			if err := <-d; err != nil {
				t.Fatalf("blocked deploy: %v", err)
			}
		}
	})

	t.Run("dry run", func(t *testing.T) {
		before, _ := svc.Versions(ctx, "shop")
		res, err := svc.Deploy(ctx, actor, "shop", bytes.NewReader(site("dry")), DeployOptions{Source: SourceUpload, Activate: true, DryRun: true})
		if err != nil || !res.DryRun || res.Version.Files != 2 || res.Version.SizeBytes != 4 {
			t.Fatalf("dry run: %+v %v", res, err)
		}
		after, _ := svc.Versions(ctx, "shop")
		if len(after) != len(before) {
			t.Fatalf("dry run stored a version: %d → %d", len(before), len(after))
		}
		dirs, _ := os.ReadDir(filepath.Join(dir, shop.ID, "versions"))
		if len(dirs) != len(before) {
			t.Fatalf("dry run left a directory: %d dirs, %d versions", len(dirs), len(before))
		}
		if tmp, _ := os.ReadDir(filepath.Join(dir, ".tmp")); len(tmp) != 0 {
			t.Fatalf(".tmp not empty: %v", tmp)
		}
	})

	t.Run("restart", func(t *testing.T) {
		s := get("shop")
		sdir := filepath.Join(dir, shop.ID)
		if err := os.Remove(filepath.Join(sdir, "current")); err != nil {
			t.Fatal(err)
		}
		orphan := filepath.Join(sdir, "versions", "orphan")
		unknown := filepath.Join(dir, uuid.NewString())
		tmpFile := filepath.Join(dir, ".tmp", "left.upload")
		for _, d := range []string{orphan, filepath.Join(unknown, "versions", "x")} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(tmpFile, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		// P18: Load removes a folder without a row only when Delete marked it
		if err := os.WriteFile(filepath.Join(unknown, deletedName), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := New(opts).Load(ctx); err != nil {
			t.Fatal(err)
		}
		if current(shop.ID) != "versions/"+s.ActiveVersionID {
			t.Fatalf("current after load: %s", current(shop.ID))
		}
		for _, p := range []string{orphan, unknown, tmpFile} {
			if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s still there: %v", p, err)
			}
		}
	})

	t.Run("unreadable versions", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads every directory")
		}
		s := get("shop")
		vdir := filepath.Join(dir, shop.ID, "versions")
		if err := os.Chmod(vdir, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(vdir, 0o755)
		if err := New(opts).Load(ctx); err != nil {
			t.Fatal(err)
		}
		if current(shop.ID) != "versions/"+s.ActiveVersionID {
			t.Fatalf("current after load: %s", current(shop.ID))
		}
	})

	t.Run("preview", func(t *testing.T) {
		pv, err := svc.Create(ctx, actor, SiteInput{Name: "pv", KeepVersions: 1}, false)
		if err != nil {
			t.Fatal(err)
		}
		prod := deploy("pv", "prod1", true)
		previewDeploy := func(body string) Version {
			t.Helper()
			res, err := svc.Deploy(ctx, actor, "pv", bytes.NewReader(site(body)), DeployOptions{Source: SourceGit, PreviewSlug: "feat", Activate: true})
			if err != nil {
				t.Fatal(err)
			}
			if res.Activated || res.Version.PreviewSlug != "feat" {
				t.Fatalf("preview deploy: %+v", res)
			}
			return res.Version
		}
		link := filepath.Join(dir, pv.ID, "previews", "feat")
		exists := func(path string) bool { _, err := os.Lstat(path); return err == nil }
		published := len(pub.published)
		p1 := previewDeploy("pre1")
		if len(pub.published) != published {
			t.Fatalf("a preview deploy published an event")
		}
		if got := get("pv"); got.ActiveVersionID != prod.ID {
			t.Fatalf("preview became active: %+v", got)
		}
		if err := svc.SetPreview(ctx, pv.ID, "feat", "feature/x", p1.ID); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(filepath.Join(link, "index.html")); err != nil || string(b) != "pre1" {
			t.Fatalf("preview index.html: %q %v", b, err)
		}
		p2 := previewDeploy("pre2")
		if err := svc.SetPreview(ctx, pv.ID, "feat", "feature/x", p2.ID); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(filepath.Join(link, "index.html")); string(b) != "pre2" {
			t.Fatalf("preview not switched: %q", b)
		}
		if exists(filepath.Join(dir, pv.ID, "versions", p1.ID)) {
			t.Fatal("old preview version dir still there")
		}
		if _, err := svc.repo.Version(ctx, st.DB, pv.ID, p1.ID); !errors.Is(err, ErrVersionNotFound) {
			t.Fatalf("old preview version row: %v", err)
		}
		// keep-N counts production versions only.
		deploy("pv", "prod2", true)
		deploy("pv", "prod3", true)
		deploy("pv", "prod4", true)
		if _, err := svc.repo.Version(ctx, st.DB, pv.ID, p2.ID); err != nil {
			t.Fatalf("preview version pruned: %v", err)
		}
		if ps, err := svc.Previews(ctx, "pv"); err != nil || len(ps) != 1 || ps[0].VersionID != p2.ID || ps[0].Branch != "feature/x" {
			t.Fatalf("previews: %+v %v", ps, err)
		}
		// restart: the link is re-created from the row.
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		if err := New(opts).Load(ctx); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(filepath.Join(link, "index.html")); err != nil || string(b) != "pre2" {
			t.Fatalf("link after load: %q %v", b, err)
		}
		if err := svc.DeletePreview(ctx, pv.ID, "feat"); err != nil {
			t.Fatal(err)
		}
		if exists(link) || exists(filepath.Join(dir, pv.ID, "versions", p2.ID)) {
			t.Fatal("link or version dir left")
		}
		if _, err := svc.repo.Version(ctx, st.DB, pv.ID, p2.ID); !errors.Is(err, ErrVersionNotFound) {
			t.Fatalf("version row: %v", err)
		}
		if err := svc.DeletePreview(ctx, pv.ID, "feat"); !errors.Is(err, ErrPreviewNotFound) {
			t.Fatalf("second delete: %v", err)
		}

		// promote: an activated preview version survives DeletePreview and counts as a regular version.
		p3 := previewDeploy("pre3")
		if err := svc.SetPreview(ctx, pv.ID, "feat", "feature/x", p3.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Activate(ctx, actor, "pv", p3.ID, false); err != nil {
			t.Fatal(err)
		}
		if err := svc.DeletePreview(ctx, pv.ID, "feat"); err != nil {
			t.Fatal(err)
		}
		if v, err := svc.repo.Version(ctx, st.DB, pv.ID, p3.ID); err != nil || v.PreviewSlug != "" || get("pv").ActiveVersionID != p3.ID {
			t.Fatalf("promoted version: %+v %v", v, err)
		}
		if exists(link) {
			t.Fatal("link left")
		}
	})

	t.Run("lockfile hook", func(t *testing.T) {
		h := &recHook{}
		svc.SetLockfileHook(h)
		defer svc.SetLockfileHook(nil)
		ls, err := svc.Create(ctx, actor, SiteInput{Name: "locks"}, false)
		if err != nil {
			t.Fatal(err)
		}
		changed := "changed site " + ls.ID
		l1 := deploy("locks", "l1", true)
		calls, ready := h.take()
		if !slices.Equal(calls, []string{"ready " + l1.ID, changed}) || ready[0].TargetKind != lockfile.KindSite || ready[0].TargetID != ls.ID ||
			ready[0].Dir != filepath.Join(dir, ls.ID, "versions", l1.ID) || ready[0].Files != nil {
			t.Fatalf("activated deploy: %v %+v", calls, ready)
		}
		l2 := deploy("locks", "l2", false)
		if calls, _ := h.take(); !slices.Equal(calls, []string{"ready " + l2.ID}) {
			t.Fatalf("stored deploy: %v", calls)
		}
		if _, err := svc.Activate(ctx, actor, "locks", l2.ID, false); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Rollback(ctx, actor, "locks", false); err != nil {
			t.Fatal(err)
		}
		if calls, _ := h.take(); !slices.Equal(calls, []string{changed, changed}) {
			t.Fatalf("activate and rollback: %v", calls)
		}
		lock := []lockfile.File{{Path: "package-lock.json", Data: []byte("{}")}}
		res, err := svc.Deploy(ctx, actor, "locks", bytes.NewReader(site("l3")), DeployOptions{Source: SourceGit, Lockfiles: lock})
		if err != nil {
			t.Fatal(err)
		}
		if _, ready := h.take(); len(ready) != 1 || ready[0].VersionID != res.Version.ID || ready[0].Dir != "" ||
			len(ready[0].Files) != 1 || ready[0].Files[0].Path != "package-lock.json" {
			t.Fatalf("deploy with lockfiles: %+v", ready)
		}
		// A preview version is reported too (P17b), never as a change of the live version.
		pres, err := svc.Deploy(ctx, actor, "locks", bytes.NewReader(site("preview")), DeployOptions{Source: SourceGit, PreviewSlug: "feat", Activate: true, Lockfiles: lock})
		if err != nil {
			t.Fatal(err)
		}
		if calls, ready := h.take(); !slices.Equal(calls, []string{"ready " + pres.Version.ID}) || ready[0].Preview != "feat" || ready[0].Dir != "" ||
			len(ready[0].Files) != 1 {
			t.Fatalf("preview: %v %+v", calls, ready)
		}
		if _, err := svc.Deploy(ctx, actor, "locks", bytes.NewReader(site("dry run")), DeployOptions{Source: SourceUpload, Activate: true, DryRun: true}); err != nil {
			t.Fatal(err)
		}
		if calls, _ := h.take(); len(calls) != 0 {
			t.Fatalf("dry run: %v", calls)
		}
	})

	t.Run("delete", func(t *testing.T) {
		sdir := filepath.Join(dir, shop.ID)
		if _, err := svc.Delete(ctx, actor, "shop", false); !errors.Is(err, hosts.ErrInUse) {
			t.Fatalf("delete with a host: %v", err)
		}
		if _, err := os.Stat(sdir); err != nil {
			t.Fatalf("dir removed by a refused delete: %v", err)
		}
		hs.set()
		if _, err := svc.Delete(ctx, actor, "shop", false); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Resolve(ctx, "shop"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("site still there: %v", err)
		}
		if vs, err := NewRepo(st, now).Versions(ctx, st.DB, shop.ID); err != nil || len(vs) != 0 {
			t.Fatalf("versions left: %v %v", vs, err)
		}
		if _, err := os.Stat(sdir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("dir still there: %v", err)
		}
		if es := actions("site.deleted"); len(es) != 1 {
			t.Fatalf("audit: %+v", es)
		}
	})

	t.Run("delete with source", func(t *testing.T) {
		gs, err := svc.Create(ctx, actor, SiteInput{Name: "gitsite"}, false)
		if err != nil {
			t.Fatal(err)
		}
		_, err = st.DB.ExecContext(ctx, st.Rebind(`INSERT INTO git_sources (id, target_kind, target_id, enabled, repo_url, auth_kind, ssh_key_sealed, ssh_public,
			token_username, token_sealed, host_key, branch, auto_deploy, auto_install_runtime, poll_interval_seconds, webhook_id, webhook_secret_sealed,
			build_json, build_env_sealed, previews_json, build_uid, next_number, next_poll_at, poll_now, poll_failures, last_poll_at, last_poll_error,
			created_at, updated_at) VALUES (?, 'site', ?, 1, 'https://example.com/r.git', 'none', '', '', '', '', '', 'main', 1, 0, 300, 'wh1', '',
			'{}', '', '{}', 0, 1, 0, 0, 0, 0, '', 0, 0)`), "gs1", gs.ID)
		if err != nil {
			t.Fatal(err)
		}
		var hooked []string
		svc.SetBeforeDelete(func(_ context.Context, kind, id string) error { hooked = append(hooked, kind+":"+id); return nil })
		defer svc.SetBeforeDelete(nil)
		if _, err := svc.Delete(ctx, actor, "gitsite", true); err != nil || len(hooked) != 0 {
			t.Fatalf("dry run: %v %v", err, hooked)
		}
		if _, err := svc.Delete(ctx, actor, "gitsite", false); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := st.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM git_sources").Scan(&n); err != nil || n != 0 {
			t.Fatalf("source rows: %d %v", n, err)
		}
		if len(hooked) != 1 || hooked[0] != "site:"+gs.ID {
			t.Fatalf("hook: %v", hooked)
		}
	})
}

func TestResolveRefs(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc := New(Options{Store: s, Dir: t.TempDir(), Now: func() time.Time { return testNow }})
		if _, err := svc.Create(ctx, Actor{}, SiteInput{Name: "shop"}, false); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Resolve(ctx, "shop"); err != nil {
			t.Fatalf("resolve by name: %v", err)
		}
		for _, ref := range []string{"a\x00b", "\xff", "Shop", ""} {
			if _, err := svc.Resolve(ctx, ref); !errors.Is(err, ErrNotFound) {
				t.Fatalf("resolve %q: %v", ref, err)
			}
		}
	})
}

// TestLoadEmptyDBKeepsSites: started against a database without sites, Load keeps the site folders (an empty or
// wrong DSN must not wipe them); with one site row the decision is per folder (P18): a folder without a row is
// kept unless Delete marked it.
func TestLoadEmptyDBKeepsSites(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	dir := t.TempDir()
	stray := filepath.Join(dir, uuid.Must(uuid.NewV7()).String())
	index := filepath.Join(stray, "versions", "x", "index.html")
	if err := os.MkdirAll(filepath.Dir(index), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(index, []byte("<h1>keep</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	svc := New(Options{Store: st, Hosts: &stubHosts{st: st}, Dir: dir, Now: func() time.Time { return testNow }, Log: slog.New(slog.NewTextHandler(&logs, nil))})
	if err := svc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(index); err != nil {
		t.Fatalf("site files of an empty database removed: %v", err)
	}
	if !bytes.Contains(logs.Bytes(), []byte("level=WARN")) {
		t.Fatalf("no warning: %s", logs.String())
	}

	if _, err := svc.Create(ctx, Actor{}, SiteInput{Name: "shop"}, false); err != nil {
		t.Fatal(err)
	}
	if err := svc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(index); err != nil {
		t.Fatalf("unmarked folder without a row removed next to a site row: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stray, deletedName), nil, 0o600); err != nil { // a delete whose removal failed
		t.Fatal(err)
	}
	if err := svc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stray); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marked folder of a deleted site kept: %v", err)
	}

	// Delete marks the folder before the row goes; the files are removed at once
	shop, err := svc.Resolve(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, shop.ID, "versions"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Delete(ctx, Actor{}, "shop", true); err != nil { // a dry run leaves no mark
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, shop.ID, deletedName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry run marked the folder: %v", err)
	}
	if _, err := svc.Delete(ctx, Actor{}, "shop", false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, shop.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("folder of a deleted site kept: %v", err)
	}
}
