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
