package proxy

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

type fakeApplier struct {
	err       error
	prepared  int
	activated int
	discarded int
	// activateErr is returned by Pending.Activate.
	activateErr error
	// last is the state of the last Prepare.
	last hosts.State
}

type fakePending struct{ a *fakeApplier }

func (f *fakeApplier) RedactedDiff(before, after hosts.State) (string, error) {
	return "redacted diff", nil
}

func (f *fakeApplier) Prepare(ctx context.Context, st hosts.State) (Pending, error) {
	f.prepared++
	f.last = st
	if f.err != nil {
		return nil, f.err
	}
	return fakePending{f}, nil
}

func (p fakePending) Diff() string    { return "fake diff" }
func (p fakePending) Activate() error { p.a.activated++; return p.a.activateErr }
func (p fakePending) Discard()        { p.a.discarded++ }

func setup(t *testing.T, s *store.Store) (*Service, *fakeApplier, *audit.Logger) {
	t.Helper()
	now := func() time.Time { return time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC) }
	ap := &fakeApplier{}
	al := audit.NewLogger(s, now)
	return NewService(s, hosts.NewRepo(s, now), ap, al, []int{8080, 8081}), ap, al
}

var actor = Actor{Principal: authz.SessionPrincipal("u1", "admin"), IP: "10.0.0.1"}

func proxyHost(name, domain string) hosts.Host {
	return hosts.Host{
		Name: name, Kind: hosts.KindProxy, Enabled: true, Domains: []string{domain},
		Proxy:   &hosts.ProxyConfig{Scheme: "http", Host: "app", Port: 8080},
		Network: hosts.NetworkPolicy{Mode: "everyone"},
	}
}

func TestFailedConfigTestRollsBack(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, ap, al := setup(t, s)
		ap.err = &nginx.TestError{Output: "bad snippet"}

		_, err := svc.CreateHost(ctx, actor, proxyHost("web", "a.example.com"), false)
		var te *nginx.TestError
		if !errors.As(err, &te) {
			t.Fatalf("want *nginx.TestError, got %v", err)
		}
		list, err := svc.ListHosts(ctx)
		if err != nil || len(list) != 0 {
			t.Fatalf("hosts = %v, err %v; want none", list, err)
		}
		entries, err := al.List(ctx, 10, nil)
		if err != nil || len(entries) != 0 {
			t.Fatalf("audit = %v, err %v; want none", entries, err)
		}
		if ap.activated != 0 {
			t.Fatal("activated despite failed test")
		}
	})
}

type recordingEvents struct {
	published []events.Event
	resolved  [][2]string
}

func (r *recordingEvents) Publish(e events.Event) { r.published = append(r.published, e) }
func (r *recordingEvents) Resolve(typ, key string) {
	r.resolved = append(r.resolved, [2]string{typ, key})
}

func TestReloadEvents(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, ap, _ := setup(t, s)
		rec := &recordingEvents{}
		svc.SetEvents(rec)

		ap.activateErr = errors.New("reload failed")
		h, err := svc.CreateHost(ctx, actor, proxyHost("web", "a.example.com"), false)
		if !errors.Is(err, ErrActivateFailed) {
			t.Fatalf("create: %v, want ErrActivateFailed", err)
		}
		if len(rec.published) != 1 || len(rec.resolved) != 0 {
			t.Fatalf("published %d, resolved %d; want 1, 0", len(rec.published), len(rec.resolved))
		}
		e := rec.published[0]
		if e.Type != events.NginxReloadFailed || e.Key != "nginx" || len(e.HostIDs) != 1 || e.HostIDs[0] != h.Item.ID ||
			e.Fields["stage"] != "reload" {
			t.Fatalf("event = %+v", e)
		}

		ap.activateErr = nil
		if _, err := svc.CreateHost(ctx, actor, proxyHost("web2", "b.example.com"), false); err != nil {
			t.Fatal(err)
		}
		if len(rec.resolved) != 1 || rec.resolved[0] != [2]string{events.NginxReloadFailed, "nginx"} {
			t.Fatalf("resolved = %v", rec.resolved)
		}

		// Apply runs in the background: a rejected config test is published too.
		ap.err = &nginx.TestError{Output: "bad snippet"}
		if err := svc.Apply(ctx); err == nil {
			t.Fatal("Apply with a failing test succeeded")
		}
		if len(rec.published) != 2 || rec.published[1].Fields["action"] != "apply" || rec.published[1].Fields["stage"] != "config_test" {
			t.Fatalf("published = %+v", rec.published)
		}
	})
}

func TestDryRunDoesNotPersist(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, ap, al := setup(t, s)

		res, err := svc.CreateHost(ctx, actor, proxyHost("web", "a.example.com"), true)
		if err != nil {
			t.Fatal(err)
		}
		if res.Diff != "fake diff" || !res.DryRun {
			t.Fatalf("result = %+v", res)
		}
		if ap.discarded != 1 || ap.activated != 0 {
			t.Fatalf("discarded %d activated %d", ap.discarded, ap.activated)
		}
		if list, _ := svc.ListHosts(ctx); len(list) != 0 {
			t.Fatalf("dry run stored %v", list)
		}
		if entries, _ := al.List(ctx, 10, nil); len(entries) != 0 {
			t.Fatalf("dry run audited %v", entries)
		}
	})
}

func TestOnAppliedHook(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, _, _ := setup(t, s)
		var calls []hosts.State
		svc.SetOnApplied(func(st hosts.State) { calls = append(calls, st) })

		if _, err := svc.CreateHost(ctx, actor, proxyHost("dry", "dry.example.com"), true); err != nil {
			t.Fatal(err)
		}
		if len(calls) != 0 {
			t.Fatalf("hook called %d times for a dry run", len(calls))
		}
		res, err := svc.CreateHost(ctx, actor, proxyHost("web", "a.example.com"), false)
		if err != nil {
			t.Fatal(err)
		}
		if len(calls) != 1 {
			t.Fatalf("hook called %d times, want 1", len(calls))
		}
		if hs := calls[0].Hosts; len(hs) != 1 || hs[0].ID != res.Item.ID {
			t.Fatalf("hook state hosts = %+v, want the created host", hs)
		}
	})
}

func TestUpdateAuditsBeforeAfterWithoutHashes(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, _, al := setup(t, s)

		in := hosts.AccessList{
			Name: "team", Satisfy: "all",
			Users: []hosts.BasicUser{{Username: "bob", Password: "secret-1"}},
		}
		created, err := svc.CreateAccessList(ctx, actor, in, false)
		if err != nil {
			t.Fatal(err)
		}
		if created.Item.Users[0].PasswordHash != "" || created.Item.Users[0].Password != "" {
			t.Fatalf("result leaks credentials: %+v", created.Item.Users)
		}
		if in.Users[0].Password != "secret-1" || in.Users[0].PasswordHash != "" {
			t.Fatalf("caller input was changed: %+v", in.Users[0])
		}
		first, err := svc.repo.GetAccessList(ctx, s.DB, created.Item.ID)
		if err != nil {
			t.Fatal(err)
		}
		// empty password keeps the stored hash
		if _, err := svc.UpdateAccessList(ctx, actor, created.Item.ID, hosts.AccessList{
			Name: "team2", Satisfy: "all",
			Users: []hosts.BasicUser{{Username: "bob"}},
		}, false); err != nil {
			t.Fatal(err)
		}
		stored, err := svc.repo.GetAccessList(ctx, s.DB, created.Item.ID)
		if err != nil || !strings.HasPrefix(stored.Users[0].PasswordHash, "$2a$") || stored.Users[0].PasswordHash != first.Users[0].PasswordHash {
			t.Fatalf("stored user = %+v, err %v", stored.Users, err)
		}

		entries, err := al.List(ctx, 10, nil)
		if err != nil {
			t.Fatal(err)
		}
		var found bool
		for _, e := range entries {
			if strings.Contains(fmtDetails(e.Details), "$2a$") {
				t.Fatalf("audit entry %s contains a hash: %v", e.Action, e.Details)
			}
			if e.Action == "access_list.updated" {
				found = true
				if e.Details["before"] == nil || e.Details["after"] == nil {
					t.Fatalf("details = %v", e.Details)
				}
			}
		}
		if !found {
			t.Fatal("no access_list.updated entry")
		}
	})
}

func fmtDetails(d map[string]any) string {
	var b strings.Builder
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				b.WriteString(k + "=")
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		case string:
			b.WriteString(x + ";")
		}
	}
	walk(d)
	return b.String()
}

func TestStreamPortChecks(t *testing.T) {
	held, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	heldPort := held.Addr().(*net.TCPAddr).Port

	tests := []struct {
		name   string
		stream hosts.StreamConfig
		check  func(err error) bool
	}{
		{"forward to own admin port", hosts.StreamConfig{Port: 2222, Protocol: "tcp", Host: "127.0.0.1", ForwardPort: 8081}, func(err error) bool {
			var ve *hosts.ValidationError
			return errors.As(err, &ve) && ve.Field == "stream.forward_port"
		}},
		{"forward to own HTTP port", hosts.StreamConfig{Port: 2223, Protocol: "tcp", Host: "localhost", ForwardPort: 8080}, func(err error) bool {
			var ve *hosts.ValidationError
			return errors.As(err, &ve) && ve.Field == "stream.forward_port"
		}},
		{"port held by another process", hosts.StreamConfig{Port: heldPort, Protocol: "tcp", Host: "10.0.0.5", ForwardPort: 22}, func(err error) bool {
			var pe *PortUnavailableError
			return errors.As(err, &pe) && pe.Port == heldPort
		}},
	}
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		svc, _, _ := setup(t, s)
		svc.SetAdminPort(8081)
		for _, tc := range tests {
			sc := tc.stream
			h := hosts.Host{Name: tc.name, Kind: hosts.KindStream, Enabled: true, Stream: &sc, Network: hosts.NetworkPolicy{Mode: "everyone"}}
			if _, err := svc.CreateHost(context.Background(), actor, h, true); !tc.check(err) {
				t.Errorf("%s: err = %v", tc.name, err)
			}
		}
	})
}

func TestServiceSiteHost(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, _, _ := setup(t, s)
		h := hosts.Host{Name: "www", Kind: hosts.KindSite, Enabled: true, Domains: []string{"www.example.test"},
			Site: &hosts.SiteConfig{SiteID: "site1", CacheAssets: true}, Network: hosts.NetworkPolicy{Mode: "everyone"}}

		var ve *hosts.ValidationError
		if _, err := svc.CreateHost(ctx, actor, h, false); !errors.As(err, &ve) || ve.Field != "site.site_id" {
			t.Fatalf("missing site: err = %v, want ValidationError on site.site_id", err)
		}
		if _, err := s.DB.ExecContext(ctx, s.Rebind("INSERT INTO sites (id, name, keep_versions, active_version_id, previous_version_id, next_number, created_at, updated_at) VALUES (?, ?, 5, '', '', 1, 0, 0)"),
			"site1", "www"); err != nil {
			t.Fatal(err)
		}
		res, err := svc.CreateHost(ctx, actor, h, false)
		if err != nil {
			t.Fatal(err)
		}
		st, err := svc.repo.LoadState(ctx, s.DB)
		if err != nil || len(st.Hosts) != 1 || st.Hosts[0].Site == nil || st.Hosts[0].Site.SiteID != "site1" {
			t.Fatalf("state = %+v, err %v", st.Hosts, err)
		}

		err = svc.GuardSites(ctx, func(ctx context.Context, tx *sql.Tx, st hosts.State) error {
			if _, err := tx.ExecContext(ctx, s.Rebind("DELETE FROM sites WHERE id = ?"), "site1"); err != nil {
				return err
			}
			for _, sh := range st.Hosts {
				if sh.ID == res.Item.ID && sh.Site != nil && sh.Site.SiteID == "site1" {
					return hosts.ErrInUse
				}
			}
			return nil
		})
		if !errors.Is(err, hosts.ErrInUse) {
			t.Fatalf("GuardSites: err = %v, want ErrInUse", err)
		}
		if ok, err := svc.repo.SiteExists(ctx, s.DB, "site1"); err != nil || !ok {
			t.Fatalf("site after a failed guard: exists %v, err %v", ok, err)
		}
	})
}

func TestServiceAppHost(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, ap, _ := setup(t, s)
		const vid = "0190ab12-0000-7000-8000-0000000000f1"
		h := hosts.Host{Name: "shop", Kind: hosts.KindApp, Enabled: true, Domains: []string{"shop.example.test"},
			App: &hosts.AppConfig{AppID: "0190ab12-0000-7000-8000-0000000000a1", Websockets: true}, Network: hosts.NetworkPolicy{Mode: "everyone"}}

		var ve *hosts.ValidationError
		if _, err := svc.CreateHost(ctx, actor, h, false); !errors.As(err, &ve) || ve.Field != "app.app_id" {
			t.Fatalf("missing app: err = %v, want ValidationError on app.app_id", err)
		}
		// a real apps.Config, so a renamed json tag of the PHP fields fails the AppTargets check below
		cfg := apps.DefaultConfig(apps.RuntimeNode)
		cfg.PHP.DocumentRoot, cfg.PHP.UploadMaxMB = "web/public", 7
		a := apps.App{Name: "shop", Runtime: apps.RuntimeNode, RuntimeVersion: "24.1.0", Config: cfg, Port: 20001, ActiveVersionID: vid}
		if err := apps.NewRepo(s, nil, time.Now).Insert(ctx, s.DB, &a); err != nil {
			t.Fatal(err)
		}
		h.App.AppID = a.ID
		res, err := svc.CreateHost(ctx, actor, h, false)
		if err != nil {
			t.Fatal(err)
		}
		// P18 g4c: max_body_mb (default 1 for Node) travels with the target
		want := hosts.AppTarget{Port: 20001, Runtime: "node", VersionID: vid, DocumentRoot: "web/public", UploadMaxMB: 7, MaxBodyMB: 1}
		if got := ap.last.Apps[a.ID]; !reflect.DeepEqual(got, want) {
			t.Fatalf("app target = %+v, want %+v", got, want)
		}

		setPort := func(port int) func(ctx context.Context, tx *sql.Tx, st hosts.State) error {
			return func(ctx context.Context, tx *sql.Tx, st hosts.State) error {
				_, err := tx.ExecContext(ctx, s.Rebind("UPDATE apps SET port = ? WHERE id = ?"), port, a.ID)
				return err
			}
		}
		activated := ap.activated
		if err := svc.ChangeApps(ctx, "app.deploy", setPort(20002)); err != nil {
			t.Fatal(err)
		}
		if ap.activated != activated+1 {
			t.Fatalf("activations = %d, want %d", ap.activated, activated+1)
		}
		files, err := nginx.Render(ap.last, nginx.Options{GenDir: "/data/nginx/gens/1", RunDir: "/run/npme", HTTPPort: 8080, HTTPSPort: 8443,
			CertsDir: "/data/certs", ACMEWebroot: "/data/acme", AppsDir: "/data/apps", AppMarkerDir: "/run/npme/apps"})
		if err != nil {
			t.Fatal(err)
		}
		if text := string(files["http/"+res.Item.ID+".conf"]); !strings.Contains(text, "127.0.0.1:20002") {
			t.Fatalf("rendered host after ChangeApps:\n%s", text)
		}

		failing := func(ctx context.Context, tx *sql.Tx, st hosts.State) error {
			if err := setPort(20003)(ctx, tx, st); err != nil {
				return err
			}
			return hosts.ErrInUse
		}
		if err := svc.ChangeApps(ctx, "app.delete", failing); !errors.Is(err, hosts.ErrInUse) {
			t.Fatalf("failing fn: err = %v, want ErrInUse", err)
		}
		var port int
		if err := s.DB.QueryRowContext(ctx, s.Rebind("SELECT port FROM apps WHERE id = ?"), a.ID).Scan(&port); err != nil || port != 20002 {
			t.Fatalf("port after a failed ChangeApps = %d (err %v), want 20002", port, err)
		}
		if ap.activated != activated+1 {
			t.Fatalf("a failed ChangeApps activated nginx")
		}
	})
}

func TestImportBatch(t *testing.T) {
	newID := func() string { return uuid.Must(uuid.NewV7()).String() }
	withID := func(h hosts.Host) hosts.Host { h.ID = newID(); return h }
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, _, al := setup(t, s)

		list := hosts.AccessList{ID: newID(), Name: "L", Satisfy: "all", Users: []hosts.BasicUser{{Username: "u", Password: "pw"}}}
		h1 := withID(proxyHost("H1", "h1.example.test"))
		h1.AccessListID = list.ID
		h2 := withID(proxyHost("H2", "h2.example.test"))
		preCalled := false
		b := Batch{AccessLists: []hosts.AccessList{list}, Hosts: []hosts.Host{h1, h2},
			Pre: func(context.Context, *sql.Tx) error { preCalled = true; return nil }}

		res, err := svc.ImportBatch(ctx, actor, b, true)
		if err != nil || res.Diff == "" || !res.DryRun || !preCalled {
			t.Fatalf("dry run: %+v, pre %v, err %v", res, preCalled, err)
		}
		if l, _ := svc.ListHosts(ctx); len(l) != 0 {
			t.Fatalf("dry run stored %v", l)
		}

		res, err = svc.ImportBatch(ctx, actor, b, false)
		if err != nil {
			t.Fatal(err)
		}
		got, err := svc.GetHost(ctx, h1.ID)
		if err != nil || got.AccessListID != list.ID {
			t.Fatalf("host H1 = %+v, err %v", got, err)
		}
		stored, err := svc.repo.GetAccessList(ctx, s.DB, list.ID)
		if err != nil || !strings.HasPrefix(stored.Users[0].PasswordHash, "$2") {
			t.Fatalf("stored list = %+v, err %v", stored, err)
		}
		for _, l := range res.AccessLists {
			for _, u := range l.Users {
				if u.Password != "" || u.PasswordHash != "" {
					t.Fatalf("result leaks credentials: %+v", u)
				}
			}
		}
		entries, err := al.List(ctx, 50, nil)
		if err != nil {
			t.Fatal(err)
		}
		count := map[string]int{}
		for _, e := range entries {
			count[e.Action]++
		}
		if count["access_list.created"] != 1 || count["host.created"] != 2 {
			t.Fatalf("audit actions = %v", count)
		}

		first, dup := withID(proxyHost("new", "new.example.test")), withID(proxyHost("dup", "h1.example.test"))
		_, err = svc.ImportBatch(ctx, actor, Batch{Hosts: []hosts.Host{first, dup}}, false)
		var ie *ItemError
		var taken *hosts.DomainTakenError
		if !errors.As(err, &ie) || ie.Kind != "host" || ie.Index != 1 || !errors.As(err, &taken) {
			t.Fatalf("duplicate domain: err = %v", err)
		}
		if _, err := svc.GetHost(ctx, first.ID); !errors.Is(err, hosts.ErrNotFound) {
			t.Fatalf("host 0 of the failed batch: err = %v, want not found", err)
		}

		bad := withID(proxyHost("bad", "bad.example.test"))
		bad.CertificateID = newID()
		if _, err := svc.ImportBatch(ctx, actor, Batch{Hosts: []hosts.Host{bad}}, false); !errors.As(err, &ie) || !errors.Is(err, hosts.ErrInvalid) {
			t.Fatalf("unknown certificate: err = %v", err)
		}
	})
}

func TestImportBatchUpdates(t *testing.T) {
	newID := func() string { return uuid.Must(uuid.NewV7()).String() }
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		svc, ap, al := setup(t, s)

		list, err := svc.CreateAccessList(ctx, actor, hosts.AccessList{Name: "team", Satisfy: "all",
			Users: []hosts.BasicUser{{Username: "bob", Password: "fake-pw-1"}}}, false)
		if err != nil {
			t.Fatal(err)
		}
		host, err := svc.CreateHost(ctx, actor, proxyHost("web", "web.example.test"), false)
		if err != nil {
			t.Fatal(err)
		}
		oldHash := func() string {
			stored, err := svc.repo.GetAccessList(ctx, s.DB, list.Item.ID)
			if err != nil {
				t.Fatal(err)
			}
			return stored.Users[0].PasswordHash
		}()
		carolHash := "$2a$04$" + strings.Repeat("a", 53) // a bcrypt hash of cost 4 (format only)

		network := hosts.Network{ID: newID(), Name: "office", CIDRs: []string{"192.0.2.0/24"}}
		h := host.Item
		h.Network = hosts.NetworkPolicy{Mode: "custom", NetworkIDs: []string{network.ID}, Deny: "403"}
		b := Batch{
			Networks: []hosts.Network{network},
			Update: BatchUpdate{
				AccessLists: []hosts.AccessList{{ID: list.Item.ID, Name: "team", Satisfy: "any",
					Users: []hosts.BasicUser{{Username: "bob"}, {Username: "carol", PasswordHash: carolHash}}}},
				Hosts: []hosts.Host{h},
			},
			KeepHashes: true,
		}
		kindChange := host.Item
		kindChange.Kind, kindChange.Proxy = hosts.KindDead, nil
		var ie *ItemError
		if _, err := svc.ImportBatch(ctx, actor, Batch{Update: BatchUpdate{Hosts: []hosts.Host{kindChange}}}, false); !errors.As(err, &ie) || !ie.Update || !errors.Is(err, hosts.ErrInvalid) {
			t.Fatalf("kind change: err = %v", err)
		}
		entries, _ := al.List(ctx, 50, nil)
		auditBefore := len(entries)

		prepared, activated := ap.prepared, ap.activated
		res, err := svc.ImportBatch(ctx, actor, b, true)
		if err != nil || res.Diff == "" || !res.DryRun {
			t.Fatalf("dry run: %+v, err %v", res, err)
		}
		if nets, _ := svc.ListNetworks(ctx); len(nets) != 0 {
			t.Fatalf("dry run stored networks %v", nets)
		}
		if got, _ := svc.GetHost(ctx, h.ID); got.Network.Mode != "everyone" {
			t.Fatalf("dry run changed the host: %+v", got.Network)
		}
		if entries, _ := al.List(ctx, 50, nil); len(entries) != auditBefore {
			t.Fatalf("dry run audited %d entries", len(entries)-auditBefore)
		}

		prepared, activated = ap.prepared, ap.activated
		if _, err := svc.ImportBatch(ctx, actor, b, false); err != nil {
			t.Fatal(err)
		}
		if ap.prepared-prepared != 1 || ap.activated-activated != 1 {
			t.Fatalf("nginx tests %d, activations %d, want 1 each", ap.prepared-prepared, ap.activated-activated)
		}
		stored, err := svc.repo.GetAccessList(ctx, s.DB, list.Item.ID)
		if err != nil || stored.Satisfy != "any" || len(stored.Users) != 2 ||
			stored.Users[0].PasswordHash != oldHash || stored.Users[1].PasswordHash != carolHash {
			t.Fatalf("stored list = %+v, err %v", stored, err)
		}
		if got, _ := svc.GetHost(ctx, h.ID); got.Network.Mode != "custom" || len(got.Network.NetworkIDs) != 1 || got.Network.NetworkIDs[0] != network.ID {
			t.Fatalf("host network = %+v", got.Network)
		}
		entries, err = al.List(ctx, 50, nil)
		if err != nil {
			t.Fatal(err)
		}
		count := map[string]int{}
		for _, e := range entries[:len(entries)-auditBefore] {
			count[e.Action]++
			if strings.Contains(fmtDetails(e.Details), "$2a$") {
				t.Fatalf("audit entry %s contains a hash: %v", e.Action, e.Details)
			}
		}
		if count["network.created"] != 1 || count["access_list.updated"] != 1 || count["host.updated"] != 1 || len(count) != 3 {
			t.Fatalf("audit actions = %v", count)
		}
	})
}
