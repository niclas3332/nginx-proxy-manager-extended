package domainexp

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

type hostList []hosts.Host

func (h hostList) ListHosts(context.Context) ([]hosts.Host, error) { return h, nil }

type recorder struct {
	mu        sync.Mutex
	published []events.Event
	resolved  []string
}

func (r *recorder) Publish(e events.Event) {
	r.mu.Lock()
	r.published = append(r.published, e)
	r.mu.Unlock()
}
func (r *recorder) Resolve(_, key string) {
	r.mu.Lock()
	r.resolved = append(r.resolved, key)
	r.mu.Unlock()
}
func (r *recorder) counts() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.published), len(r.resolved)
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func rdapJSON(exp time.Time) string {
	return fmt.Sprintf(`{"events":[{"eventAction":"registration","eventDate":"2010-01-01T00:00:00Z"},{"eventAction":"expiration","eventDate":%q}],`+
		`"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Test Registrar"]]]}]}`,
		exp.Format(time.RFC3339))
}

// fixture is a fake registry over TLS: .com/.net/.org have an RDAP server, nothing else (like .de).
type fixture struct {
	srv      *httptest.Server
	requests atomic.Int32
	mu       sync.Mutex
	expiry   map[string]time.Time // domain → expiry
	fail     map[string]bool
	hdr      http.Header // headers of the last domain query
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{expiry: map[string]time.Time{}, fail: map[string]bool{}}
	mux := http.NewServeMux()
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	mux.HandleFunc("/dns.json", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"services":[[["com","net","org"],["http://insecure.invalid/","%s/rdap"]]]}`, f.srv.URL)
	})
	mux.HandleFunc("/rdap/domain/", func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		f.mu.Lock()
		f.hdr = r.Header.Clone()
		name := strings.TrimPrefix(r.URL.Path, "/rdap/domain/")
		exp, ok := f.expiry[name]
		fail := f.fail[name]
		f.mu.Unlock()
		switch {
		case name == "thin.com": // a thin registry refers to the registrar
			http.Redirect(w, r, f.srv.URL+"/registrar/domain/"+name, http.StatusFound)
		case name == "plain.net": // a redirect to http is refused
			http.Redirect(w, r, "http://example.invalid/x", http.StatusFound)
		case fail:
			http.Error(w, "boom", http.StatusInternalServerError)
		case !ok:
			http.NotFound(w, r)
		default:
			w.Header().Set("Content-Type", "application/rdap+json")
			fmt.Fprint(w, rdapJSON(exp))
		}
	})
	mux.HandleFunc("/registrar/domain/", func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		fmt.Fprint(w, rdapJSON(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)))
	})
	return f
}

func newService(t *testing.T, s *store.Store, f *fixture, hs hostList, ev events.Publisher, clk *clock) *Service {
	t.Helper()
	return New(Options{
		Store: s, Hosts: hs, Events: ev, Client: f.srv.Client(), BootstrapURL: f.srv.URL + "/dns.json",
		MinGap: time.Millisecond, Version: "9.9.9", Now: clk.now, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
}

func TestRegistrable(t *testing.T) {
	for in, want := range map[string]string{
		"a.b.example.co.uk": "example.co.uk", "*.example.com": "example.com", "Example.COM.": "example.com",
		"192.0.2.1": "", "::1": "", "localhost": "", "co.uk": "", "": "",
	} {
		if got := Registrable(in); got != want {
			t.Errorf("Registrable(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestChecks(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		clk := &clock{t: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
		f := newFixture(t)
		f.expiry["example.com"] = clk.now().Add(100*24*time.Hour + time.Hour)
		f.expiry["flaky.org"] = clk.now().Add(200*24*time.Hour + time.Hour)
		hs := hostList{
			{ID: "h1", Domains: []string{"example.com", "*.example.com", "a.b.example.com"}},
			{ID: "h2", Domains: []string{"example.de", "10.0.0.1", "localhost"}},
			{ID: "h3", Domains: []string{"thin.com"}},
			{ID: "h4", Domains: []string{"www.plain.net"}},
			{ID: "h5", Domains: []string{"flaky.org"}},
			{ID: "h6", Domains: []string{"gone.com"}},
			{ID: "h7", Domains: nil},
		}
		svc := newService(t, s, f, hs, &recorder{}, clk)
		svc.tick(ctx)
		_, items, err := svc.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		by := map[string]Item{}
		for _, it := range items {
			by[it.Domain] = it
		}
		if len(by) != 6 {
			t.Fatalf("domains = %v", by)
		}
		if it := by["example.com"]; it.State != "ok" || it.DaysLeft == nil || *it.DaysLeft != 100 || it.Registrar != "Test Registrar" ||
			len(it.Hosts) != 1 || len(it.Hosts[0].Domains) != 3 {
			t.Errorf("example.com = %+v", it)
		}
		if it := by["example.de"]; it.State != "unknown" || it.Note != NoExpiryNote || !it.ExpiresAt.IsZero() {
			t.Errorf("example.de = %+v", it)
		}
		if it := by["thin.com"]; it.State != "ok" || it.ExpiresAt.Year() != 2030 {
			t.Errorf("thin.com (redirect to the registrar) = %+v", it)
		}
		if it := by["plain.net"]; it.State != "error" || it.Note != "redirect refused" {
			t.Errorf("plain.net (redirect to http) = %+v", it)
		}
		if it := by["gone.com"]; it.State != "not_found" {
			t.Errorf("gone.com = %+v", it)
		}
		f.mu.Lock()
		ua, accept := f.hdr.Get("User-Agent"), f.hdr.Get("Accept")
		f.mu.Unlock()
		if ua != "npme/9.9.9" || accept != "application/rdap+json" {
			t.Errorf("headers: UA %q Accept %q", ua, accept)
		}
		// a second tick right away asks nothing; the bootstrap is cached
		n := f.requests.Load()
		svc.tick(ctx)
		if f.requests.Load() != n {
			t.Errorf("requests after the second tick: %d, want %d", f.requests.Load(), n)
		}
		// an error keeps the previous expiry
		f.mu.Lock()
		f.fail["flaky.org"] = true
		f.mu.Unlock()
		clk.add(3 * 24 * time.Hour)
		svc.tick(ctx)
		_, items, _ = svc.List(ctx)
		for _, it := range items {
			if it.Domain == "flaky.org" {
				if it.State != "ok" && it.State != "error" || it.ExpiresAt.IsZero() {
					t.Errorf("flaky.org = %+v", it)
				}
			}
		}
		f.mu.Lock()
		f.expiry["flaky.org"] = time.Time{}
		f.mu.Unlock()
		res, _ := svc.loadResults(ctx)
		clk.add(2 * time.Hour) // the failed check is due again
		svc.tick(ctx)
		res, _ = svc.loadResults(ctx)
		if r := res["flaky.org"]; r.State != "error" || r.ExpiresAt == 0 || r.Note != "HTTP 500" {
			t.Errorf("flaky.org after failures = %+v", r)
		}
	})
}

func TestEvents(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		clk := &clock{t: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
		f := newFixture(t)
		f.expiry["example.com"] = clk.now().Add(25*24*time.Hour + time.Hour)
		rec := &recorder{}
		hs := hostList{{ID: "h1", Domains: []string{"www.example.com"}}}
		svc := newService(t, s, f, hs, rec, clk)
		svc.tick(ctx)
		if p, _ := rec.counts(); p != 1 {
			t.Fatalf("published = %d, want 1", p)
		}
		e := rec.published[0]
		if e.Type != events.DomainExpiring || e.Key != "example.com" || e.Severity != events.Warning ||
			e.Fields["days"] != "25" || len(e.HostIDs) != 1 || e.HostIDs[0] != "h1" {
			t.Fatalf("event = %+v", e)
		}
		// once per 24 hours
		clk.add(2 * time.Hour)
		svc.tick(ctx)
		if p, _ := rec.counts(); p != 1 {
			t.Fatalf("published after 2 h = %d, want 1", p)
		}
		clk.add(23 * time.Hour)
		svc.tick(ctx)
		if p, _ := rec.counts(); p != 2 {
			t.Fatalf("published after 25 h = %d, want 2", p)
		}
		// 5 days left: critical
		f.mu.Lock()
		f.expiry["example.com"] = clk.now().Add(5*24*time.Hour + time.Hour)
		f.mu.Unlock()
		clk.add(25 * time.Hour)
		svc.Trigger()
		svc.tick(ctx)
		if p, _ := rec.counts(); p != 3 || rec.published[2].Severity != events.Critical {
			t.Fatalf("critical: %+v", rec.published)
		}
		// renewed: resolved
		f.mu.Lock()
		f.expiry["example.com"] = clk.now().Add(365 * 24 * time.Hour)
		f.mu.Unlock()
		svc.Trigger()
		svc.tick(ctx)
		if _, r := rec.counts(); r != 1 || rec.resolved[0] != "example.com" {
			t.Fatalf("resolved = %v", rec.resolved)
		}
		// back inside the window, then the host loses the domain: resolved and forgotten
		f.mu.Lock()
		f.expiry["example.com"] = clk.now().Add(10 * 24 * time.Hour)
		f.mu.Unlock()
		svc.Trigger()
		svc.tick(ctx)
		if p, _ := rec.counts(); p != 4 {
			t.Fatalf("published = %d, want 4", p)
		}
		svc.hosts = hostList{}
		svc.tick(ctx)
		if _, r := rec.counts(); r != 2 {
			t.Fatalf("resolved after the domain left = %v", rec.resolved)
		}
		if res, _ := svc.loadResults(ctx); len(res) != 0 {
			t.Fatalf("results = %v", res)
		}
	})
}

func TestDisabledSendsNothing(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		clk := &clock{t: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
		f := newFixture(t)
		f.expiry["example.com"] = clk.now().Add(10 * 24 * time.Hour)
		rec := &recorder{}
		svc := newService(t, s, f, hostList{{ID: "h1", Domains: []string{"example.com"}}}, rec, clk)
		svc.tick(ctx)
		if p, _ := rec.counts(); p != 1 {
			t.Fatalf("published = %d", p)
		}
		n := f.requests.Load()
		if _, err := svc.UpdateSettings(ctx, authz.Principal{}, "", Settings{Enabled: false, WarnDays: 30}, false); err != nil {
			t.Fatal(err)
		}
		svc.Trigger()
		svc.tick(ctx)
		clk.add(48 * time.Hour)
		svc.tick(ctx)
		if _, r := rec.counts(); r != 1 {
			t.Fatalf("resolved = %v, want one", rec.resolved)
		}
		if f.requests.Load() != n {
			t.Fatalf("requests while off: %d, want %d", f.requests.Load(), n)
		}
		if _, items, _ := svc.List(ctx); len(items) != 0 {
			t.Fatalf("items while off = %v", items)
		}
		if _, err := svc.UpdateSettings(ctx, authz.Principal{}, "", Settings{Enabled: true, WarnDays: 0}, false); err == nil {
			t.Fatal("warn_days 0 accepted")
		}
	})
}
