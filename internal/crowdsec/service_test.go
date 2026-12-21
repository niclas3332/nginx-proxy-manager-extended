package crowdsec

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// fakeLAPI answers the stream with startup or delta and records the queries; status != 0 answers that status.
type fakeLAPI struct {
	mu             sync.Mutex
	status         int
	startup, delta string
	queries        []string
}

func (f *fakeLAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, r.URL.RawQuery)
	switch {
	case f.status != 0:
		w.WriteHeader(f.status)
	case r.URL.Query().Get("startup") == "true":
		fmt.Fprint(w, f.startup)
	default:
		fmt.Fprint(w, f.delta)
	}
}

func (f *fakeLAPI) set(status int, startup, delta string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.startup, f.delta = status, startup, delta
}

func (f *fakeLAPI) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.queries)
}

func (f *fakeLAPI) last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.queries[len(f.queries)-1]
}

// stream renders a stream answer from decision objects.
func stream(newList, deleted []string) string {
	list := func(l []string) string {
		if l == nil {
			return "null"
		}
		return "[" + strings.Join(l, ",") + "]"
	}
	return `{"new":` + list(newList) + `,"deleted":` + list(deleted) + `}`
}

func dec(id int, scope, typ, value, dur string) string {
	return fmt.Sprintf(`{"id":%d,"origin":"CAPI","scenario":"crowdsecurity/ssh-bf","scope":%q,"type":%q,"value":%q,"duration":%q}`,
		id, scope, typ, value, dur)
}

type protector map[string]bool

func (p protector) Blockable(a netip.Addr) bool { return !p[a.String()] }

type recPub struct {
	mu        sync.Mutex
	published []events.Event
	resolved  []string
}

func (r *recPub) Publish(e events.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.published = append(r.published, e)
}

func (r *recPub) Resolve(t, k string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resolved = append(r.resolved, t+"/"+k)
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

type fixture struct {
	svc  *Service
	lapi *fakeLAPI
	url  string
	dir  string
	pub  *recPub
	clk  *clock
	st   *store.Store
	box  *secretbox.Box
}

func newFixture(t *testing.T, st *store.Store, dir string) *fixture {
	t.Helper()
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	lapi := &fakeLAPI{startup: stream(nil, nil), delta: stream(nil, nil)}
	srv := httptest.NewServer(lapi)
	t.Cleanup(srv.Close)
	f := &fixture{lapi: lapi, url: srv.URL, dir: dir, pub: &recPub{}, clk: &clock{t: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)}, st: st, box: box}
	f.svc = New(Options{Store: st, Box: box, Dir: dir, Blocker: protector{"127.0.0.1": true, "192.0.2.200": true},
		Events: f.pub, Version: "test", Now: f.clk.now})
	if err := f.svc.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) enable(t *testing.T, key string) {
	t.Helper()
	if _, _, _, err := f.svc.SaveSettings(context.Background(), Settings{Enabled: true, LAPIURL: f.url}, &key, false, false); err != nil {
		t.Fatal(err)
	}
}

func sqliteStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	slices.Sort(out)
	return out
}

func TestSync(t *testing.T) {
	ctx := context.Background()

	t.Run("full and delta", func(t *testing.T) {
		storetest.ForEachDialect(t, func(t *testing.T, st *store.Store) {
			dir := filepath.Join(t.TempDir(), "blocks-cs")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, n := range []string{"notes.txt", "192.0.2.77"} {
				if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			f := newFixture(t, st, dir)
			if got := names(t, dir); !slices.Equal(got, []string{"notes.txt"}) { // off at start: emptied
				t.Fatalf("disabled start: %v", got)
			}
			if err := os.WriteFile(filepath.Join(dir, "192.0.2.77"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			f.enable(t, testKey)
			if set, keySet, err := f.svc.Settings(ctx); err != nil || !keySet || !set.Enabled || set.PollSeconds != 10 {
				t.Fatalf("settings %+v %v %v", set, keySet, err)
			}
			if raw, _, _ := st.KVGet(ctx, keyKey); strings.Contains(raw, testKey) || raw == "" {
				t.Fatalf("stored key %q", raw)
			}
			f.lapi.set(0, stream([]string{
				dec(1, "Ip", "ban", "203.0.113.5", "4h"),
				dec(2, "Range", "ban", "198.51.100.0/30", "4h"),
				dec(3, "Ip", "ban", "127.0.0.1", "4h"),
				dec(4, "ip", "ban", "192.0.2.200", "4h"),
				dec(5, "Range", "ban", "10.0.0.0/8", "4h"),
				dec(6, "Ip", "captcha", "203.0.113.6", "4h"),
				dec(7, "Country", "ban", "DE", "4h"),
			}, nil), stream(nil, nil))
			f.svc.step(ctx)
			want := []string{"198.51.100.0", "198.51.100.1", "198.51.100.2", "198.51.100.3", "203.0.113.5",
				"::ffff:198.51.100.0", "::ffff:198.51.100.1", "::ffff:198.51.100.2", "::ffff:198.51.100.3", "::ffff:203.0.113.5", "notes.txt"}
			slices.Sort(want)
			if got := names(t, dir); !slices.Equal(got, want) {
				t.Fatalf("files %v", got)
			}
			for _, n := range want {
				if fi, err := os.Stat(filepath.Join(dir, n)); n != "notes.txt" && (err != nil || fi.Mode().Perm() != 0o600) {
					t.Fatalf("%s: %v %v", n, fi, err)
				}
			}
			s := f.svc.Status()
			wantSkipped := map[string]int{"protected": 2, "range_too_large": 1, "unsupported_type": 1, "unsupported_scope": 1}
			if s.State != "ok" || s.Decisions != 7 || s.Addresses != 5 || fmt.Sprint(s.Skipped) != fmt.Sprint(wantSkipped) {
				t.Fatalf("status %+v", s)
			}
			if l, tr := f.svc.Decisions("198.51.100.2", 10); len(l) != 1 || l[0].ID != 2 || !l[0].Applied || tr {
				t.Fatalf("decisions %+v %v", l, tr)
			}

			has := func(ip string) bool { return slices.Contains(names(t, dir), ip) }
			f.lapi.set(0, "", stream([]string{dec(8, "Ip", "ban", "203.0.113.5", "4h")}, []string{dec(1, "Ip", "ban", "203.0.113.5", "-1s")}))
			f.svc.step(ctx)
			if q := f.lapi.last(); !strings.HasPrefix(q, "startup=false&") {
				t.Fatalf("delta query %q", q)
			}
			if !has("203.0.113.5") {
				t.Fatal("a second decision still covers 203.0.113.5")
			}
			f.lapi.set(0, "", stream(nil, []string{dec(8, "Ip", "ban", "203.0.113.5", "-1s")}))
			f.svc.step(ctx)
			if has("203.0.113.5") || has("::ffff:203.0.113.5") {
				t.Fatal("203.0.113.5 still blocked")
			}
			f.lapi.set(0, "", stream([]string{dec(9, "Ip", "ban", "203.0.113.9", "1s")}, nil))
			f.svc.step(ctx)
			if !has("203.0.113.9") {
				t.Fatal("203.0.113.9 not blocked")
			}
			f.clk.t = f.clk.t.Add(2 * time.Second)
			f.lapi.set(0, "", stream(nil, nil))
			f.svc.step(ctx)
			if has("203.0.113.9") {
				t.Fatal("an expired decision still blocks")
			}

			if _, _, _, err := f.svc.SaveSettings(ctx, Settings{Enabled: false, LAPIURL: f.url}, nil, false, false); err != nil {
				t.Fatal(err)
			}
			f.svc.step(ctx)
			if got := names(t, dir); !slices.Equal(got, []string{"notes.txt"}) || f.svc.Status().State != "off" {
				t.Fatalf("disabled: %v %+v", got, f.svc.Status())
			}
			if err := f.svc.SyncNow(); err != ErrDisabled {
				t.Fatalf("SyncNow while off: %v", err)
			}
		})
	})

	t.Run("outage at start", func(t *testing.T) {
		st := sqliteStore(t)
		dir := filepath.Join(t.TempDir(), "blocks-cs")
		f := newFixture(t, st, dir)
		f.enable(t, testKey)
		// a restart: the files of the last run exist, the LAPI is down; 203.0.113.60 became never-blocked meanwhile
		for _, n := range []string{"203.0.113.50", "::ffff:203.0.113.50", "203.0.113.60", "::ffff:203.0.113.60", "127.0.0.1"} {
			if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		f2 := &fixture{lapi: f.lapi, pub: &recPub{}, clk: f.clk}
		f2.svc = New(Options{Store: st, Box: f.box, Dir: dir, Blocker: protector{"203.0.113.60": true}, Events: f2.pub, Version: "test", Now: f.clk.now})
		if err := f2.svc.Load(ctx); err != nil {
			t.Fatal(err)
		}
		f.lapi.set(500, "", "")
		f2.svc.step(ctx)
		if s := f2.svc.Status(); s.State != "failing" || s.LastError != "HTTP 500" || s.Addresses != 1 ||
			!slices.Equal(names(t, dir), []string{"203.0.113.50", "::ffff:203.0.113.50"}) {
			t.Fatalf("status %+v files %v", s, names(t, dir))
		}
		f.clk.t = f.clk.t.Add(4 * time.Minute)
		f2.svc.step(ctx)
		if len(f2.pub.published) != 0 {
			t.Fatal("event before 5 minutes")
		}
		f.clk.t = f.clk.t.Add(time.Minute)
		f2.svc.step(ctx)
		f2.svc.step(ctx)
		if len(f2.pub.published) != 1 || f2.pub.published[0].Type != events.CrowdSecLAPIUnreachable || f2.pub.published[0].Key != "lapi" ||
			f2.pub.published[0].Fields["error"] != "HTTP 500" || !strings.HasPrefix(f2.pub.published[0].Fields["lapi_host"], "127.0.0.1:") {
			t.Fatalf("events %+v", f2.pub.published)
		}
		f.lapi.set(0, stream([]string{dec(1, "Ip", "ban", "203.0.113.51", "1h")}, nil), "")
		f2.svc.step(ctx)
		if got := names(t, dir); !slices.Equal(got, []string{"203.0.113.51", "::ffff:203.0.113.51"}) ||
			!slices.Equal(f2.pub.resolved, []string{events.CrowdSecLAPIUnreachable + "/lapi"}) {
			t.Fatalf("after recovery: %v %v", got, f2.pub.resolved)
		}
	})

	t.Run("key rejected", func(t *testing.T) {
		f := newFixture(t, sqliteStore(t), filepath.Join(t.TempDir(), "blocks-cs"))
		f.enable(t, testKey)
		f.lapi.set(403, "", "")
		f.svc.step(ctx)
		f.svc.step(ctx)
		if s := f.svc.Status(); s.State != "failing" || s.LastError != "bouncer key rejected" || f.lapi.count() != 1 || len(f.pub.published) != 1 {
			t.Fatalf("status %+v requests %d events %d", s, f.lapi.count(), len(f.pub.published))
		}
		for _, e := range f.pub.published {
			if strings.Contains(fmt.Sprint(e), testKey) {
				t.Fatal("the key is in the event")
			}
		}
		f.lapi.set(0, stream(nil, nil), "")
		f.enable(t, "another-fake-key-42")
		f.svc.step(ctx)
		if f.lapi.count() != 2 || f.svc.Status().State != "ok" {
			t.Fatalf("after a new key: %d %+v", f.lapi.count(), f.svc.Status())
		}
	})

	t.Run("protected changes between syncs", func(t *testing.T) {
		f := newFixture(t, sqliteStore(t), filepath.Join(t.TempDir(), "blocks-cs"))
		p := protector{}
		f.svc.o.Blocker = p
		f.enable(t, testKey)
		f.lapi.set(0, stream([]string{dec(1, "Ip", "ban", "203.0.113.70", "4h"), dec(2, "Ip", "ban", "203.0.113.71", "4h")}, nil), stream(nil, nil))
		f.svc.step(ctx)
		if got := names(t, f.dir); len(got) != 4 {
			t.Fatalf("files %v", got)
		}
		p["203.0.113.70"] = true // allow list grew; the next step drops the files without a new decision
		f.svc.step(ctx)
		if got := names(t, f.dir); !slices.Equal(got, []string{"203.0.113.71", "::ffff:203.0.113.71"}) || f.svc.Status().Skipped["protected"] != 1 {
			t.Fatalf("after the allow list change: %v %+v", got, f.svc.Status())
		}
		p["203.0.113.71"] = true // also while the Local API fails
		f.lapi.set(500, "", "")
		f.svc.step(ctx)
		if got := names(t, f.dir); len(got) != 0 {
			t.Fatalf("while failing: %v", got)
		}
	})

	t.Run("new key resolves the open event", func(t *testing.T) {
		f := newFixture(t, sqliteStore(t), filepath.Join(t.TempDir(), "blocks-cs"))
		f.enable(t, testKey)
		f.lapi.set(403, "", "")
		f.svc.step(ctx)
		if len(f.pub.published) != 1 {
			t.Fatalf("events %+v", f.pub.published)
		}
		f.lapi.set(500, "", "")
		f.enable(t, "another-fake-key-42") // the Local API still fails, with another cause
		if !slices.Equal(f.pub.resolved, []string{events.CrowdSecLAPIUnreachable + "/lapi"}) {
			t.Fatalf("resolved %v", f.pub.resolved)
		}
		f.svc.step(ctx)
		f.clk.t = f.clk.t.Add(4 * time.Minute)
		f.svc.step(ctx)
		if len(f.pub.published) != 1 {
			t.Fatal("a new outage was announced before 5 minutes")
		}
		f.clk.t = f.clk.t.Add(time.Minute)
		f.svc.step(ctx)
		if len(f.pub.published) != 2 || f.pub.published[1].Fields["error"] != "HTTP 500" {
			t.Fatalf("new outage: %+v", f.pub.published)
		}
	})

	t.Run("limit", func(t *testing.T) {
		f := newFixture(t, sqliteStore(t), filepath.Join(t.TempDir(), "blocks-cs"))
		f.enable(t, testKey)
		list := make([]string, 200000)
		for i := range list {
			a := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 14: byte(i >> 8), 15: byte(i), 13: byte(i >> 16)})
			list[i] = dec(i+1, "Ip", "ban", a.String(), "4h")
		}
		f.lapi.set(0, stream(list, nil), "")
		f.svc.step(ctx)
		s := f.svc.Status()
		if s.Decisions != 200000 || s.Addresses != MaxAddresses || s.Skipped["limit"] != 100000 || len(names(t, f.dir)) != MaxAddresses {
			t.Fatalf("status %+v", s)
		}
		if l, tr := f.svc.Decisions("", 1000); len(l) != 1000 || !tr || l[0].ID != 200000 || l[0].SkipReason != "limit" {
			t.Fatalf("decisions %d %v %+v", len(l), tr, l[0])
		}
	})
}

type historyRec struct {
	mu     sync.Mutex
	deltas []analytics.CSDelta
}

func (r *historyRec) Record(d analytics.CSDelta) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deltas = append(r.deltas, d)
}

func (r *historyRec) Count(string, string) {}

// TestHistorySink: every applied stream answer goes to the history with the applied state or skip reason of each
// decision; turning off records Off.
func TestHistorySink(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "blocks-cs")
	f := newFixture(t, sqliteStore(t), dir)
	rec := &historyRec{}
	f.svc.o.History = rec
	f.svc.step(ctx) // off
	f.enable(t, testKey)
	f.lapi.set(0, stream([]string{
		dec(1, "Ip", "ban", "203.0.113.5", "4h"),
		dec(2, "Ip", "ban", "192.0.2.200", "4h"),
		dec(3, "Country", "ban", "DE", "4h"),
	}, nil), stream([]string{dec(4, "Ip", "ban", "203.0.113.6", "4h")}, []string{dec(1, "Ip", "ban", "203.0.113.5", "-1s")}))
	f.svc.step(ctx) // full
	f.svc.step(ctx) // delta
	key, lapi := analytics.CSLAPIKey(f.url, nil)
	if len(rec.deltas) != 3 || !rec.deltas[0].Off {
		t.Fatalf("deltas %+v", rec.deltas)
	}
	full := rec.deltas[1]
	if !full.Full || full.LAPIKey != key || full.LAPI != lapi || len(full.New) != 3 || len(full.Ended) != 0 {
		t.Fatalf("full %+v", full)
	}
	got := map[int64]string{}
	for _, x := range full.New {
		got[x.ID] = fmt.Sprint(x.Applied, x.SkipReason)
		if x.Origin != "CAPI" || x.Until != f.clk.t.Add(4*time.Hour) {
			t.Fatalf("decision %+v", x)
		}
	}
	if want := map[int64]string{1: "true", 2: "false" + SkipProtected, 3: "false" + SkipUnsupportedScope}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("applied %v, want %v", got, want)
	}
	delta := rec.deltas[2]
	if delta.Full || len(delta.New) != 1 || delta.New[0].ID != 4 || !delta.New[0].Applied ||
		len(delta.Ended) != 1 || delta.Ended[0] != (analytics.CSEnded{ID: 1, Reason: analytics.CSEndDeleted}) {
		t.Fatalf("delta %+v", delta)
	}
	if _, _, _, err := f.svc.SaveSettings(ctx, Settings{Enabled: false, LAPIURL: f.url}, nil, false, false); err != nil {
		t.Fatal(err)
	}
	f.svc.step(ctx)
	if len(rec.deltas) != 4 || !rec.deltas[3].Off {
		t.Fatalf("after turning off %+v", rec.deltas)
	}
}
