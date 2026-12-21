package api

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
)

// analyticsHosts creates the hosts a.example.com and b.example.com, stores
// the rows that rows returns for their IDs and sets an analytics service with
// storage on f.
func analyticsHosts(t *testing.T, f *fixture, rows func(ids []string) []analytics.Row) ([]string, *analytics.Service) {
	t.Helper()
	ctx := context.Background()
	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	var ids []string
	for _, c := range []struct{ name, domain string }{{"a", "a.example.com"}, {"b", "b.example.com"}} {
		rec := f.do("POST", "/api/v1/hosts", hostJSON(c.name, c.domain, ""), csrf, cookie)
		if rec.Code != 201 {
			t.Fatalf("create host: %d %s", rec.Code, rec.Body)
		}
		ids = append(ids, decode(t, rec)["host"].(map[string]any)["id"].(string))
	}
	db, err := analytics.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "analytics.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if rows != nil {
		w := analytics.NewWriter(db, metrics.New(), nil)
		wctx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { w.Run(wctx); close(done) }()
		for _, r := range rows(ids) {
			w.Enqueue(r)
		}
		if err := w.Exec(ctx, func(context.Context, *sql.Tx) error { return nil }); err != nil {
			t.Fatal(err)
		}
		cancel()
		<-done
	}
	svc, err := analytics.NewService(ctx, analytics.Options{DB: db, Config: f.deps.Store, Metrics: metrics.New()})
	if err != nil {
		t.Fatal(err)
	}
	f.deps.Analytics = svc
	f.handler, _ = New(f.deps)
	return ids, svc
}

func TestLiveStream(t *testing.T) {
	f := newFixture(t)
	ids, svc := analyticsHosts(t, f, nil)
	old := liveHeartbeat
	liveHeartbeat = 100 * time.Millisecond
	t.Cleanup(func() { liveHeartbeat = old })
	// stall is how long a step that waits for one heartbeat may take: a heartbeat waits for the credential check on
	// the single SQLite connection, which a busy CI runner can block for more than a second (WAL fsync, CPU).
	const stall = 10 * time.Second

	srv := httptest.NewUnstartedServer(f.handler)
	// 3 s, not 1 s: the WriteTimeout also covers the handler time of the plain 429 answers below, and a stalled DB
	// connection on a busy runner can hold authenticate for more than a second (EOF instead of 429).
	srv.Config.WriteTimeout = 3 * time.Second
	srv.Start()
	t.Cleanup(srv.Close)
	t.Cleanup(svc.Live().Close) // runs before srv.Close, which waits for the streams

	get := func(hdr map[string]string, cookie string) *http.Response {
		t.Helper()
		req, err := http.NewRequest("GET", srv.URL+"/api/v1/analytics/live", nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}
	// lines sends the lines of a stream; the channel is closed when the body ends.
	lines := func(resp *http.Response) <-chan string {
		ch := make(chan string, 1024)
		go func() {
			defer close(ch)
			sc := bufio.NewScanner(resp.Body)
			for sc.Scan() {
				ch <- sc.Text()
			}
		}()
		return ch
	}
	next := func(ch <-chan string) string {
		t.Helper()
		select {
		case l, ok := <-ch:
			if !ok {
				t.Fatal("stream ended")
			}
			return l
		case <-time.After(5 * time.Second):
			t.Fatal("no line within 5 s")
		}
		return ""
	}

	resp := get(tokenWith(t, f, authz.Grant{Scope: authz.ScopeAnalyticsRead, Kind: authz.KindHost, ID: ids[0]}), "")
	opened := time.Now()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("stream: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	first := lines(resp)
	if l := next(first); l != "retry: 5000" {
		t.Fatalf("first line %q", l)
	}
	svc.Live().Publish(analytics.RequestRow{HostID: ids[1], Domain: "b.example.com", Path: "/b", Status: 200})
	svc.Live().Publish(analytics.RequestRow{HostID: ids[0], Domain: "a.example.com", Path: "/a", Status: 200})
	for l := next(first); l != "event: request"; l = next(first) {
	}
	data, ok := strings.CutPrefix(next(first), "data: ")
	var ev map[string]any
	if !ok || json.Unmarshal([]byte(data), &ev) != nil || ev["host_id"] != ids[0] || ev["path"] != "/a" {
		t.Fatalf("first event %q, want the row of host A", data)
	}

	tooMany := func(resp *http.Response, what string) {
		t.Helper()
		var p map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&p); err != nil || resp.StatusCode != 429 || p["code"] != "too_many_live_streams" {
			t.Fatalf("%s: %d %v %v", what, resp.StatusCode, p, err)
		}
	}
	// Session cookie without the CSRF header: GET needs none. 3 streams per user or token.
	cookie := f.sessionCookie(t)
	streams := []<-chan string{first}
	for range 3 {
		resp := get(nil, cookie)
		if resp.StatusCode != 200 {
			t.Fatalf("stream with session cookie: %d", resp.StatusCode)
		}
		streams = append(streams, lines(resp))
	}
	tooMany(get(nil, cookie), "4th stream of the user")
	// 8 streams in total.
	var tokenIDs []string
	for range 4 {
		plain, tok, err := f.deps.Tokens.Create(context.Background(), authz.SessionPrincipal(f.userID, "admin"), "t",
			[]authz.Grant{{Scope: authz.ScopeAnalyticsRead, Kind: authz.KindAll, ID: "*"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp := get(map[string]string{"Authorization": "Bearer " + plain}, "")
		if resp.StatusCode != 200 {
			t.Fatalf("stream with token: %d", resp.StatusCode)
		}
		streams = append(streams, lines(resp))
		tokenIDs = append(tokenIDs, tok.ID)
	}
	tooMany(get(map[string]string{"Authorization": "Bearer " + f.token(t, authz.ScopeAnalyticsRead)}, ""), "9th stream")

	// A revoked token ends its stream at the next heartbeat.
	if err := f.deps.Tokens.Revoke(context.Background(), tokenIDs[0]); err != nil {
		t.Fatal(err)
	}
	revoked := streams[len(streams)-4]
	streams = append(streams[:len(streams)-4], streams[len(streams)-3:]...)
	for timeout := time.After(stall); ; {
		select {
		case _, ok := <-revoked:
			if ok {
				continue
			}
		case <-timeout:
			t.Fatalf("stream of the revoked token still open after %v", stall)
		}
		break
	}

	// The stream outlives the server's WriteTimeout (3 s): a ping arrives after it. It never sends host B's row.
	// Every heartbeat checks the credentials again (2 reads and 1 write on the single SQLite connection) while 6 more
	// streams do the same every 100 ms, so how many beats fit into 4 s depends on the machine (CI under -race: about
	// one per 750 ms). On a busy runner that connection (WAL fsync) or the whole process can stall for more than a
	// second; no ping is sent meanwhile, the stream stays open and the pings resume. So the test reads for at least
	// 4 s and until a ping after the WriteTimeout arrives, at most stall. Lines read before (buffered since the
	// stream opened) are only checked for host B's row.
	pings, late, requests := 0, 0, 0
buffered:
	for {
		select {
		case l, ok := <-first:
			if !ok {
				t.Fatal("stream ended before the WriteTimeout check")
			}
			if l == "event: request" {
				requests++
			}
		default:
			break buffered
		}
	}
	start := time.Now()
	minimum, limit := time.After(4*time.Second), time.After(stall)
collect:
	for minimum != nil || late == 0 {
		select {
		case l, ok := <-first:
			if !ok {
				t.Fatalf("stream ended after %d pings", pings)
			}
			switch l {
			case ": ping":
				pings++
				if time.Since(opened) > 3200*time.Millisecond {
					late++
				}
			case "event: request":
				requests++
			}
		case <-minimum:
			minimum = nil
		case <-limit:
			break collect
		}
	}
	if late < 1 || requests != 0 {
		t.Fatalf("after %v: %d pings (%d after the WriteTimeout), %d request events",
			time.Since(start).Round(100*time.Millisecond), pings, late, requests)
	}

	svc.Live().Close()
	for i, ch := range streams {
		timeout := time.After(stall)
	drain:
		for {
			select {
			case _, ok := <-ch:
				if !ok {
					break drain
				}
			case <-timeout:
				t.Fatalf("stream %d still open %v after Close", i, stall)
			}
		}
	}
}

// TestLiveHidesOwnTraffic: the live stream leaves out the classes the analytics settings hide (own, special, checks by
// default) like the analytics queries; traffic=all shows them.
func TestLiveHidesOwnTraffic(t *testing.T) {
	f := newFixture(t)
	ids, svc := analyticsHosts(t, f, nil)
	srv := httptest.NewServer(f.handler)
	t.Cleanup(srv.Close)
	t.Cleanup(svc.Live().Close) // before srv.Close, which waits for the streams
	cookie := f.sessionCookie(t)
	open := func(query string) <-chan string {
		t.Helper()
		req, err := http.NewRequest("GET", srv.URL+"/api/v1/analytics/live"+query, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		resp, err := srv.Client().Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("stream %q: %v %v", query, resp, err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		ch := make(chan string, 64)
		go func() {
			defer close(ch)
			sc := bufio.NewScanner(resp.Body)
			for sc.Scan() {
				if d, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
					var ev map[string]any
					if json.Unmarshal([]byte(d), &ev) == nil {
						ch <- ev["path"].(string)
					}
				}
			}
		}()
		return ch
	}
	def, all := open(""), open("?traffic=all") // subscribed: the handler subscribes before it answers 200
	for _, x := range []struct{ path, traffic string }{{"/own", "own"}, {"/special", "special"}, {"/check", "check"}, {"/remote", "remote"}} {
		svc.Live().Publish(analytics.RequestRow{HostID: ids[0], Domain: "a.example.com", Path: x.path, Status: 200, Traffic: x.traffic})
	}
	next := func(ch <-chan string) string {
		t.Helper()
		select {
		case p := <-ch:
			return p
		case <-time.After(5 * time.Second):
			t.Fatal("no event within 5 s")
		}
		return ""
	}
	if p := next(def); p != "/remote" {
		t.Fatalf("default stream: first event %s, want /remote (own, special and checks hidden)", p)
	}
	for _, want := range []string{"/own", "/special", "/check", "/remote"} {
		if p := next(all); p != want {
			t.Fatalf("traffic=all: event %s, want %s", p, want)
		}
	}
}
