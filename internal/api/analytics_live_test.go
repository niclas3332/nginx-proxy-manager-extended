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

	srv := httptest.NewUnstartedServer(f.handler)
	srv.Config.WriteTimeout = time.Second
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

	// Session cookie without the CSRF header: GET needs none. 8 streams at most.
	cookie := f.sessionCookie(t)
	streams := []<-chan string{first}
	for range 7 {
		resp := get(nil, cookie)
		if resp.StatusCode != 200 {
			t.Fatalf("stream with session cookie: %d", resp.StatusCode)
		}
		streams = append(streams, lines(resp))
	}
	resp = get(nil, cookie)
	var p map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil || resp.StatusCode != 429 || p["code"] != "too_many_live_streams" {
		t.Fatalf("9th stream: %d %v %v", resp.StatusCode, p, err)
	}

	// The stream outlives the server's WriteTimeout (1 s) and never sends host B's row.
	pings, requests := 0, 0
	deadline := time.After(2 * time.Second)
collect:
	for {
		select {
		case l, ok := <-first:
			if !ok {
				t.Fatalf("stream ended after %d pings", pings)
			}
			switch l {
			case ": ping":
				pings++
			case "event: request":
				requests++
			}
		case <-deadline:
			break collect
		}
	}
	if pings < 10 || requests != 0 {
		t.Fatalf("after 2 s: %d pings, %d request events", pings, requests)
	}

	svc.Live().Close()
	for i, ch := range streams {
		timeout := time.After(time.Second)
	drain:
		for {
			select {
			case _, ok := <-ch:
				if !ok {
					break drain
				}
			case <-timeout:
				t.Fatalf("stream %d still open 1 s after Close", i)
			}
		}
	}
}
