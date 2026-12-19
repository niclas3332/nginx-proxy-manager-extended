package fleet_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/transport"
)

// fakeAnswer is one canned answer of fakeInstance.
type fakeAnswer struct {
	status int
	etag   string
	body   string
}

// fakeInstance answers cache fetches with the queued answers (the last one repeats) and records the requests.
type fakeInstance struct {
	mu      sync.Mutex
	answers []fakeAnswer
	reqs    []*http.Request
}

func (f *fakeInstance) Do(_ context.Context, _ string, req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	a := f.answers[0]
	if len(f.answers) > 1 {
		f.answers = f.answers[1:]
	}
	h := http.Header{}
	if a.etag != "" {
		h.Set("ETag", a.etag)
	}
	return &http.Response{StatusCode: a.status, Header: h, Body: io.NopCloser(strings.NewReader(a.body))}, nil
}

func (f *fakeInstance) requests() []*http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*http.Request(nil), f.reqs...)
}

// clock is a test clock that moves forward by hand.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func cacheRepo(t *testing.T) *fleetstore.Repo {
	t.Helper()
	s := open(t)
	if err := fleetstore.Migrate(context.Background(), s.DB, s.Dialect); err != nil {
		t.Fatal(err)
	}
	return fleetstore.NewRepo(s, nil)
}

func TestCacheRefresh304KeepsBody(t *testing.T) {
	ctx := context.Background()
	repo := cacheRepo(t)
	clk := &clock{t: time.UnixMilli(1_700_000_000_000).UTC()}
	inst := &fakeInstance{answers: []fakeAnswer{{200, `"a"`, `{"hosts":[1]}`}, {304, `"a"`, ""}}}
	c := fleet.NewCache(fleet.CacheOptions{Repo: repo, Do: inst.Do, Now: clk.Now})

	c.Refresh(ctx, "i1", []string{"list-hosts"})
	first := clk.Now()
	clk.add(time.Minute)
	c.Refresh(ctx, "i1", []string{"list-hosts"})

	e, ok := c.Get("i1", "list-hosts")
	if !ok || string(e.Body) != `{"hosts":[1]}` || e.ETag != `"a"` || e.Err != "" || !e.FetchedAt.Equal(clk.Now()) {
		t.Fatalf("entry %+v %v", e, ok)
	}
	reqs := inst.requests()
	if len(reqs) != 2 || reqs[0].Header.Get("If-None-Match") != "" || reqs[1].Header.Get("If-None-Match") != `"a"` {
		t.Fatalf("requests: %d", len(reqs))
	}
	rows, err := repo.ListCache(ctx)
	if err != nil || len(rows) != 1 || !rows[0].FetchedAt.Equal(first) || rows[0].Body != `{"hosts":[1]}` {
		t.Fatalf("rows %+v %v", rows, err)
	}
}

func TestCacheLoadAfterRestart(t *testing.T) {
	ctx := context.Background()
	repo := cacheRepo(t)
	inst := &fakeInstance{answers: []fakeAnswer{{200, `"b"`, `{"items":[]}`}}}
	fleet.NewCache(fleet.CacheOptions{Repo: repo, Do: inst.Do}).Refresh(ctx, "i1", []string{"list-builds"})

	c := fleet.NewCache(fleet.CacheOptions{Repo: repo, Do: inst.Do})
	if err := c.Load(ctx); err != nil {
		t.Fatal(err)
	}
	e, ok := c.Get("i1", "list-builds")
	if !ok || string(e.Body) != `{"items":[]}` || e.ETag != `"b"` || e.FetchedAt.IsZero() {
		t.Fatalf("entry %+v %v", e, ok)
	}
}

func TestCacheTooLarge(t *testing.T) {
	ctx := context.Background()
	inst := &fakeInstance{answers: []fakeAnswer{{200, `"a"`, `[1,2]`}, {200, `"b"`, `[` + strings.Repeat("1,", 9) + `1]`}}}
	c := fleet.NewCache(fleet.CacheOptions{Repo: cacheRepo(t), Do: inst.Do, MaxBody: 10})
	c.Refresh(ctx, "i1", []string{"list-sites"})
	c.Refresh(ctx, "i1", []string{"list-sites"})
	e, _ := c.Get("i1", "list-sites")
	if e.Err != "list_too_large" || string(e.Body) != `[1,2]` || e.ETag != `"a"` {
		t.Fatalf("entry %+v", e)
	}
}

func TestCacheSendsOpScopes(t *testing.T) {
	ctx := context.Background()
	inst := &fakeInstance{answers: []fakeAnswer{{200, `"a"`, `[]`}}}
	c := fleet.NewCache(fleet.CacheOptions{Repo: cacheRepo(t), Do: inst.Do})
	c.Refresh(ctx, "i1", []string{"list-git-sources", "no-such-op"})
	reqs := inst.requests()
	if len(reqs) != 1 {
		t.Fatalf("%d requests", len(reqs))
	}
	r := reqs[0]
	if r.Method != http.MethodGet || r.URL.Path != "/api/v1/git-sources" || r.Header.Get("X-NPME-Fleet-Cache") != "1" ||
		r.Header.Get("X-NPME-Fleet-Actor") != "cache" || r.Header.Get("X-NPME-Fleet-Scopes") != "sites:read,apps:read" {
		t.Fatalf("request %s %s %v", r.Method, r.URL, r.Header)
	}
}

// A Refresh that comes while a fetch of the same list runs returns only after a fetch that started after it (the
// running one may carry the answer from before a write).
func TestCacheRefreshWaitsForRerun(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	started := make(chan int, 4)
	release := make(chan struct{})
	var mu sync.Mutex
	calls := 0
	do := func(ctx context.Context, _ string, _ *http.Request) (*http.Response, error) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		started <- n
		if n == 1 {
			<-release
		}
		body := `{"n":` + strconv.Itoa(n) + `}`
		return &http.Response{StatusCode: 200, Header: http.Header{"Etag": {`"` + body + `"`}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	}
	c := fleet.NewCache(fleet.CacheOptions{Repo: cacheRepo(t), Do: do})
	go c.Refresh(ctx, "i1", []string{"list-hosts"})
	<-started
	done := make(chan struct{})
	go func() { c.Refresh(ctx, "i1", []string{"list-hosts"}); close(done) }()
	time.Sleep(50 * time.Millisecond) // the second Refresh joins the running fetch
	close(release)
	<-done
	if e, _ := c.Get("i1", "list-hosts"); string(e.Body) != `{"n":2}` {
		t.Fatalf("second Refresh returned with %s", e.Body)
	}
}

func TestCacheErrorCodes(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		a    fakeAnswer
		want string
	}{
		{fakeAnswer{403, "", `{"code":"missing_scope"}`}, "instance_missing_scope"},
		{fakeAnswer{507, "", `{"code":"response_too_large"}`}, "list_too_large"},
		{fakeAnswer{409, "", `{"code":"apps_disabled"}`}, "apps_disabled"},
		{fakeAnswer{502, "", `bad gateway`}, "http_502"},
	} {
		inst := &fakeInstance{answers: []fakeAnswer{{200, `"a"`, `[]`}, tc.a}}
		c := fleet.NewCache(fleet.CacheOptions{Repo: cacheRepo(t), Do: inst.Do})
		c.Refresh(ctx, "i1", []string{"list-apps"})
		c.Refresh(ctx, "i1", []string{"list-apps"})
		if e, _ := c.Get("i1", "list-apps"); e.Err != tc.want || string(e.Body) != `[]` {
			t.Fatalf("%d: entry %+v, want %s", tc.a.status, e, tc.want)
		}
	}
}

// listMember is a managed instance stub that answers GET /api/v1/hosts with hosts and sends the notice lines of
// notices after its health report.
type listMember struct {
	ctrlKey ssh.PublicKey
	notices chan fleet.Notice
	mu      sync.Mutex
	hosts   string
}

func (m *listMember) AuthKey(k ssh.PublicKey) (string, bool) {
	return "controller", string(k.Marshal()) == string(m.ctrlKey.Marshal())
}
func (m *listMember) ServePeer(*transport.Conn) {}

func (m *listMember) ServeController(conn *transport.Conn) {
	l := transport.NewChannelListener()
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /fleet/peers", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /api/v1/hosts", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		body := m.hosts
		m.mu.Unlock()
		w.Header().Set("ETag", `"`+body+`"`)
		_, _ = io.WriteString(w, body)
	})
	hs := &http.Server{Handler: mux}
	go func() { _ = hs.Serve(l) }()
	defer hs.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if n, err := conn.Open(ctx, transport.ChanNotice); err == nil {
		defer n.Close()
		go func() {
			b, _ := json.Marshal(fleet.Notice{Type: fleet.NoticeHealth, Health: &fleet.Health{Version: "dev", NginxRunning: true, DataFreeBytes: 5 << 30}})
			_, _ = n.Write(append(b, '\n'))
			for {
				select {
				case <-ctx.Done():
					return
				case nt := <-m.notices:
					b, _ := json.Marshal(nt)
					_, _ = n.Write(append(b, '\n'))
				}
			}
		}()
	}
	for nc := range conn.Channels() {
		ch, reqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(reqs)
		if !l.Push(transport.ChannelConn(ch)) {
			_ = ch.Close()
		}
	}
}

// The controller fills the cache right after a connect and refreshes a list on a changed notice.
func TestControllerRefreshesCache(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	host, ctrlKey := testKey(t), testKey(t)
	member := &listMember{ctrlKey: ctrlKey.PublicKey(), notices: make(chan fleet.Notice, 1), hosts: `{"v":1}`}
	instRepo, srv := newSocket(t, host, member, nil)
	if err := instRepo.SetRole(ctx, "managed"); err != nil {
		t.Fatal(err)
	}
	repo := cacheRepo(t)
	if err := repo.CreateInstance(ctx, &fleetstore.Instance{ID: "i1", Name: "edge", URL: srv.URL + "/api/fleet/connect",
		HostKey: fleet.Fingerprint(host.PublicKey()), Priority: 1}); err != nil {
		t.Fatal(err)
	}
	var ctrl *fleet.Controller
	cache := fleet.NewCache(fleet.CacheOptions{Repo: repo, Do: func(ctx context.Context, id string, r *http.Request) (*http.Response, error) {
		return ctrl.Do(ctx, id, r)
	}})
	ctrl = fleet.NewController(fleet.ControllerOptions{Repo: repo, Identity: ctrlKey, Version: "dev", HTTPClient: srv.Client(),
		Cache: cache, TouchEvery: time.Hour})
	if _, _, _, ok := ctrl.Lookup("i1"); ok {
		t.Fatal("Lookup before Run")
	}
	runCtx, stop := context.WithCancel(ctx)
	ran := make(chan struct{})
	go func() { ctrl.Run(runCtx); close(ran) }()
	defer func() { stop(); <-ran }()

	waitBody := func(want string) {
		t.Helper()
		for {
			if e, ok := cache.Get("i1", "list-hosts"); ok && string(e.Body) == want {
				return
			}
			select {
			case <-ctx.Done():
				e, _ := cache.Get("i1", "list-hosts")
				t.Fatalf("list-hosts %s %q, want %s", e.Body, e.Err, want)
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	waitBody(`{"v":1}`)
	if st, compatible, connected, ok := ctrl.Lookup("i1"); !ok || !connected || !compatible || st.Name != "edge" {
		t.Fatalf("Lookup %+v %v %v %v", st, compatible, connected, ok)
	}
	member.mu.Lock()
	member.hosts = `{"v":2}`
	member.mu.Unlock()
	member.notices <- fleet.Notice{Type: fleet.NoticeChanged, Operations: []string{"list-hosts", "no-such-op"}}
	waitBody(`{"v":2}`)
}
