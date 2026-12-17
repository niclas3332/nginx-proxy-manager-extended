package sites

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// fakeGitHub is the state the test GitHub API answers with.
type fakeGitHub struct {
	mu         sync.Mutex
	tag, etag  string
	assetID    int64
	assetSize  int64
	digest     string
	asset      []byte
	rateReset  int64 // > 0: answer 403 with x-ratelimit-remaining 0
	assetLimit int64 // > 0: the asset endpoint answers 403 with x-ratelimit-remaining 0
	latestHits int
	latestAuth []string
	apiVersion string
	assetHits  int
	cdnAuth    []string
}

func TestReleasePoller(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, config.DriverSQLite, filepath.Join(t.TempDir(), "npme.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	box, err := secretbox.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	var clockMu sync.Mutex
	clock := testNow
	now := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return clock }
	advance := func(d time.Duration) { clockMu.Lock(); clock = clock.Add(d); clockMu.Unlock() }

	gh := &fakeGitHub{}
	cdn := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gh.mu.Lock()
		defer gh.mu.Unlock()
		gh.cdnAuth = append(gh.cdnAuth, r.Header.Get("Authorization"))
		w.Write(gh.asset)
	}))
	t.Cleanup(cdn.Close)
	_, cdnPort, _ := net.SplitHostPort(cdn.Listener.Addr().String())
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gh.mu.Lock()
		defer gh.mu.Unlock()
		switch r.URL.Path {
		case "/repos/octo-org/octo-site/releases/latest":
			gh.latestHits++
			gh.latestAuth = append(gh.latestAuth, r.Header.Get("Authorization"))
			gh.apiVersion = r.Header.Get("X-GitHub-Api-Version")
			if gh.rateReset > 0 {
				w.Header().Set("x-ratelimit-remaining", "0")
				w.Header().Set("x-ratelimit-reset", strconv.FormatInt(gh.rateReset, 10))
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if r.Header.Get("If-None-Match") == gh.etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", gh.etag)
			json.NewEncoder(w).Encode(map[string]any{
				"tag_name": gh.tag, "name": "Release " + gh.tag,
				"assets": []map[string]any{{"id": gh.assetID, "name": "site.zip", "state": "uploaded", "size": gh.assetSize, "digest": gh.digest}},
			})
		case fmt.Sprintf("/repos/octo-org/octo-site/releases/assets/%d", gh.assetID):
			gh.assetHits++
			if gh.assetLimit > 0 {
				w.Header().Set("x-ratelimit-remaining", "0")
				w.Header().Set("x-ratelimit-reset", strconv.FormatInt(gh.assetLimit, 10))
				w.WriteHeader(http.StatusForbidden)
				return
			}
			http.Redirect(w, r, "https://assets.example.com:"+cdnPort+"/blob", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(api.Close)
	tr := api.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "assets.example.com:"+cdnPort {
			addr = "127.0.0.1:" + cdnPort
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	release := func(tag string, id int64, body []byte, digest string) {
		gh.mu.Lock()
		defer gh.mu.Unlock()
		gh.tag, gh.etag, gh.assetID, gh.asset, gh.assetSize, gh.digest = tag, `"`+tag+`"`, id, body, int64(len(body)), digest
		gh.rateReset, gh.assetLimit = 0, 0
	}
	hits := func() (latest, asset int) {
		gh.mu.Lock()
		defer gh.mu.Unlock()
		return gh.latestHits, gh.assetHits
	}

	pub := &recPub{}
	al := audit.NewLogger(st, now)
	opts := Options{
		Store: st, Box: box, Audit: al, Events: pub, Hosts: &stubHosts{st: st}, Dir: t.TempDir(), Now: now,
		GitHubBaseURL: api.URL, HTTPClient: &http.Client{Transport: tr}, Version: "test",
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	svc := New(opts)
	if err := svc.Load(ctx); err != nil {
		t.Fatal(err)
	}
	actor := Actor{Principal: authz.SessionPrincipal("u1", "admin"), IP: "192.0.2.1"}
	shop, err := svc.Create(ctx, actor, SiteInput{Name: "shop"}, false)
	if err != nil {
		t.Fatal(err)
	}
	token := "ghp_test"
	if _, err := svc.PutReleaseSource(ctx, actor, "shop", ReleaseInput{Enabled: true, Repo: "octo-org/octo-site", AssetName: "site.zip", IntervalMinutes: 5, AutoActivate: true, Token: &token}, false); err != nil {
		t.Fatal(err)
	}
	source := func() ReleaseSource {
		t.Helper()
		rs, ok, err := svc.ReleaseSource(ctx, "shop")
		if err != nil || !ok {
			t.Fatalf("release source: %v %v", ok, err)
		}
		return rs
	}
	versions := func() []Version {
		t.Helper()
		vs, err := svc.Versions(ctx, "shop")
		if err != nil {
			t.Fatal(err)
		}
		return vs
	}
	poll := func() ReleaseSource {
		t.Helper()
		svc.pollDue(ctx)
		advance(5 * time.Minute)
		return source()
	}

	// v1: deployed, the asset download is redirected to another host without the token.
	v1zip := zipOf(t, zent{name: "index.html", body: "one"})
	sum := sha256.Sum256(v1zip)
	release("v1", 11, v1zip, "sha256:"+hex.EncodeToString(sum[:]))
	rs := poll()
	vs := versions()
	if len(vs) != 1 || vs[0].Source != SourceRelease || vs[0].SourceRef != "v1" || rs.DeployedKey != "v1#11" || rs.LastResult != "deployed" {
		t.Fatalf("after v1: %+v %+v", vs, rs)
	}
	if s, _ := svc.Resolve(ctx, "shop"); s.ActiveVersionID != vs[0].ID {
		t.Fatalf("v1 not active: %+v", s)
	}
	gh.mu.Lock()
	if gh.latestAuth[0] != "Bearer ghp_test" || gh.apiVersion != "2022-11-28" || len(gh.cdnAuth) != 1 || gh.cdnAuth[0] != "" {
		t.Fatalf("headers: latest %q version %q cdn %q", gh.latestAuth, gh.apiVersion, gh.cdnAuth)
	}
	gh.mu.Unlock()

	// Same release again: the ETag gives 304.
	if rs := poll(); rs.LastResult != "not_modified" || len(versions()) != 1 {
		t.Fatalf("second poll: %+v", rs)
	}

	// v2 with a wrong digest fails three times, then is skipped; Check now tries again.
	release("v2", 12, zipOf(t, zent{name: "index.html", body: "two"}), "sha256:"+strings.Repeat("0", 64))
	if rs := poll(); rs.LastResult != "failed" || rs.Failures != 1 || rs.FailedKey != "v2#12" {
		t.Fatalf("digest mismatch: %+v", rs)
	}
	var failed *events.Event
	pub.mu.Lock()
	for i := range pub.published {
		if pub.published[i].Type == events.SiteDeployFailed {
			failed = &pub.published[i]
		}
	}
	pub.mu.Unlock()
	if failed == nil || failed.Fields["stage"] != "download" || failed.Key != shop.ID {
		t.Fatalf("deploy_failed event: %+v", failed)
	}
	if s, _ := svc.Resolve(ctx, "shop"); s.ActiveVersionID != vs[0].ID {
		t.Fatal("live version changed by a failed deploy")
	}
	poll()
	if rs := poll(); rs.Failures != 3 {
		t.Fatalf("failures: %+v", rs)
	}
	_, assetBefore := hits()
	if rs := poll(); rs.LastResult != "skipped" {
		t.Fatalf("fourth poll: %+v", rs)
	}
	if _, a := hits(); a != assetBefore {
		t.Fatal("skipped poll downloaded the asset")
	}
	if res, err := svc.CheckRelease(ctx, actor, "shop", false); err != nil || res.Result != "failed" {
		t.Fatalf("check now: %+v %v", res, err)
	}
	if _, a := hits(); a != assetBefore+1 {
		t.Fatal("check now did not try again")
	}
	advance(5 * time.Minute) // Check now moved the next check by one interval

	// An asset over 256 MiB fails before any download.
	release("v3", 13, nil, "")
	gh.mu.Lock()
	gh.assetSize = 300 << 20
	gh.mu.Unlock()
	_, assetBefore = hits()
	if rs := poll(); rs.LastResult != "failed" || rs.FailedKey != "v3#13" {
		t.Fatalf("big asset: %+v", rs)
	}
	if _, a := hits(); a != assetBefore {
		t.Fatal("big asset was downloaded")
	}

	// A rate limit on the asset download waits like one on the release lookup: not counted, no event.
	failedEvents := func() int {
		pub.mu.Lock()
		defer pub.mu.Unlock()
		n := 0
		for _, e := range pub.published {
			if e.Type == events.SiteDeployFailed {
				n++
			}
		}
		return n
	}
	v4zip := zipOf(t, zent{name: "index.html", body: "four"})
	sum4 := sha256.Sum256(v4zip)
	release("v4", 14, v4zip, "sha256:"+hex.EncodeToString(sum4[:]))
	assetReset := now().Add(600 * time.Second).Unix()
	gh.mu.Lock()
	gh.assetLimit = assetReset
	gh.mu.Unlock()
	before, eventsBefore := source(), failedEvents()
	if rs := poll(); rs.LastResult != "rate_limited" || rs.Failures != before.Failures || rs.FailedKey != before.FailedKey ||
		rs.NextCheckAt.Unix() < assetReset || failedEvents() != eventsBefore {
		t.Fatalf("rate limit on the asset: %+v (before %+v)", rs, before)
	}
	gh.mu.Lock()
	gh.assetLimit = 0
	gh.mu.Unlock()
	advance(10 * time.Minute)

	// Rate limit: wait until the reset.
	reset := now().Add(600 * time.Second).Unix()
	gh.mu.Lock()
	gh.rateReset = reset
	gh.mu.Unlock()
	if rs := poll(); rs.LastResult != "rate_limited" || rs.NextCheckAt.Unix() < reset {
		t.Fatalf("rate limited: %+v", rs)
	}

	// The token is sealed and never returned or audited.
	if rs := source(); rs.TokenSealed == "" || strings.Contains(rs.TokenSealed, "ghp_test") {
		t.Fatalf("token: %q", rs.TokenSealed)
	}
	es, err := al.Find(ctx, audit.ListOptions{Limit: 500, ActionPrefix: "site.release_source"})
	if b, _ := json.Marshal(es); err != nil || len(es) != 1 || strings.Contains(string(b), "ghp_test") || !strings.Contains(string(b), "token_set") {
		t.Fatalf("audit: %s %v", b, err)
	}
	if tmp, _ := os.ReadDir(filepath.Join(opts.Dir, ".tmp")); len(tmp) != 0 {
		t.Fatalf(".tmp not empty: %v", tmp)
	}

	// Check now: 10 per minute.
	advance(time.Minute)
	for i := range 10 {
		if _, err := svc.CheckRelease(ctx, actor, "shop", false); err != nil {
			t.Fatalf("check %d: %v", i, err)
		}
	}
	if _, err := svc.CheckRelease(ctx, actor, "shop", false); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("11th check: %v", err)
	}

	// Without a token: at least 10 minutes, and 40 requests per hour.
	gh.mu.Lock()
	gh.rateReset = 0
	gh.mu.Unlock()
	free := New(opts)
	if _, err := free.Create(ctx, actor, SiteInput{Name: "free"}, false); err != nil {
		t.Fatal(err)
	}
	in := ReleaseInput{Enabled: true, Repo: "octo-org/octo-site", AssetName: "site.zip", IntervalMinutes: 5}
	var ve *hosts.ValidationError
	if _, err := free.PutReleaseSource(ctx, actor, "free", in, false); !errors.As(err, &ve) || ve.Field != "interval_minutes" {
		t.Fatalf("interval 5 without token: %v", err)
	}
	in.IntervalMinutes = 10
	if _, err := free.PutReleaseSource(ctx, actor, "free", in, false); err != nil {
		t.Fatal(err)
	}
	site, _ := free.Resolve(ctx, "free")
	latestBefore, assetBefore := hits() // the budget counts release lookups and asset downloads
	var res CheckResult
	for range 41 {
		if res, err = free.checkSource(ctx, actor, site.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	if l, a := hits(); l-latestBefore+a-assetBefore != 40 || res.Result != "rate_limited" {
		t.Fatalf("unauthenticated budget: %d requests, last %+v", l-latestBefore+a-assetBefore, res)
	}
}
