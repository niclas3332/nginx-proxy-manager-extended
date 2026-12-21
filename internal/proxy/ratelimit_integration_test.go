package proxy_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/blocknet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
)

// TestRateLimits (F6 Task 18) with a real nginx: an own request rate answers 429 with Retry-After: 1 and logs
// blk "rate"; the total per address limits requests spread over several hosts; an upstream concurrency of 1 answers
// a second concurrent request 503 and logs blk "conn"; an address in the exempt file is never limited, not by the
// total either.
func TestRateLimits(t *testing.T) {
	ctx := context.Background()
	var (
		accessLines <-chan []byte
		exempt      *blocknet.File
	)
	n := startNginx(t, "", func(n *realNginx) {
		dir := filepath.Dir(n.opts.AdminSocket) // short: unix socket path limit
		n.ctl.Options.AccessLogSocket = filepath.Join(dir, "access.sock")
		n.ctl.Options.RateExemptFile = filepath.Join(n.ctl.Options.RunDir, "ratelimit-exempt.conf")
		exempt = blocknet.NewVar(n.ctl.Options.RateExemptFile, "npme_rl_exempt", nil, nil)
		if err := exempt.Load(); err != nil { // like the server: the file exists before nginx starts
			t.Fatal(err)
		}
		accessLines = readDatagrams(t, n.ctl.Options.AccessLogSocket)
	})
	waitLine := func(want string) {
		t.Helper()
		for deadline := time.After(5 * time.Second); ; {
			select {
			case b := <-accessLines:
				if strings.Contains(string(b), want) {
					return
				}
			case <-deadline:
				t.Fatalf("no access log line with %s within 5 s", want)
			}
		}
	}
	// burst sends one request to each host in hosts, count times round robin, all at once; it returns the answers
	burst := func(hostNames []string, count int) []answer {
		out := make([]answer, count)
		var wg sync.WaitGroup
		for i := range count {
			wg.Go(func() { out[i] = n.do(t, "http", hostNames[i%len(hostNames)], "/", nil) })
		}
		wg.Wait()
		return out
	}
	count := func(as []answer, status int) int {
		c := 0
		for _, a := range as {
			if a.status == status {
				c++
			}
		}
		return c
	}

	// own rate 1 r/s, burst 2: 20 parallel requests → some 429 with Retry-After: 1
	h := n.proxyHost(t, "rate.example.test", "")
	h.Limits.Rate = hosts.LimitSetting{Mode: hosts.LimitOwn, Value: 1, Burst: 2}
	n.createHost(t, h)
	var got []answer
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		if got = burst([]string{"rate.example.test"}, 20); count(got, http.StatusTooManyRequests) > 0 && count(got, http.StatusOK) > 0 {
			break
		}
	}
	if count(got, http.StatusTooManyRequests) == 0 || count(got, http.StatusOK) == 0 {
		t.Fatalf("own rate 1 r/s burst 2: %d answers 429, %d answers 200 of 20, want both", count(got, 429), count(got, 200))
	}
	for _, a := range got {
		if a.status == http.StatusTooManyRequests && a.header.Get("Retry-After") != "1" {
			t.Fatalf("429 with Retry-After %q, want 1", a.header.Get("Retry-After"))
		}
		if a.status == http.StatusOK && a.header.Get("Retry-After") != "" {
			t.Fatalf("200 with Retry-After %q", a.header.Get("Retry-After"))
		}
	}
	waitLine(`"blk":"rate"`)

	// the total 2 r/s burst 0 across three hosts with an own rate of 50 r/s each
	names := []string{"t1.example.test", "t2.example.test", "t3.example.test"}
	for _, d := range names {
		h := n.proxyHost(t, d, "")
		h.Limits.Rate = hosts.LimitSetting{Mode: hosts.LimitOwn, Value: 50, Burst: 100}
		n.createHost(t, h)
	}
	for _, d := range names { // every host is served (one request a second stays below the total)
		n.expectAnswer(t, "http", d, "/", nil, answer{status: http.StatusOK, body: "upstream"})
		time.Sleep(time.Second)
	}
	if got := burst(names, 30); count(got, http.StatusOK) != 30 {
		t.Fatalf("without the total: %d of 30 requests answered 200", count(got, http.StatusOK))
	}
	time.Sleep(time.Second)
	if err := n.svc.SetLimits(ctx, nginx.Limits{Total: true, TotalRate: 2, TotalBurst: 0}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		if got = burst(names, 30); count(got, http.StatusTooManyRequests) >= 20 {
			break
		}
	}
	if c := count(got, http.StatusTooManyRequests); c < 20 {
		t.Fatalf("total 2 r/s burst 0: %d of 30 requests over three hosts answered 429, want at least 20", c)
	}

	// upstream concurrency 1 with a slow upstream: a second concurrent request answers 503 and logs blk "conn"
	release := make(chan struct{})
	arrived := make(chan struct{}, 1) // the first /slow request reached the upstream
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case arrived <- struct{}{}:
			default:
			}
			select {
			case <-release:
			case <-time.After(10 * time.Second):
			}
		}
		_, _ = io.WriteString(w, "slow upstream")
	}))
	t.Cleanup(slow.Close)
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	if err := n.svc.SetLimits(ctx, nginx.Limits{}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	c := n.proxyHost(t, "conn.example.test", "")
	c.Proxy.Port = slow.Listener.Addr().(*net.TCPAddr).Port
	c.Limits.UpstreamConcurrency = hosts.LimitSetting{Mode: hosts.LimitOwn, Value: 1}
	n.createHost(t, c)
	n.expectAnswer(t, "http", "conn.example.test", "/", nil, answer{status: http.StatusOK, body: "slow upstream"})
	first := make(chan answer, 1)
	go func() { first <- n.do(t, "http", "conn.example.test", "/slow", nil) }()
	select { // the first request waits at the upstream
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("the first request did not reach the upstream within 10 s")
	}
	if a := n.do(t, "http", "conn.example.test", "/", nil); a.status != http.StatusServiceUnavailable {
		t.Fatalf("second request while one waits at the upstream: %d, want 503", a.status)
	}
	close(release)
	if a := <-first; a.status != http.StatusOK {
		t.Fatalf("first request: %d, want 200", a.status)
	}
	waitLine(`"blk":"conn"`)

	// the exempt address (the tests send from loopback) is limited neither by its host nor by the total
	if err := n.svc.SetLimits(ctx, nginx.Limits{Total: true, TotalRate: 2, TotalBurst: 0}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}
	exempt.SetNow(blocknet.SourceScanner, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("::1/128")})
	if err := exempt.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := n.ctl.Supervisor.Reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	all := append([]string{"rate.example.test"}, names...)
	ok := 0 // bursts in a row without a 429: old workers can answer for a moment after the reload
	for deadline := time.Now().Add(15 * time.Second); ok < 3 && time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if got = burst(all, 40); count(got, http.StatusOK) == 40 {
			ok++
		} else {
			ok = 0
		}
	}
	if ok < 3 {
		t.Fatalf("exempt address: %d of 40 requests answered 429", count(got, http.StatusTooManyRequests))
	}
}
