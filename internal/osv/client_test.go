package osv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestClient(url string) (*Client, *[]time.Duration) {
	c := NewClient(url, "npme/v1.0.0")
	var waits []time.Duration
	c.sleep = func(d time.Duration) { waits = append(waits, d) }
	return c, &waits
}

func class(err error) string {
	var re *RequestError
	if errors.As(err, &re) {
		return re.Class
	}
	return "other: " + fmt.Sprint(err)
}

func TestClient(t *testing.T) {
	ctx := context.Background()

	t.Run("body and user agent", func(t *testing.T) {
		var body, ua string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			body, ua = string(b), r.Header.Get("User-Agent")
			fmt.Fprint(w, `{"results":[{"vulns":[{"id":"GHSA-1","modified":"2024-01-01T00:00:00Z"}]}]}`)
		}))
		defer srv.Close()
		c, _ := newTestClient(srv.URL)
		res, err := c.QueryBatch(ctx, []Query{{"npm", "lodash", "4.17.15"}})
		if err != nil || len(res) != 1 || len(res[0]) != 1 || res[0][0].ID != "GHSA-1" {
			t.Fatalf("%v %v", res, err)
		}
		if body != `{"queries":[{"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.15"}]}` || ua != "npme/v1.0.0" {
			t.Errorf("body %s ua %s", body, ua)
		}
	})

	t.Run("chunks keep order", func(t *testing.T) {
		var mu sync.Mutex
		var sizes []int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Queries []struct{ Version string } `json:"queries"`
			}
			json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			sizes = append(sizes, len(req.Queries))
			mu.Unlock()
			parts := make([]string, len(req.Queries))
			for i, q := range req.Queries {
				parts[i] = fmt.Sprintf(`{"vulns":[{"id":"V-%s"}]}`, q.Version)
			}
			fmt.Fprintf(w, `{"results":[%s]}`, strings.Join(parts, ","))
		}))
		defer srv.Close()
		c, _ := newTestClient(srv.URL)
		qs := make([]Query, 2500)
		for i := range qs {
			qs[i] = Query{"npm", "p", fmt.Sprint(i)}
		}
		res, err := c.QueryBatch(ctx, qs)
		if err != nil || len(res) != 2500 {
			t.Fatal(err, len(res))
		}
		for i, r := range res {
			if r[0].ID != fmt.Sprintf("V-%d", i) {
				t.Fatalf("order broken at %d", i)
			}
		}
		if fmt.Sprint(sizes) != "[1000 1000 500]" {
			t.Errorf("sizes %v", sizes)
		}
	})

	t.Run("page token", func(t *testing.T) {
		var bodies []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			bodies = append(bodies, string(b))
			if len(bodies) == 1 {
				fmt.Fprint(w, `{"results":[{"vulns":[{"id":"A"}],"next_page_token":"t1"},{"vulns":[{"id":"C"}]}]}`)
				return
			}
			fmt.Fprint(w, `{"results":[{"vulns":[{"id":"B"}]}]}`)
		}))
		defer srv.Close()
		c, _ := newTestClient(srv.URL)
		res, err := c.QueryBatch(ctx, []Query{{"npm", "a", "1"}, {"npm", "c", "1"}})
		if err != nil || len(res[0]) != 2 || res[0][0].ID != "A" || res[0][1].ID != "B" || res[1][0].ID != "C" {
			t.Fatalf("%v %v", res, err)
		}
		if len(bodies) != 2 || !strings.Contains(bodies[1], `"page_token":"t1"`) || strings.Contains(bodies[1], `"c"`) {
			t.Errorf("second request %v", bodies)
		}
	})

	t.Run("retry after 500", func(t *testing.T) {
		var n atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if n.Add(1) <= 2 {
				w.WriteHeader(500)
				return
			}
			fmt.Fprint(w, `{"results":[{}]}`)
		}))
		defer srv.Close()
		c, waits := newTestClient(srv.URL)
		if _, err := c.QueryBatch(ctx, []Query{{"npm", "a", "1"}}); err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(*waits) != "[2s 8s]" {
			t.Errorf("waits %v", *waits)
		}
	})

	t.Run("500 then 200 waits once", func(t *testing.T) {
		var n atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if n.Add(1) == 1 {
				w.WriteHeader(500)
				return
			}
			fmt.Fprint(w, `{"results":[{}]}`)
		}))
		defer srv.Close()
		c, waits := newTestClient(srv.URL)
		if _, err := c.QueryBatch(ctx, []Query{{"npm", "a", "1"}}); err != nil || len(*waits) != 1 {
			t.Fatal(err, *waits)
		}
	})

	t.Run("429 retry-after", func(t *testing.T) {
		var n atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if n.Add(1) == 1 {
				w.Header().Set("Retry-After", "3")
				w.WriteHeader(429)
				return
			}
			fmt.Fprint(w, `{"results":[{}]}`)
		}))
		defer srv.Close()
		c, waits := newTestClient(srv.URL)
		if _, err := c.QueryBatch(ctx, []Query{{"npm", "a", "1"}}); err != nil || fmt.Sprint(*waits) != "[3s]" {
			t.Fatal(err, *waits)
		}
	})

	t.Run("three 500s", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(500)
			io.WriteString(w, "secret body")
		}))
		defer srv.Close()
		c, _ := newTestClient(srv.URL)
		_, err := c.QueryBatch(ctx, []Query{{"npm", "a", "1"}})
		var re *RequestError
		if !errors.As(err, &re) || re.Class != "HTTP 500" || strings.Contains(err.Error(), "secret") {
			t.Fatalf("%v", err)
		}
	})

	t.Run("redirect", func(t *testing.T) {
		var hit atomic.Bool
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit.Store(true) }))
		defer target.Close()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		defer srv.Close()
		c, _ := newTestClient(srv.URL)
		_, err := c.QueryBatch(ctx, []Query{{"npm", "a", "1"}})
		if class(err) != "redirect not followed" || hit.Load() {
			t.Fatalf("%v hit=%v", err, hit.Load())
		}
	})

	t.Run("oversized answer", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			chunk := make([]byte, 1<<20)
			for range 33 {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		}))
		defer srv.Close()
		c, _ := newTestClient(srv.URL)
		_, err := c.QueryBatch(ctx, []Query{{"npm", "a", "1"}})
		if class(err) != "invalid response" {
			t.Fatalf("%v", err)
		}
	})

	t.Run("vuln", func(t *testing.T) {
		var reqs atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqs.Add(1)
			if r.URL.Path != "/v1/vulns/GHSA-35jh-r3h4-6jhm" {
				w.WriteHeader(404)
				io.WriteString(w, `{"code":5,"message":"Vulnerability not found"}`)
				return
			}
			io.WriteString(w, `{"id":"GHSA-35jh-r3h4-6jhm","summary":"s","details":"d","aliases":["CVE-2021-23337"],
"published":"2021-02-15T00:00:00Z","modified":"2024-01-01T00:00:00Z","withdrawn":null,
"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
"affected":[{"package":{"name":"lodash","ecosystem":"npm","purl":"pkg:npm/lodash"},"versions":["1"],
"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]},
{"package":{"name":"x","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}],
"database_specific":{"severity":"HIGH"}}`)
		}))
		defer srv.Close()
		c, _ := newTestClient(srv.URL)
		v, err := c.Vuln(ctx, "GHSA-35jh-r3h4-6jhm")
		if err != nil || v.DatabaseSeverity != "HIGH" || v.Aliases[0] != "CVE-2021-23337" || v.Withdrawn != nil ||
			len(v.Affected) != 1 || v.Affected[0].Ranges[0].Events[1].Fixed != "4.17.21" {
			t.Fatalf("%+v %v", v, err)
		}
		if _, err := c.Vuln(ctx, "GHSA-missing"); !errors.Is(err, ErrNotFound) {
			t.Errorf("404: %v", err)
		}
		before := reqs.Load()
		if _, err := c.Vuln(ctx, "../x"); err == nil || reqs.Load() != before {
			t.Errorf("bad id: %v", err)
		}
	})
}
