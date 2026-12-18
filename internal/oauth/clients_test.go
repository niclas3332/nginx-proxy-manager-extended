package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store/storetest"
)

// fakeClock is the test clock; tests run sequentially.
type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time      { return c.t }
func (c *fakeClock) Add(d time.Duration) { c.t = c.t.Add(d) }
func newClock() *fakeClock               { return &fakeClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)} }
func testService(s *store.Store, c *fakeClock, cimd *http.Client) *Service {
	return New(Options{Store: s, Tokens: authz.NewTokens(s, c.Now), Now: c.Now, CIMDClient: cimd, Version: "test"})
}

// cimdServer serves client metadata documents; hits counts requests of /client.json.
func cimdServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	var srv *httptest.Server
	doc := func(id string, extra string) string {
		return `{"client_id":"` + id + `","client_name":"Test\u0007 Client","redirect_uris":["http://127.0.0.1:5000/cb"]` + extra + `}`
	}
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/client.json":
			hits.Add(1)
			w.Header().Set("Cache-Control", "max-age=60")
			_, _ = w.Write([]byte(doc(srv.URL+r.URL.Path, "")))
		case "/mismatch.json":
			_, _ = w.Write([]byte(doc(srv.URL+"/other.json", "")))
		case "/pkjwt.json":
			_, _ = w.Write([]byte(doc(srv.URL+r.URL.Path, `,"token_endpoint_auth_method":"private_key_jwt"`)))
		case "/big.json":
			_, _ = w.Write([]byte(doc(srv.URL+r.URL.Path, `,"x":"`+strings.Repeat("a", 100<<10)+`"`)))
		case "/redirect.json":
			http.Redirect(w, r, "/client.json", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// testCIMDClient is SafeClient with the TLS roots of srv and its address let through the dial check.
func testCIMDClient(t *testing.T, srv *httptest.Server) *http.Client {
	t.Helper()
	ap := netip.MustParseAddrPort(srv.Listener.Addr().String())
	return safeClient("test", srv.Client().Transport.(*http.Transport).TLSClientConfig, ap)
}

func TestClients(t *testing.T) {
	storetest.ForEachDialect(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		clock := newClock()
		srv, hits := cimdServer(t)
		svc := testService(s, clock, testCIMDClient(t, srv))

		// DCR.
		raw, oerr := svc.Register(ctx, []byte(`{"redirect_uris":["https://app.example.com/cb","http://127.0.0.1:5000/cb"],"client_name":"Example","token_endpoint_auth_method":"client_secret_basic"}`), "192.0.2.1")
		if oerr != nil {
			t.Fatalf("register: %+v", oerr)
		}
		var reg struct {
			ClientID   string `json:"client_id"`
			AuthMethod string `json:"token_endpoint_auth_method"`
		}
		if err := json.Unmarshal(raw, &reg); err != nil || reg.ClientID == "" || reg.AuthMethod != "none" {
			t.Fatalf("register answer %s %v", raw, err)
		}
		for _, uri := range []string{"javascript:alert(1)", "http://example.com/cb", "https://example.com/cb#x"} {
			_, oerr := svc.Register(ctx, []byte(`{"redirect_uris":["`+uri+`"]}`), "192.0.2.2")
			if oerr == nil || oerr.Code != "invalid_redirect_uri" {
				t.Fatalf("redirect %s: %+v", uri, oerr)
			}
		}
		if _, oerr := svc.Register(ctx, []byte(`{"redirect_uris":["https://app.example.com/cb"],"grant_types":["client_credentials"]}`), "192.0.2.3"); oerr == nil || oerr.Code != "invalid_client_metadata" {
			t.Fatalf("grant types: %+v", oerr)
		}
		body := []byte(`{"redirect_uris":["https://app.example.com/cb"]}`)
		for i := 0; i < 9; i++ {
			if _, oerr := svc.Register(ctx, body, "192.0.2.1"); oerr != nil {
				t.Fatalf("registration %d: %+v", i+2, oerr)
			}
		}
		if _, oerr := svc.Register(ctx, body, "192.0.2.1"); oerr == nil || oerr.Status != http.StatusTooManyRequests || oerr.Code != "temporarily_unavailable" {
			t.Fatalf("11th registration: %+v", oerr)
		}
		if _, err := svc.SetSettings(ctx, Settings{Enabled: true, ClientMetadataDocuments: true}); err != nil {
			t.Fatal(err)
		}
		if c, oerr := svc.ResolveClient(ctx, reg.ClientID); oerr != nil || c.Kind != "dcr" || c.Name != "Example" || len(c.RedirectURIs) != 2 {
			t.Fatalf("resolve dcr with DCR off: %+v %+v", c, oerr)
		}
		if _, oerr := svc.Register(ctx, body, "192.0.2.9"); oerr == nil || oerr.Status != http.StatusNotFound {
			t.Fatalf("register with DCR off: %+v", oerr)
		}

		// CIMD.
		id := srv.URL + "/client.json"
		for i := 0; i < 2; i++ {
			c, oerr := svc.ResolveClient(ctx, id)
			if oerr != nil || c.Kind != "cimd" || !c.Verified || c.Name != "Test Client" || c.ID != id {
				t.Fatalf("resolve cimd: %+v %+v", c, oerr)
			}
		}
		if hits.Load() != 1 {
			t.Fatalf("document fetched %d times, want 1", hits.Load())
		}
		for _, p := range []string{"/mismatch.json", "/pkjwt.json", "/big.json", "/redirect.json"} {
			if _, oerr := svc.ResolveClient(ctx, srv.URL+p); oerr == nil || oerr.Code != "invalid_client" {
				t.Fatalf("cimd %s: %+v", p, oerr)
			}
		}
	})

	t.Run("safe client", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		var accepted atomic.Int32
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				accepted.Add(1)
				_ = c.Close()
			}
		}()
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		c := SafeClient("test")
		for _, host := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "[::ffff:127.0.0.1]", "[fc00::1]"} {
			resp, err := c.Get("https://" + host + ":" + port + "/client.json")
			if err == nil {
				_ = resp.Body.Close()
			}
			if !errors.Is(err, errBlockedAddress) {
				t.Fatalf("%s: %v", host, err)
			}
		}
		time.Sleep(50 * time.Millisecond)
		if accepted.Load() != 0 {
			t.Fatalf("listener accepted %d connections", accepted.Load())
		}
	})

	t.Run("blocked address forms", func(t *testing.T) {
		for _, a := range []string{"::7f00:1", "::ffff:0:7f00:1", "64:ff9b::a00:1", "64:ff9b:1::a00:1", "64:ff9b:1:ab::1",
			"2002:a00:1::1", "198.18.0.1", "192.0.0.8", "240.0.0.1"} {
			if publicAddr(netip.MustParseAddr(a)) {
				t.Errorf("%s allowed", a)
			}
		}
		if !publicAddr(netip.MustParseAddr("2002:c633:6401::1")) || !publicAddr(netip.MustParseAddr("198.51.100.1")) {
			t.Error("public address refused")
		}
	})

	t.Run("full limiter table", func(t *testing.T) {
		w := newWindow(1, time.Hour)
		now := time.Now()
		for i := 0; i < maxWindowKeys+100; i++ {
			w.add(fmt.Sprintf("2001:db8:0:%x::1", i), now)
		}
		if _, full := w.full("192.0.2.77", now); full {
			t.Fatal("a fresh address is limited because the table is full")
		}
		if _, ok := w.take("192.0.2.77", now); !ok || len(w.hits) > maxWindowKeys {
			t.Fatalf("take of a fresh address: %v, %d keys", ok, len(w.hits))
		}
		if _, full := w.full("192.0.2.77", now); !full {
			t.Fatal("limit of the fresh address not counted")
		}
	})

	t.Run("redirect match", func(t *testing.T) {
		if !RedirectMatches([]string{"http://127.0.0.1:5000/cb"}, "http://127.0.0.1:61000/cb") {
			t.Error("loopback port must be free")
		}
		if RedirectMatches([]string{"https://example.com/cb"}, "https://example.com/cb/") {
			t.Error("https must match exactly")
		}
	})
}
