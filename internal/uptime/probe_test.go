package uptime

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// quietTLSServer starts a TLS test server that does not log the handshake errors the untrusted checks cause.
func quietTLSServer(h http.Handler, cfg *tls.Config) *httptest.Server {
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = cfg
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	return srv
}

func checkWithin(t *testing.T, p *Prober, m Monitor, timeout, limit time.Duration) Outcome {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	out := p.Check(ctx, m)
	if d := time.Since(start); d > limit {
		t.Fatalf("check took %v, want at most %v", d, limit)
	}
	return out
}

func TestProbeHTTP(t *testing.T) {
	var host atomic.Value
	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		host.Store(r.Host)
		_, _ = w.Write([]byte("hello world"))
	})
	mux.HandleFunc("/503", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
	mux.HandleFunc("/500", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte("internal-secret-page"))
	})
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/hello", 301) })
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/loop", 302) })
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		chunk := []byte(strings.Repeat("a", 64<<10))
		for range 160 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/sleep", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
		}
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) { time.Sleep(20 * time.Millisecond) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	tlsSrv := quietTLSServer(mux, nil)
	defer tlsSrv.Close()

	mon := func(base, path string, mod func(*HTTPConfig)) Monitor {
		m := DefaultMonitor(TypeHTTP)
		m.HTTP.URL = base + path
		if mod != nil {
			mod(m.HTTP)
		}
		return m
	}
	p := &Prober{Version: "test"}
	tests := []struct {
		name    string
		m       Monitor
		timeout time.Duration
		limit   time.Duration
		ok      bool
		err     string // exact; "slow: " = prefix
		code    int
	}{
		{"keyword present", mon(srv.URL, "/hello", func(c *HTTPConfig) { c.Keyword, c.KeywordMode = "world", "present" }), 5 * time.Second, 5 * time.Second, true, "", 200},
		{"keyword absent", mon(srv.URL, "/hello", func(c *HTTPConfig) { c.Keyword, c.KeywordMode = "world", "absent" }), 5 * time.Second, 5 * time.Second, false, "keyword found", 200},
		{"503", mon(srv.URL, "/503", nil), 5 * time.Second, 5 * time.Second, false, "HTTP 503", 503},
		{"no follow 301", mon(srv.URL, "/moved", func(c *HTTPConfig) { c.ExpectedStatus, c.FollowRedirects = "200-299", false }), 5 * time.Second, 5 * time.Second, false, "HTTP 301", 301},
		{"redirect loop", mon(srv.URL, "/loop", nil), 5 * time.Second, 5 * time.Second, false, "too many redirects", 0},
		{"big body", mon(srv.URL, "/big", func(c *HTTPConfig) { c.Keyword, c.KeywordMode = "needle", "present" }), 5 * time.Second, 2 * time.Second, false, "keyword not found", 200},
		{"timeout", mon(srv.URL, "/sleep", nil), 300 * time.Millisecond, time.Second, false, "timeout", 0},
		{"tls verify on", mon(tlsSrv.URL, "/hello", nil), 5 * time.Second, 5 * time.Second, false, "certificate not trusted", 0},
		{"tls verify off", mon(tlsSrv.URL, "/hello", func(c *HTTPConfig) { c.VerifyTLS = false }), 5 * time.Second, 5 * time.Second, true, "", 200},
		{"slow", mon(srv.URL, "/slow", func(c *HTTPConfig) { c.MaxResponseMS = 1 }), 5 * time.Second, 5 * time.Second, false, "slow: ", 200},
		{"500 body", mon(srv.URL, "/500", nil), 5 * time.Second, 5 * time.Second, false, "HTTP 500", 500},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := checkWithin(t, p, tc.m, tc.timeout, tc.limit)
			if out.OK != tc.ok || out.Unknown {
				t.Fatalf("ok = %v unknown = %v (error %q), want ok %v", out.OK, out.Unknown, out.Error, tc.ok)
			}
			if tc.err == "slow: " {
				if !strings.HasPrefix(out.Error, "slow: ") {
					t.Fatalf("error = %q, want slow: …", out.Error)
				}
			} else if out.Error != tc.err {
				t.Fatalf("error = %q, want %q", out.Error, tc.err)
			}
			if out.StatusCode != tc.code {
				t.Fatalf("status = %d, want %d", out.StatusCode, tc.code)
			}
			if tc.ok && out.MS < 0 {
				t.Fatalf("ms = %d", out.MS)
			}
			for _, leak := range []string{"127.0.0.1", srv.URL, tlsSrv.URL} {
				if strings.Contains(out.Error, leak) {
					t.Fatalf("error %q contains %q", out.Error, leak)
				}
			}
		})
	}

	t.Run("cert not after", func(t *testing.T) {
		out := checkWithin(t, p, mon(tlsSrv.URL, "/hello", func(c *HTTPConfig) { c.VerifyTLS = false }), 5*time.Second, 5*time.Second)
		if want := tlsSrv.Certificate().NotAfter; !out.CertNotAfter.Equal(want) {
			t.Fatalf("CertNotAfter = %v, want %v", out.CertNotAfter, want)
		}
	})
	t.Run("host header", func(t *testing.T) {
		out := checkWithin(t, p, mon(srv.URL, "/hello", func(c *HTTPConfig) { c.HostHeader = "shop.example.test" }), 5*time.Second, 5*time.Second)
		if !out.OK || host.Load() != "shop.example.test" {
			t.Fatalf("ok = %v, host = %v", out.OK, host.Load())
		}
	})
}

func hostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return h, n
}

func TestProbeTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h, port := hostPort(t, ln.Addr().String())
	m := DefaultMonitor(TypeTCP)
	m.TCP.Host, m.TCP.Port = h, port
	p := &Prober{}
	if out := checkWithin(t, p, m, 5*time.Second, 5*time.Second); !out.OK || out.MS < 0 {
		t.Fatalf("open port: %+v", out)
	}
	_ = ln.Close()
	if out := checkWithin(t, p, m, 5*time.Second, 5*time.Second); out.OK || out.Error != "connection refused" {
		t.Fatalf("closed port: %+v", out)
	}
}

func TestProbeCert(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := time.Now().Add(5*24*time.Hour + time.Hour).Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.test"},
		DNSNames:     []string{"example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := quietTLSServer(http.NotFoundHandler(), &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	defer srv.Close()
	h, port := hostPort(t, srv.Listener.Addr().String())

	mon := func(days int, verify bool) Monitor {
		m := DefaultMonitor(TypeCert)
		m.Cert.Host, m.Cert.Port, m.Cert.ServerName, m.Cert.Days, m.Cert.Verify = h, port, "example.test", days, verify
		return m
	}
	p := &Prober{}
	if out := checkWithin(t, p, mon(14, false), 5*time.Second, 5*time.Second); out.OK || out.Error != "certificate expires in 5 days" {
		t.Fatalf("days 14: %+v", out)
	}
	if out := checkWithin(t, p, mon(3, false), 5*time.Second, 5*time.Second); !out.OK || !out.CertNotAfter.Equal(notAfter) {
		t.Fatalf("days 3: %+v", out)
	}
	if out := checkWithin(t, p, mon(3, true), 5*time.Second, 5*time.Second); out.OK || out.Error != "certificate not trusted" {
		t.Fatalf("verify on: %+v", out)
	}
}
