package wizard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// transportTo returns a transport that sends every request to addr, whatever the URL host is.
func transportTo(addr string) *http.Transport {
	return &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}}
}

func TestCheckDomain(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	lookup := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
	}
	probeGone := func(t *testing.T) {
		t.Helper()
		entries, err := os.ReadDir(filepath.Join(root, challengeDir))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("probe file left: %v", entries)
		}
	}
	files := httptest.NewServer(http.FileServer(http.Dir(root)))
	defer files.Close()
	hello := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("hello")) }))
	defer hello.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/x" {
			_, _ = w.Write([]byte("followed"))
			return
		}
		http.Redirect(w, r, "/x", http.StatusFound)
	}))
	defer redirect.Close()
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		chunk := []byte(strings.Repeat("a", 64<<10))
		for range 32 { // 2 MiB
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer big.Close()
	closed := httptest.NewServer(http.NotFoundHandler())
	closedAddr := closed.Listener.Addr().String()
	closed.Close()

	for _, tc := range []struct {
		name   string
		c      Checker
		result string
	}{
		{"lookup error", Checker{Nginx: true, Lookup: func(context.Context, string) ([]netip.Addr, error) {
			return nil, errors.New("no such host")
		}}, ResultDNSNotFound},
		{"own file", Checker{Nginx: true, Lookup: lookup, Transport: transportTo(files.Listener.Addr().String())}, ResultOK},
		{"hello", Checker{Nginx: true, Lookup: lookup, Transport: transportTo(hello.Listener.Addr().String())}, ResultOtherServer},
		{"redirect", Checker{Nginx: true, Lookup: lookup, Transport: transportTo(redirect.Listener.Addr().String())}, ResultOtherServer},
		{"2 MiB", Checker{Nginx: true, Lookup: lookup, Transport: transportTo(big.Listener.Addr().String())}, ResultOtherServer},
		{"closed", Checker{Nginx: true, Lookup: lookup, Transport: transportTo(closedAddr)}, ResultNotReachable},
		{"nginx off", Checker{Lookup: lookup, Transport: transportTo(files.Listener.Addr().String())}, ResultNginxOff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.c.ACMERoot = root
			res, err := tc.c.CheckDomain(ctx, "npme.example.test")
			if err != nil {
				t.Fatal(err)
			}
			if res.Result != tc.result {
				t.Fatalf("result %q (%s), want %q", res.Result, res.Detail, tc.result)
			}
			if tc.result == ResultOK && (len(res.Addresses) != 1 || res.Addresses[0] != "192.0.2.10") {
				t.Fatalf("addresses %v", res.Addresses)
			}
			if tc.name == "redirect" && !strings.Contains(res.Detail, "302") {
				t.Fatalf("detail %q", res.Detail)
			}
			probeGone(t)
		})
	}
}

func TestCheckHTTPS(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "npme test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	notAfter := time.Now().Add(30 * time.Minute).Truncate(time.Second)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"npme.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	var unavailable atomic.Bool
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if unavailable.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	srv.StartTLS()
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	c := &Checker{HTTPSAddr: srv.Listener.Addr().String(), RootCAs: pool, Nginx: true}
	ctx := context.Background()

	res, err := c.CheckHTTPS(ctx, "npme.example.test")
	if err != nil || !res.OK || !res.NotAfter.Equal(notAfter) {
		t.Fatalf("valid: %+v %v", res, err)
	}
	if res, err := c.CheckHTTPS(ctx, "other.example.test"); err != nil || res.OK {
		t.Fatalf("other domain: %+v %v", res, err)
	}
	if res, err := (&Checker{}).CheckHTTPS(ctx, "npme.example.test"); err != nil || res.OK || !strings.Contains(res.Detail, "NPME_NGINX=off") {
		t.Fatalf("nginx off: %+v %v", res, err)
	}
	unavailable.Store(true)
	if res, err := c.CheckHTTPS(ctx, "npme.example.test"); err != nil || res.OK || !strings.Contains(res.Detail, "certificate") {
		t.Fatalf("503: %+v %v", res, err)
	}
}
