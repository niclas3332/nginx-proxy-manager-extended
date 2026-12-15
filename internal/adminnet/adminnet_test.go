package adminnet

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestAllowlistDefault(t *testing.T) {
	a, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"192.168.178.20", "10.1.2.3", "::1", "::ffff:192.168.1.1"} {
		if !a.Allowed(netip.MustParseAddr(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "2001:4860::1"} {
		if a.Allowed(netip.MustParseAddr(s)) {
			t.Errorf("%s should be denied", s)
		}
	}
}

func TestCustomListKeepsLoopback(t *testing.T) {
	a, err := Parse([]string{"100.64.0.0/10"})
	if err != nil {
		t.Fatal(err)
	}
	if !a.Allowed(netip.MustParseAddr("127.0.0.1")) {
		t.Error("127.0.0.1 should be allowed with a custom list")
	}
}

func TestMiddlewareIgnoresForwardedFor(t *testing.T) {
	a, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	nextCalled, denyCalled := false, false
	h := a.Middleware(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalled = true }),
		func(w http.ResponseWriter, r *http.Request) { denyCalled = true },
	)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "8.8.8.8:1234"
	req.Header.Set("X-Forwarded-For", "192.168.1.1")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if !denyCalled || nextCalled {
		t.Errorf("denyCalled=%v nextCalled=%v, want deny only", denyCalled, nextCalled)
	}
}

func TestParseInvalidCIDR(t *testing.T) {
	_, err := Parse([]string{"10.0.0.0/8", "not-a-cidr"})
	if err == nil || !strings.Contains(err.Error(), "not-a-cidr") {
		t.Errorf("err = %v, want error naming not-a-cidr", err)
	}
}

func TestAllowedZonedLinkLocal(t *testing.T) {
	a, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Allowed(netip.MustParseAddr("fe80::1%eth0")) {
		t.Error("zoned fe80::1 should be allowed")
	}
	nextCalled := false
	h := a.Middleware(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalled = true }),
		func(w http.ResponseWriter, r *http.Request) {},
	)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "[fe80::1%eth0]:1"
	h.ServeHTTP(httptest.NewRecorder(), req)
	if !nextCalled {
		t.Error("zoned link-local client was denied by middleware")
	}
}
