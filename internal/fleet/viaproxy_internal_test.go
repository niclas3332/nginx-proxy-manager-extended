package fleet

import (
	"net/http"
	"net/url"
	"testing"
)

// TestViaProxy: a dial through a proxy never records its peer as an automatic fleet address (review fix).
func TestViaProxy(t *testing.T) {
	proxy, _ := url.Parse("http://proxy.example.com:3128")
	viaEnv := &http.Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return proxy, nil }}}
	noProxy := &http.Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return nil, nil }}}
	direct := &http.Client{Transport: &http.Transport{}}
	other := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, nil })}
	const u = "https://b.example.net:8443/api/fleet/connect"
	for name, c := range map[string]struct {
		client *http.Client
		want   bool
	}{"proxy": {viaEnv, true}, "proxy func without proxy": {noProxy, false}, "no proxy func": {direct, false}, "unknown transport": {other, true}} {
		if got := viaProxy(c.client, u); got != c.want {
			t.Errorf("%s: viaProxy = %v, want %v", name, got, c.want)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
