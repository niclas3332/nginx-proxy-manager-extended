package crowdsec

import (
	"net/http/httptest"
	"testing"
)

// The redirect after a solved captcha goes only to a path of the same host.
func TestCaptchaTarget(t *testing.T) {
	for uri, want := range map[string]string{
		"/shop?a=1":              "/shop?a=1",
		"":                       "/",
		"//evil.example.com/x":   "/",
		"/\\evil.example.com":    "/",
		"https://evil.example/x": "/",
		"/a\r\nSet-Cookie: x=1":  "/",
		"/\t/evil.example.com":   "/",
	} {
		r := httptest.NewRequest("GET", "/.npme-captcha", nil)
		r.Header.Set("X-NPME-URI", uri)
		if got := target(r); got != want {
			t.Errorf("target(%q) = %q, want %q", uri, got, want)
		}
	}
}
