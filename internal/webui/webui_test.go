package webui

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

func TestSPAHandler(t *testing.T) {
	h := New(fstest.MapFS{
		"index.html": {Data: []byte(`<!doctype html><html><head><meta property="csp-nonce" nonce="__NPME_CSP_NONCE__">` +
			`<script nonce="__NPME_CSP_NONCE__" src="/assets/app-1.js"></script></head><body></body></html>`)},
		"assets/app-1.js": {Data: []byte("console.log(1)")},
		"favicon.svg":     {Data: []byte("<svg></svg>")},
		".gitkeep":        {Data: []byte{}},
	})
	do := func(method, target string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s %s: X-Content-Type-Options %q", method, target, got)
		}
		return rec
	}

	bodyNonce := regexp.MustCompile(`<meta property="csp-nonce" nonce="([^"]+)">`)
	cspNonce := regexp.MustCompile(`script-src 'self' 'nonce-([^']+)'`)
	page := func() string {
		rec := do("GET", "/hosts/abc?x=1")
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Fatalf("SPA path: %d %q", rec.Code, rec.Header().Get("Content-Type"))
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
			t.Errorf("SPA path Cache-Control %q", cc)
		}
		body, csp := rec.Body.String(), rec.Header().Get("Content-Security-Policy")
		if strings.Contains(body, NoncePlaceholder) {
			t.Errorf("placeholder left in body: %s", body)
		}
		if !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("CSP %q", csp)
		}
		b, c := bodyNonce.FindStringSubmatch(body), cspNonce.FindStringSubmatch(csp)
		if b == nil || c == nil || b[1] != c[1] {
			t.Fatalf("body nonce %v, CSP nonce %v", b, c)
		}
		return b[1]
	}
	if page() == page() {
		t.Error("two responses share a nonce")
	}

	rec := do("GET", "/assets/app-1.js")
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Errorf("asset: %d %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	for _, target := range []string{"/assets/missing.js", "/assets", "/assets/", "/.gitkeep", "/x/.env"} {
		if rec := do("GET", target); rec.Code != 404 {
			t.Errorf("%s: %d", target, rec.Code)
		}
	}
	rec = do("GET", "/favicon.svg")
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-cache" || rec.Body.String() != "<svg></svg>" {
		t.Errorf("favicon: %d %q %q", rec.Code, rec.Header().Get("Cache-Control"), rec.Body)
	}
	if rec := do("POST", "/"); rec.Code != 405 {
		t.Errorf("POST: %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	New(fstest.MapFS{}).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "UI not built") {
		t.Errorf("without build: %d %q", rec.Code, rec.Body)
	}
}
