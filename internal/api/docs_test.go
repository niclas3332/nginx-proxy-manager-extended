package api

import (
	"strings"
	"testing"
)

func TestDocsPage(t *testing.T) {
	f := newFixture(t)
	rec := f.do("GET", "/api/docs", "", nil, "")
	if rec.Code != 200 {
		t.Fatalf("docs: %d", rec.Code)
	}
	want := "default-src 'none'; base-uri 'none'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; " +
		"img-src data:; script-src 'self' https://unpkg.com/swagger-ui-dist@5.34.0/swagger-ui-bundle.js; " +
		"style-src https://unpkg.com/swagger-ui-dist@5.34.0/swagger-ui.css"
	if got := rec.Header().Get("Content-Security-Policy"); got != want {
		t.Errorf("CSP %q", got)
	}
	for _, s := range []string{"/api/docs/init.js",
		"sha384-9Td7MKiIr2S83E1kZyyVi8KdJw/S8CpAvu0llLyMeg0xq/hDGiZJfVn0fV4llCmK",
		"sha384-4c3vsE5f+trhFyHrFrLM1fFGUn531NIaC7dcqEWIJdoRQJ5CkJbSuSCwXLpaS1KF"} {
		if !strings.Contains(rec.Body.String(), s) {
			t.Errorf("page lacks %q", s)
		}
	}

	rec = f.do("GET", "/api/docs/init.js", "", nil, "")
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "application/javascript") {
		t.Fatalf("init.js: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	for _, s := range []string{"X-NPME-Request", "requestInterceptor"} {
		if !strings.Contains(rec.Body.String(), s) {
			t.Errorf("init.js lacks %q", s)
		}
	}
}
