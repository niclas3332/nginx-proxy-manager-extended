package api

import "testing"

// TestRejectNUL: NUL bytes and invalid UTF-8 in paths, query values and JSON bodies are refused before any handler
// (Postgres answers 500 to them); upload bodies stay byte-exact; "." and ".." path segments are 404.
func TestRejectNUL(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	hdr := map[string]string{"X-NPME-Request": "1"}
	for _, tc := range []struct {
		method, path, body string
		status             int
		code               string
	}{
		{"GET", "/api/v1/hosts/%00", "", 422, "invalid_input"},
		{"GET", "/api/v1/audit?action=a%00", "", 422, "invalid_input"},
		{"GET", "/api/v1/audit?action=a%ff", "", 422, "invalid_input"},
		{"POST", "/api/v1/notifications/rules", `{"name":"r","channel_ids":["\u0000"]}`, 422, "invalid_input"},
		{"GET", "/api/v1/hosts/.", "", 404, "not_found"},
		{"GET", "/api/v1/hosts/..", "", 404, "not_found"},
	} {
		rec := f.do(tc.method, tc.path, tc.body, hdr, cookie)
		if rec.Code != tc.status {
			t.Errorf("%s %s: status %d: %s", tc.method, tc.path, rec.Code, rec.Body)
			continue
		}
		if c := decode(t, rec)["code"]; c != tc.code {
			t.Errorf("%s %s: code %v", tc.method, tc.path, c)
		}
	}
	// An escaped backslash before "u0000" is ordinary text.
	rec := f.do("POST", "/api/v1/notifications/rules", `{"name":"\\u0000"}`, hdr, cookie)
	if rec.Code == 422 && decode(t, rec)["code"] == "invalid_input" {
		t.Errorf("escaped backslash refused: %s", rec.Body)
	}
	// Upload bodies are binary: the middleware must not look at them.
	rec = f.do("POST", "/api/v1/sites/s1/versions", `{"x":"\u0000"}`, hdr, cookie)
	if rec.Code == 422 && decode(t, rec)["code"] == "invalid_input" {
		t.Errorf("upload body refused: %s", rec.Body)
	}
}
