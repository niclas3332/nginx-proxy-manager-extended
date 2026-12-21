package api

import "testing"

// A honeypot host through the REST API: honeypot{response, ban} with defaults, privacy stored full whatever is sent,
// a wildcard domain or a snippet is 422 invalid_input, and an update without honeypot gets the defaults again.
func TestHoneypotHostAPI(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	csrf := map[string]string{"X-NPME-Request": "1"}
	body := func(extra string) string {
		return `{"name":"trap","kind":"honeypot","domains":["trap.example.com"],"network":{"mode":"everyone"},"privacy":"off"` + extra + `}`
	}
	rec := f.do("POST", "/api/v1/hosts", body(`,"honeypot":{"ban":"forever"}`), csrf, cookie)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	h := decode(t, rec)["host"].(map[string]any)
	hp := h["honeypot"].(map[string]any)
	if h["privacy"] != "full" || hp["response"] != "close" || hp["ban"] != "forever" {
		t.Fatalf("created %s", rec.Body)
	}
	id := h["id"].(string)
	rec = f.do("PUT", "/api/v1/hosts/"+id, body(""), csrf, cookie)
	if rec.Code != 200 {
		t.Fatalf("update: %d %s", rec.Code, rec.Body)
	}
	if hp := decode(t, rec)["host"].(map[string]any)["honeypot"].(map[string]any); hp["response"] != "close" || hp["ban"] != "scanner" {
		t.Fatalf("update without honeypot %s", rec.Body)
	}
	for _, bad := range []string{
		`{"name":"w","kind":"honeypot","domains":["*.w.example.com"],"network":{"mode":"everyone"}}`,
		`{"name":"s","kind":"honeypot","domains":["s.example.com"],"network":{"mode":"everyone"},"snippet":"return 200;"}`,
		`{"name":"p","kind":"proxy","domains":["p.example.com"],"proxy":{"scheme":"http","forward_host":"app","forward_port":80},"network":{"mode":"everyone"},"honeypot":{}}`,
	} {
		if rec := f.do("POST", "/api/v1/hosts", bad, csrf, cookie); rec.Code != 422 || decode(t, rec)["code"] != "invalid_input" {
			t.Errorf("%s: %d %s", bad, rec.Code, rec.Body)
		}
	}
}
