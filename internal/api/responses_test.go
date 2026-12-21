package api

import (
	"strings"
	"testing"
)

// The answers to blocked addresses and limited requests through the REST API: a host's own answer (inherit when
// absent), a honeypot answering with a site, the instance setting (a site must exist; by name too), deleting a site
// in use is 409 in_use naming where, and the YAML export names the sites so another instance imports them by name.
func TestBlockResponsesAPI(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	siteID := call(t, f, cookie, "POST", "/api/v1/sites", `{"name":"sorry"}`)["site"].(map[string]any)["id"].(string)
	h := call(t, f, cookie, "POST", "/api/v1/hosts", `{"name":"shop","kind":"proxy","domains":["shop.example.com"],`+
		`"proxy":{"scheme":"http","forward_host":"app","forward_port":80},"network":{"mode":"everyone"},`+
		`"block_response":{"kind":"site","status":451,"site_id":"`+siteID+`"}}`)["host"].(map[string]any)
	if br := h["block_response"].(map[string]any); br["kind"] != "site" || br["status"] != float64(451) || br["site_id"] != siteID {
		t.Fatalf("block_response %v", h)
	}
	if lr := h["limit_response"].(map[string]any); lr["kind"] != "inherit" {
		t.Fatalf("limit_response %v", h)
	}
	call(t, f, cookie, "POST", "/api/v1/hosts", `{"name":"trap","kind":"honeypot","domains":["trap.example.com"],"network":{"mode":"everyone"},`+
		`"honeypot":{"response":"site","site_id":"`+siteID+`"}}`)
	for _, bad := range []string{
		`{"name":"x","kind":"proxy","domains":["x.example.com"],"proxy":{"scheme":"http","forward_host":"app","forward_port":80},"network":{"mode":"everyone"},` +
			`"block_response":{"kind":"site","site_id":"0190ab12-0000-7000-8000-0000000000ff"}}`,
		`{"name":"y","kind":"proxy","domains":["y.example.com"],"proxy":{"scheme":"http","forward_host":"app","forward_port":80},"network":{"mode":"everyone"},` +
			`"limit_response":{"kind":"status","status":403}}`,
	} {
		if rec := f.do("POST", "/api/v1/hosts", bad, csrfHdr, cookie); rec.Code != 422 {
			t.Errorf("%s: %d %s", bad, rec.Code, rec.Body)
		}
	}

	// the instance setting
	if rec := f.do("PUT", "/api/v1/settings/responses", `{"blocked":{"kind":"site","site_name":"nope"},"limited":{"kind":"close"}}`, csrfHdr, cookie); rec.Code != 422 {
		t.Fatalf("unknown site: %d %s", rec.Code, rec.Body)
	}
	set := call(t, f, cookie, "PUT", "/api/v1/settings/responses", `{"blocked":{"kind":"status","status":403,"body":"empty"},"limited":{"kind":"site","site_name":"sorry"}}`)
	if set["mode"] != "own" || set["source"] != "own" || set["limited"].(map[string]any)["site_id"] != siteID ||
		set["in_use"].(map[string]any)["limited"].(map[string]any)["status"] != float64(429) || set["limited_fallback"] != false {
		t.Fatalf("settings %v", set)
	}

	rec := f.do("DELETE", "/api/v1/sites/sorry", "", csrfHdr, cookie)
	if detail, _ := decode(t, rec)["detail"].(string); rec.Code != 409 || !strings.Contains(detail, `host "shop"`) ||
		!strings.Contains(detail, `honeypot "trap"`) || !strings.Contains(detail, "answer to limited requests") {
		t.Fatalf("delete a site in use: %d %s", rec.Code, rec.Body)
	}

	// YAML: sites by name
	text := call(t, f, cookie, "GET", "/api/v1/config/export", "")["yaml"].(string)
	for _, want := range []string{"block_response:", "site: sorry", "site_name: sorry"} {
		if !strings.Contains(text, want) {
			t.Fatalf("export misses %q:\n%s", want, text)
		}
	}
	g := newFixture(t)
	gc := g.sessionCookie(t)
	otherID := call(t, g, gc, "POST", "/api/v1/sites", `{"name":"sorry"}`)["site"].(map[string]any)["id"].(string)
	if code, res := configImport(t, g, gc, text, false); code != 200 {
		t.Fatalf("import: %d %v", code, res)
	}
	got := call(t, g, gc, "GET", "/api/v1/settings/responses", "")
	if got["limited"].(map[string]any)["site_id"] != otherID {
		t.Fatalf("imported settings %v", got)
	}
	for _, x := range call(t, g, gc, "GET", "/api/v1/hosts", "")["hosts"].([]any) {
		h := x.(map[string]any)
		if h["name"] == "shop" && h["block_response"].(map[string]any)["site_id"] != otherID {
			t.Fatalf("imported host %v", h)
		}
		if h["name"] == "trap" && h["honeypot"].(map[string]any)["site_id"] != otherID {
			t.Fatalf("imported honeypot %v", h)
		}
	}
}
