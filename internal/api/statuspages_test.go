package api

import (
	"strings"
	"testing"
)

// A remote entry on an instance outside a fleet (no remote entry store) is refused, and a page holds at most 50
// entries, remote ones included.
func TestStatusPageRemoteEntries(t *testing.T) {
	f := newFixture(t)
	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	do := func(body string, want int) map[string]any {
		t.Helper()
		rec := f.do("POST", "/api/v1/status-pages", body, csrf, cookie)
		if rec.Code != want {
			t.Fatalf("create: %d %s", rec.Code, rec.Body)
		}
		return decode(t, rec)
	}
	remote := `{"name":"p","title":"Status","monitors":[{"instance_name":"berlin","monitor_name":"Shop"}]}`
	if m := do(remote, 422); m["code"] != "invalid_input" || !strings.Contains(m["detail"].(string), "monitors[0].instance") ||
		!strings.Contains(m["detail"].(string), "This instance is not part of a fleet.") {
		t.Fatalf("remote entry outside a fleet: %v", m)
	}
	entries := make([]string, 51)
	for i := range entries {
		entries[i] = `{"instance_name":"berlin","monitor_name":"m` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `"}`
	}
	if m := do(`{"name":"p","title":"Status","monitors":[`+strings.Join(entries, ",")+`]}`, 422); m["code"] != "validation_failed" {
		t.Fatalf("51 entries: %v", m)
	}
}
