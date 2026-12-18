package api

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

func TestCrowdSecEndpoints(t *testing.T) {
	f := newFixture(t)
	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	var bodies []string
	do := func(method, path, body string, want int) map[string]any {
		t.Helper()
		rec := f.do(method, path, body, csrf, cookie)
		bodies = append(bodies, rec.Body.String())
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
		return decode(t, rec)
	}
	const key = "fake-bouncer-key-for-tests-0001"
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != key {
			w.WriteHeader(403)
			return
		}
		io.WriteString(w, "null")
	}))
	defer lapi.Close()
	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close()
	put := func(url, extra string) string {
		return fmt.Sprintf(`{"enabled":true,"lapi_url":%q,"key":%q%s}`, url, key, extra)
	}

	logs := tokenWith(t, f, authz.Grant{Scope: authz.ScopeLogsRead, Kind: authz.KindAll, ID: "*"})
	if rec := f.do("PUT", "/api/v1/settings/crowdsec", put(lapi.URL, ""), logs, ""); rec.Code != 403 {
		t.Fatalf("PUT without settings:write: %d %s", rec.Code, rec.Body)
	}
	if m := do("PUT", "/api/v1/settings/crowdsec", put("ftp://x", ""), 422); m["code"] != "invalid_input" ||
		!strings.Contains(fmt.Sprint(m["detail"]), "lapi_url") {
		t.Fatalf("ftp URL %v", m)
	}
	if m := do("PUT", "/api/v1/settings/crowdsec", put(downURL, ""), 422); m["code"] != "crowdsec_unreachable" ||
		!strings.Contains(fmt.Sprint(m["detail"]), "connection failed") {
		t.Fatalf("unreachable %v", m)
	}
	if m := do("PUT", "/api/v1/settings/crowdsec?dry_run=true", put(lapi.URL, `,"origins":["capi"]`), 200); m["dry_run"] != true ||
		m["key_set"] != true || fmt.Sprint(m["origins"]) != "[CAPI]" {
		t.Fatalf("dry run %v", m)
	}
	if m := do("GET", "/api/v1/settings/crowdsec", "", 200); m["enabled"] != false || m["key_set"] != false {
		t.Fatalf("stored after dry run %v", m)
	}
	if m := do("POST", "/api/v1/crowdsec/sync", "", 409); m["code"] != "crowdsec_disabled" {
		t.Fatalf("sync while off %v", m)
	}
	if m := do("PUT", "/api/v1/settings/crowdsec", put(lapi.URL, ""), 200); m["enabled"] != true || m["key_set"] != true {
		t.Fatalf("save %v", m)
	}
	do("GET", "/api/v1/settings/crowdsec", "", 200)
	do("GET", "/api/v1/crowdsec/status", "", 200)
	bodies = append(bodies, f.do("GET", "/api/v1/audit?limit=50", "", nil, cookie).Body.String(), f.logs.String())
	for _, b := range bodies {
		if strings.Contains(b, key) {
			t.Fatalf("the bouncer key leaked: %s", b)
		}
	}
}
