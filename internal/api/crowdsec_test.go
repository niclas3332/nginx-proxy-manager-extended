package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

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

// TestCrowdSecRemove: delete-crowdsec-decision and unblock-ip delete decisions at the LAPI with the machine login.
func TestCrowdSecRemove(t *testing.T) {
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
	const key, password = "fake-bouncer-key-for-tests-0002", "fake-machine-password-0002"
	var (
		mu      sync.Mutex
		deletes []string // DELETE requests the LAPI got: path?query
	)
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/watchers/login":
			fmt.Fprintf(w, `{"code":200,"token":"jwt-1","expire":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		case r.Method == "DELETE":
			if r.Header.Get("Authorization") != "Bearer jwt-1" {
				w.WriteHeader(401)
				return
			}
			deletes = append(deletes, r.URL.Path+"?"+r.URL.RawQuery)
			if r.URL.Path == "/v1/decisions/99" {
				w.WriteHeader(500)
				io.WriteString(w, `{"message":"decision with id '99' doesn't exist: unable to delete"}`)
				return
			}
			io.WriteString(w, `{"nbDeleted":"1"}`)
		case r.Header.Get("X-Api-Key") != key:
			w.WriteHeader(403)
		case r.URL.Path == "/v1/decisions/stream" && r.URL.Query().Get("startup") == "true":
			io.WriteString(w, `{"new":[`+
				`{"id":7,"origin":"cscli","scenario":"manual","scope":"Ip","type":"ban","value":"203.0.113.7","duration":"4h"},`+
				`{"id":8,"origin":"crowdsec","scenario":"npme/scanner","scope":"Ip","type":"ban","value":"203.0.113.8","duration":"4h"},`+
				`{"id":99,"origin":"CAPI","scenario":"x","scope":"Ip","type":"ban","value":"203.0.113.99","duration":"4h"}],"deleted":null}`)
		case r.URL.Path == "/v1/decisions/stream":
			io.WriteString(w, `{}`)
		default:
			io.WriteString(w, "null")
		}
	}))
	defer lapi.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go f.deps.CrowdSec.Run(ctx)
	listed := func() []string {
		m := do("GET", "/api/v1/crowdsec/decisions", "", 200)
		var ids []string
		for _, x := range m["decisions"].([]any) {
			ids = append(ids, fmt.Sprint(x.(map[string]any)["id"]))
		}
		return ids
	}

	do("PUT", "/api/v1/settings/crowdsec", fmt.Sprintf(`{"enabled":true,"lapi_url":%q,"key":%q}`, lapi.URL, key), 200)
	for i := 0; len(listed()) != 3; i++ {
		if i == 100 {
			t.Fatal("the first sync did not list the decisions")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if m := do("DELETE", "/api/v1/crowdsec/decisions/7", "", 409); m["code"] != "crowdsec_machine_required" {
		t.Fatalf("without machine %v", m)
	}
	block := func(ip string) string {
		return fmt.Sprint(do("POST", "/api/v1/scanner/blocks", `{"ip":"`+ip+`"}`, 201)["block"].(map[string]any)["id"])
	}
	if m := do("DELETE", "/api/v1/scanner/blocks/"+block("203.0.113.8"), "", 200); !strings.Contains(fmt.Sprint(m["crowdsec"]), "machine login") {
		t.Fatalf("unblock without machine %v", m)
	}

	do("PUT", "/api/v1/settings/crowdsec", fmt.Sprintf(`{"enabled":true,"lapi_url":%q,"key":%q,"machine_id":"npme","machine_password":%q}`,
		lapi.URL, key, password), 200)
	if m := do("DELETE", "/api/v1/crowdsec/decisions/7?dry_run=true", "", 200); m["dry_run"] != true || len(deletes) != 0 {
		t.Fatalf("dry run %v %v", m, deletes)
	}
	if m := do("DELETE", "/api/v1/crowdsec/decisions/7", "", 200); m["decision"].(map[string]any)["value"] != "203.0.113.7" {
		t.Fatalf("delete %v", m)
	}
	if ids := listed(); strings.Join(ids, ",") != "99,8" {
		t.Fatalf("listed after delete %v", ids)
	}
	do("DELETE", "/api/v1/crowdsec/decisions/7", "", 404)
	do("DELETE", "/api/v1/crowdsec/decisions/99", "", 404) // the LAPI does not know it
	m := do("DELETE", "/api/v1/scanner/blocks/"+block("203.0.113.8"), "", 200)
	if cs := m["crowdsec"].(map[string]any); cs["deleted"] != float64(1) || cs["error"] != "" {
		t.Fatalf("unblock %v", m)
	}
	mu.Lock()
	got := strings.Join(deletes, " ")
	mu.Unlock()
	if got != "/v1/decisions/7? /v1/decisions/99? /v1/decisions?value=203.0.113.8" {
		t.Fatalf("LAPI deletes %q", got)
	}
	audit := f.do("GET", "/api/v1/audit?limit=50", "", nil, cookie).Body.String()
	if !strings.Contains(audit, "crowdsec.decision_deleted") || !strings.Contains(audit, `"crowdsec_deleted":1`) {
		t.Fatalf("audit %s", audit)
	}
	for _, b := range append(bodies, audit, f.logs.String()) {
		if strings.Contains(b, key) || strings.Contains(b, password) || strings.Contains(b, "jwt-1") {
			t.Fatalf("a secret leaked: %s", b)
		}
	}
}
