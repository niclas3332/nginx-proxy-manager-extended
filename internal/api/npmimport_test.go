package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/npmimport/npmtest"
)

func TestNPMImportEndToEnd(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	csrf := map[string]string{"X-NPME-Request": "1"}
	upload := map[string]string{"X-NPME-Request": "1", "Content-Type": "application/octet-stream"}
	archive := string(npmtest.Archive(t, npmtest.Default(t), "tgz"))
	noSecrets := func(what, text string) {
		t.Helper()
		for _, s := range []string{"alice-secret-pw", "cf-secret-token", "PRIVATE KEY"} {
			if strings.Contains(text, s) {
				t.Errorf("%s contains %q", what, s)
			}
		}
	}
	type session struct {
		ID    string `json:"id"`
		Items []struct {
			Key    string `json:"key"`
			Status string `json:"status"`
		} `json:"items"`
		DefaultSelection []string `json:"default_selection"`
		Check            struct {
			OK bool `json:"ok"`
		} `json:"check"`
	}
	open := func() session {
		t.Helper()
		rec := f.do("POST", "/api/v1/import/npm/upload", archive, upload, cookie)
		if rec.Code != 201 {
			t.Fatalf("upload: %d %s", rec.Code, rec.Body)
		}
		noSecrets("upload response", rec.Body.String())
		var out struct {
			Session session `json:"session"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Session
	}
	status := func(s session, key string) string {
		for _, it := range s.Items {
			if it.Key == key {
				return it.Status
			}
		}
		return ""
	}
	run := func(id string, selection []string, dryRun bool) (int, map[string]any, string) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"session_id": id, "selection": selection})
		path := "/api/v1/import/npm/run"
		if dryRun {
			path += "?dry_run=true"
		}
		rec := f.do("POST", path, string(b), csrf, cookie)
		noSecrets("run response", rec.Body.String())
		return rec.Code, decode(t, rec), rec.Body.String()
	}
	get := func(path string) map[string]any {
		t.Helper()
		rec := f.do("GET", path, "", nil, cookie)
		if rec.Code != 200 {
			t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body)
		}
		noSecrets(path, rec.Body.String())
		return decode(t, rec)
	}

	tok := tokenWith(t, f, authz.Grant{Scope: authz.ScopeSettingsWrite, Kind: authz.KindAll, ID: "*"})
	tok["Content-Type"] = "application/octet-stream"
	rec := f.do("POST", "/api/v1/import/npm/upload", archive, tok, "")
	if rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("settings:write only: %d %s", rec.Code, rec.Body)
	}

	s := open()
	if st := status(s, "proxy_host:1"); st != "new" {
		t.Errorf("proxy_host:1 status %q", st)
	}
	if st := status(s, "certificate:4"); st != "merged" {
		t.Errorf("certificate:4 status %q", st)
	}
	if status(s, "dns_credential:1") == "" {
		t.Errorf("dns_credential:1 missing")
	}
	if !s.Check.OK {
		t.Errorf("check not ok")
	}

	if code, m, body := run(s.ID, s.DefaultSelection, true); code != 200 || m["dry_run"] != true {
		t.Fatalf("dry run: %d %s", code, body)
	}
	if n := len(get("/api/v1/hosts")["hosts"].([]any)); n != 0 {
		t.Fatalf("hosts after dry run: %d", n)
	}

	if code, _, body := run(s.ID, s.DefaultSelection, false); code != 200 {
		t.Fatalf("run: %d %s", code, body)
	}
	hs := get("/api/v1/hosts")["hosts"].([]any)
	kinds := map[string]int{}
	for _, x := range hs {
		h := x.(map[string]any)
		kinds[h["kind"].(string)]++
		if ds, _ := h["domains"].([]any); slices.Contains(ds, any("a.example.test")) && (h["access_list_id"] == nil || h["certificate_id"] == nil) {
			t.Errorf("a.example.test without access list or certificate: %v", h)
		}
	}
	if len(hs) != 5 || kinds["proxy"] != 2 || kinds["redirect"] != 1 || kinds["dead"] != 1 || kinds["stream"] != 1 {
		t.Errorf("hosts %v (%d)", kinds, len(hs))
	}
	cs := get("/api/v1/certificates")["certificates"].([]any)
	if len(cs) != 3 {
		t.Errorf("certificates: %d", len(cs))
	}
	for _, x := range cs {
		c := x.(map[string]any)
		if ds, _ := c["domains"].([]any); slices.Contains(ds, any("a.example.test")) && (c["source"] != "acme" || c["status"] != "valid") {
			t.Errorf("a.example.test certificate: %v", c)
		}
	}
	creds, _ := json.Marshal(get("/api/v1/dns-credentials"))
	if !strings.Contains(string(creds), "Cloudflare (NPM)") {
		t.Errorf("no DNS credential Cloudflare (NPM): %s", creds)
	}
	completed := false
	for _, e := range get("/api/v1/audit?limit=100")["entries"].([]any) {
		completed = completed || e.(map[string]any)["action"] == "npm_import.completed"
	}
	if !completed {
		t.Errorf("no audit entry npm_import.completed")
	}
	noSecrets("log", f.logs.String())

	if m := get("/api/v1/import/npm"); m["session"] != nil {
		t.Errorf("session after import: %v", m["session"])
	}
	if st := status(open(), "proxy_host:1"); st != "exists" {
		t.Errorf("second upload: proxy_host:1 status %q", st)
	}
	if code, m, body := run(s.ID, s.DefaultSelection, false); code != 404 || m["code"] != "import_session_missing" {
		t.Errorf("old session: %d %s", code, body)
	}

	rec = f.do("POST", "/api/v1/import/npm/upload", "not an archive", upload, cookie)
	if rec.Code != 422 || decode(t, rec)["code"] != "import_source_invalid" {
		t.Errorf("not an archive: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("POST", "/api/v1/import/npm/path", `{"path":"../etc"}`, csrf, cookie)
	if rec.Code != 422 || decode(t, rec)["code"] != "import_path_unavailable" {
		t.Errorf("../etc: %d %s", rec.Code, rec.Body)
	}
}

func TestNPMImportAPIEndpoint(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	csrf := map[string]string{"X-NPME-Request": "1"}

	lists := map[string]string{
		"/api/nginx/proxy-hosts": `[{"id":1,"domain_names":["a.example.test"],"forward_scheme":"http","forward_host":"192.0.2.10","forward_port":8080,
			"access_list_id":0,"certificate_id":0,"enabled":true,"locations":[]}]`,
	}
	npm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/":
			w.Write([]byte(`{"status":"OK","version":{"major":2,"minor":17,"revision":1}}`))
		case "/api/tokens":
			var in struct{ Identity, Secret string }
			json.NewDecoder(r.Body).Decode(&in)
			if in.Secret != "fake-secret-value-123" {
				w.WriteHeader(400)
				return
			}
			w.Write([]byte(`{"token":"fake-npm-token-123"}`))
		default:
			if body, ok := lists[r.URL.Path]; ok {
				w.Write([]byte(body))
				return
			}
			w.Write([]byte(`[]`))
		}
	}))
	defer npm.Close()
	body := func(password string) string {
		b, _ := json.Marshal(map[string]string{"url": npm.URL, "email": "admin@example.test", "password": password})
		return string(b)
	}

	tok := tokenWith(t, f, authz.Grant{Scope: authz.ScopeSettingsWrite, Kind: authz.KindAll, ID: "*"})
	if rec := f.do("POST", "/api/v1/import/npm/api", body("fake-secret-value-123"), tok, ""); rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("settings:write only: %d %s", rec.Code, rec.Body)
	}

	rec := f.do("POST", "/api/v1/import/npm/api", body("fake-secret-value-123"), csrf, cookie)
	if rec.Code != 201 {
		t.Fatalf("open: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Session struct {
			Source string `json:"source"`
			Items  []struct {
				Key string `json:"key"`
			} `json:"items"`
		} `json:"session"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Session.Source != "api" || len(out.Session.Items) != 1 || out.Session.Items[0].Key != "proxy_host:1" {
		t.Errorf("session: %s", rec.Body)
	}

	rec = f.do("POST", "/api/v1/import/npm/api", body("fake-wrong-password"), csrf, cookie)
	if m := decode(t, rec); rec.Code != 422 || m["code"] != "npm_api_login_failed" || strings.Contains(rec.Body.String(), "fake-wrong-password") {
		t.Errorf("wrong password: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(f.logs.String(), "fake-secret-value-123") {
		t.Errorf("log contains the password")
	}
}
