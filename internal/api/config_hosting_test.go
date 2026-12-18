package api

import (
	"context"
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/configdoc"
)

// call sends a request with the session cookie and fails the test unless it answers 2xx.
func call(t *testing.T, f *fixture, cookie, method, path, body string) map[string]any {
	t.Helper()
	rec := f.do(method, path, body, csrfHdr, cookie)
	if rec.Code < 200 || rec.Code > 299 {
		t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
	}
	return decode(t, rec)
}

// itemCodes returns the message codes of the plan item kind/name.
func itemCodes(res map[string]any, kind, name string) []string {
	items, _ := res["items"].([]any)
	var codes []string
	for _, x := range items {
		it := x.(map[string]any)
		if it["kind"] == kind && it["name"] == name {
			for _, m := range it["messages"].([]any) {
				codes = append(codes, m.(map[string]any)["code"].(string))
			}
		}
	}
	return codes
}

// hostingDoc exports the instance and keeps only the hosting part (sites, apps, git sources, hosts).
func hostingDoc(t *testing.T, f *fixture, cookie, query string) string {
	t.Helper()
	text := call(t, f, cookie, "GET", "/api/v1/config/export"+query, "")["yaml"].(string)
	doc, err := configdoc.Parse([]byte(text))
	if err != nil {
		t.Fatalf("parse the export: %v\n%s", err, text)
	}
	doc.Settings, doc.Notifications, doc.Uptime = nil, nil, nil
	b, err := configdoc.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestHostingRoundTrip(t *testing.T) {
	src := newFixture(t)
	cookie := src.sessionCookie(t)
	siteID := call(t, src, cookie, "POST", "/api/v1/sites", `{"name":"docs","keep_versions":4}`)["site"].(map[string]any)["id"].(string)
	call(t, src, cookie, "PUT", "/api/v1/sites/docs/release-source", `{"repo":"octo-org/docs","enabled":false,"interval_minutes":30}`)
	appID := call(t, src, cookie, "POST", "/api/v1/apps", `{"name":"api","runtime":{"kind":"node","version":"`+fixtureNode+`"},`+
		`"config":{"health_path":"/health"}}`)["app"].(map[string]any)["id"].(string)
	call(t, src, cookie, "PUT", "/api/v1/apps/api/env", `{"vars":[{"name":"MODE","value":"production","preview":true}]}`)
	call(t, src, cookie, "POST", "/api/v1/hosts", `{"name":"docs","kind":"site","domains":["docs.example.com"],`+
		`"site":{"site_id":"`+siteID+`","spa":true,"cache_assets":true},"network":{"mode":"everyone"},"security_headers":"strict"}`)
	call(t, src, cookie, "POST", "/api/v1/hosts", `{"name":"api","kind":"app","domains":["api.example.com"],`+
		`"app":{"app_id":"`+appID+`","websockets":true},"network":{"mode":"everyone"}}`)
	call(t, src, cookie, "POST", "/api/v1/hosts", `{"name":"status","kind":"status","domains":["status.example.com"],"network":{"mode":"everyone"}}`)
	call(t, src, cookie, "POST", "/api/v1/git-sources", `{"target_kind":"site","target_id":"docs",`+
		`"repo_url":"https://git.example.test/octo-org/docs.git","auth":{"kind":"none"},"branch":"release"}`)
	doc := hostingDoc(t, src, cookie, "")
	for _, want := range []string{"site: docs", "app: api", "kind: status", "security_headers: strict", "repo: octo-org/docs", "name: MODE"} {
		if !strings.Contains(doc, want) {
			t.Fatalf("export misses %q:\n%s", want, doc)
		}
	}

	// into an empty instance: everything is new, in stage order
	f := newFixture(t)
	cookie = f.sessionCookie(t)
	if code, res := configImport(t, f, cookie, doc, true); code != 200 || res["counts"].(map[string]any)["blocked"] != float64(0) {
		t.Fatalf("dry run: %d %v", code, res)
	}
	code, res := configImport(t, f, cookie, doc, false)
	if code != 200 {
		t.Fatalf("import: %d %v", code, res)
	}
	var kinds []string
	for _, x := range res["items"].([]any) {
		it := x.(map[string]any)
		if it["status"] != configdoc.StatusNew {
			t.Errorf("import: %v", it)
		}
		if k := it["kind"].(string); len(kinds) == 0 || kinds[len(kinds)-1] != k {
			kinds = append(kinds, k)
		}
	}
	if strings.Join(kinds, ",") != "site,app,host,git_source" {
		t.Fatalf("item order %v", kinds)
	}
	site := call(t, f, cookie, "GET", "/api/v1/sites/docs", "")["site"].(map[string]any)
	rs := call(t, f, cookie, "GET", "/api/v1/sites/docs/release-source", "")["release_source"].(map[string]any)
	app := call(t, f, cookie, "GET", "/api/v1/apps/api", "")["app"].(map[string]any)
	if site["keep_versions"] != float64(4) || rs["repo"] != "octo-org/docs" || rs["interval_minutes"] != float64(30) ||
		app["config"].(map[string]any)["health_path"] != "/health" || len(app["env"].([]any)) != 1 {
		t.Fatalf("site %v release %v app %v", site, rs, app)
	}
	hs := call(t, f, cookie, "GET", "/api/v1/hosts", "")["hosts"].([]any)
	byName := map[string]map[string]any{}
	for _, x := range hs {
		h := x.(map[string]any)
		byName[h["name"].(string)] = h
	}
	if len(hs) != 3 || byName["docs"]["site"].(map[string]any)["site_id"] != site["id"] || byName["docs"]["security_headers"] != "strict" ||
		byName["api"]["app"].(map[string]any)["app_id"] != app["id"] || byName["status"] == nil {
		t.Fatalf("hosts %v", hs)
	}
	srcs := call(t, f, cookie, "GET", "/api/v1/git-sources", "")["sources"].([]any)
	if len(srcs) != 1 || srcs[0].(map[string]any)["target_id"] != site["id"] || srcs[0].(map[string]any)["branch"] != "release" {
		t.Fatalf("git sources %v", srcs)
	}

	// the same document again changes nothing
	code, res = configImport(t, f, cookie, doc, false)
	if c := res["counts"].(map[string]any); code != 200 || c["new"] != float64(0) || c["update"] != float64(0) || c["blocked"] != float64(0) {
		t.Fatalf("second import: %d %v", code, res)
	}
	// so does the export of the new instance
	if code, res = configImport(t, f, cookie, hostingDoc(t, f, cookie, ""), true); code != 200 ||
		res["counts"].(map[string]any)["unchanged"] != float64(len(res["items"].([]any))) {
		t.Fatalf("own export: %d %v", code, res)
	}
}

// The hosting sections never export a secret, also not with secrets=true: release and git tokens, the webhook secret,
// deploy keys and secret app variables.
func TestExportV2NoSecretsHosting(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	const releaseToken, gitToken, envSecret = "fake-release-token-0123456789", "fake-git-token-0123456789", "fake-env-secret-0123456789"
	call(t, f, cookie, "POST", "/api/v1/sites", `{"name":"docs"}`)
	call(t, f, cookie, "PUT", "/api/v1/sites/docs/release-source", `{"repo":"octo-org/docs","enabled":false,"token":"`+releaseToken+`"}`)
	m := call(t, f, cookie, "POST", "/api/v1/git-sources", `{"target_kind":"site","target_id":"docs",`+
		`"repo_url":"https://git.example.test/octo-org/docs.git","auth":{"kind":"token","token":"`+gitToken+`"},"webhook":true}`)
	webhookSecret := m["webhook"].(map[string]any)["secret"].(string)
	call(t, f, cookie, "POST", "/api/v1/apps", `{"name":"api","runtime":{"kind":"node","version":"`+fixtureNode+`"}}`)
	call(t, f, cookie, "PUT", "/api/v1/apps/api/env", `{"vars":[{"name":"API_KEY","value":"`+envSecret+`","secret":true}]}`)
	m = call(t, f, cookie, "POST", "/api/v1/git-sources", `{"target_kind":"app","target_id":"api",`+
		`"repo_url":"git@git.example.test:octo-org/api.git","auth":{"kind":"ssh_key"}}`)
	publicKey := m["public_key"].(string)

	text := call(t, f, cookie, "GET", "/api/v1/config/export?secrets=true", "")["yaml"].(string)
	doc, err := configdoc.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Sites) != 1 || doc.Sites[0].ReleaseSource["token_set"] != true || len(doc.GitSources) != 2 || len(doc.Apps) != 1 ||
		len(doc.Apps[0].Env) != 1 || doc.Apps[0].Env[0].Value != nil || !doc.Apps[0].Env[0].Secret {
		t.Fatalf("export: %s", text)
	}
	for _, s := range []string{releaseToken, gitToken, envSecret, webhookSecret, publicKey, "PRIVATE", "token:", "secret:\n"} {
		if strings.Contains(text, s) {
			t.Errorf("export with secrets=true holds %q:\n%s", s, text)
		}
	}
}

// Without apps mode every app of the document is blocked, and so is every host that serves one.
func TestAppsDisabledBlocks(t *testing.T) {
	f := newFixture(t)
	o := f.appsOpt
	o.Available, o.Reason = false, "test reason: the kernel has no Landlock"
	f.deps.Apps = apps.New(o)
	f.handler, _ = New(f.deps)
	cookie := f.sessionCookie(t)
	doc := "apiVersion: npme/v2\nkind: Config\napps:\n  - name: api\n    runtime: {kind: node, version: " + fixtureNode + "}\n" +
		"hosts:\n  - name: api\n    kind: app\n    domains: [api.example.com]\n    app: {app: api, websockets: true}\n" +
		"    network: {mode: everyone}\n"
	code, res := configImport(t, f, cookie, doc, true)
	if code != 200 || planStatus(res, "app", "api") != "blocked" || !strings.Contains(strings.Join(itemCodes(res, "app", "api"), ","), "apps_disabled") ||
		planStatus(res, "host", "api") != "blocked" || !strings.Contains(strings.Join(itemCodes(res, "host", "api"), ","), "reference_blocked") {
		t.Fatalf("dry run: %d %v", code, res)
	}
	if code, res = configImport(t, f, cookie, doc, false); code != 422 || res["code"] != "config_import_blocked" {
		t.Fatalf("import: %d %v", code, res)
	}
}

// DNS credential values in the document replace the stored ones of a credential with the same name.
func TestDNSCredentialValuesUpdate(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	const oldToken, newToken = "fake-old-cloudflare-token", "fake-new-cloudflare-token"
	id := call(t, f, cookie, "POST", "/api/v1/dns-credentials",
		`{"name":"cf","provider":"cloudflare","values":{"CF_DNS_API_TOKEN":"`+oldToken+`"}}`)["dns_credential"].(map[string]any)["id"].(string)
	stored := func() map[string]string {
		t.Helper()
		v, err := f.deps.Certs.DNSCredentialValues(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	doc := "apiVersion: npme/v2\nkind: Config\ndns_credentials:\n  - name: cf\n    provider: cloudflare\n" +
		"    values: {CF_DNS_API_TOKEN: " + newToken + "}\n"
	if code, res := configImport(t, f, cookie, doc, true); code != 200 || planStatus(res, "dns_credential", "cf") != "update" ||
		stored()["CF_DNS_API_TOKEN"] != oldToken {
		t.Fatalf("dry run: %d %v", code, res)
	}
	if code, res := configImport(t, f, cookie, doc, false); code != 200 || planStatus(res, "dns_credential", "cf") != "update" {
		t.Fatalf("import: %d %v", code, res)
	}
	if v := stored(); !maps.Equal(v, map[string]string{"CF_DNS_API_TOKEN": newToken}) {
		t.Fatalf("stored values %v", v)
	}
	updated := false
	for _, e := range call(t, f, cookie, "GET", "/api/v1/audit?limit=100", "")["entries"].([]any) {
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), newToken) || strings.Contains(string(b), oldToken) {
			t.Fatalf("audit entry holds a value: %s", b)
		}
		updated = updated || e.(map[string]any)["action"] == "dns_credential.updated"
	}
	if !updated {
		t.Error("no dns_credential.updated audit entry")
	}
	if code, res := configImport(t, f, cookie, doc, false); code != 200 || planStatus(res, "dns_credential", "cf") != "unchanged" {
		t.Fatalf("same import again: %d %v", code, res)
	}
}
