package api

import (
	"context"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

type fakeApplier struct {
	err error
	// render: the diff of a prepared config is rendered for real against the last activated state.
	render bool
	active hosts.State
	// activated counts the activations (reloads).
	activated int
}

type fakePending struct {
	a    *fakeApplier
	st   hosts.State
	diff string
}

func (a *fakeApplier) Prepare(_ context.Context, st hosts.State) (proxy.Pending, error) {
	if a.err != nil {
		return nil, a.err
	}
	p := fakePending{a: a, st: st, diff: "fake diff"}
	if a.render {
		d, err := a.RedactedDiff(a.active, st)
		if err != nil {
			return nil, err
		}
		p.diff = d
	}
	return p, nil
}

// RedactedDiff renders for real so that tests can check what the diff shows.
func (a *fakeApplier) RedactedDiff(before, after hosts.State) (string, error) {
	c := nginx.Controller{Manager: nginx.NewManager("/nonexistent/npme", nil), Options: nginx.Options{
		RunDir: "/run/npme", HTTPPort: 8080, HTTPSPort: 8443, CertsDir: "/certs", ACMEWebroot: "/acme",
	}}
	return c.RedactedDiff(before, after)
}

func (p fakePending) Diff() string { return p.diff }
func (p fakePending) Activate() error {
	p.a.activated++
	p.a.active = p.st
	return nil
}
func (fakePending) Discard() {}

func hostJSON(name, domain, extra string) string {
	return `{"name":"` + name + `","kind":"proxy","domains":["` + domain + `"],` +
		`"proxy":{"scheme":"http","forward_host":"app","forward_port":8080},"network":{"mode":"everyone"}` + extra + `}`
}

func tokenWith(t *testing.T, f *fixture, grants ...authz.Grant) map[string]string {
	t.Helper()
	plain, _, err := f.deps.Tokens.Create(context.Background(), authz.SessionPrincipal(f.userID, "admin"), "t", grants, nil)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"Authorization": "Bearer " + plain}
}

func TestCreateAndListHosts(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	csrf := map[string]string{"X-NPME-Request": "1"}

	var ids []string
	for _, c := range []struct{ name, domain string }{{"a", "a.example.com"}, {"b", "b.example.com"}} {
		rec := f.do("POST", "/api/v1/hosts", hostJSON(c.name, c.domain, ""), csrf, cookie)
		if rec.Code != 201 {
			t.Fatalf("create: %d %s", rec.Code, rec.Body)
		}
		m := decode(t, rec)
		if m["diff"] != "fake diff" || m["dry_run"] != false {
			t.Fatalf("body %s", rec.Body)
		}
		ids = append(ids, m["host"].(map[string]any)["id"].(string))
	}

	// certificate_id and tls survive create and get
	if _, err := f.deps.Store.DB.ExecContext(context.Background(),
		`INSERT INTO certificates (id, name, source, domains_json, challenge, dns_credential_id, email, staging, key_type, status, cert_pem, key_sealed, not_before, not_after, last_error, failures, next_attempt_at, created_at, updated_at)
		 VALUES ('cert-1', 'c', 'acme', '[]', 'http', '', '', 0, 'ec256', 'pending', '', '', 0, 0, '', 0, 0, 0, 0)`); err != nil {
		t.Fatal(err)
	}
	rec := f.do("POST", "/api/v1/hosts", hostJSON("tls", "tls.example.com", `,"certificate_id":"cert-1","tls":{"force_https":true}`), csrf, cookie)
	if rec.Code != 201 {
		t.Fatalf("create tls host: %d %s", rec.Code, rec.Body)
	}
	tlsID := decode(t, rec)["host"].(map[string]any)["id"].(string)
	rec = f.do("GET", "/api/v1/hosts/"+tlsID, "", csrf, cookie)
	got := decode(t, rec)["host"].(map[string]any)
	if got["certificate_id"] != "cert-1" || got["tls"].(map[string]any)["force_https"] != true {
		t.Fatalf("tls fields lost: %s", rec.Body)
	}

	bearer := tokenWith(t, f, authz.Grant{Scope: authz.ScopeHostsRead, Kind: authz.KindHost, ID: ids[0]})
	rec = f.do("GET", "/api/v1/hosts", "", bearer, "")
	if rec.Code != 200 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	list := decode(t, rec)["hosts"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["id"] != ids[0] {
		t.Fatalf("token sees %s", rec.Body)
	}
	if rec := f.do("GET", "/api/v1/hosts/"+ids[1], "", bearer, ""); rec.Code != 403 {
		t.Fatalf("get B: %d %s", rec.Code, rec.Body)
	}
}

func TestSnippetNeedsScope(t *testing.T) {
	f := newFixture(t)
	bearer := tokenWith(t, f, authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindAll, ID: "*"})
	rec := f.do("POST", "/api/v1/hosts", hostJSON("a", "a.example.com", `,"snippet":"add_header X 1;"`), bearer, "")
	if rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := f.do("POST", "/api/v1/hosts", hostJSON("a", "a.example.com", ""), bearer, ""); rec.Code != 201 {
		t.Fatalf("without snippet: %d %s", rec.Code, rec.Body)
	}

	// Update: the snippet rule applies only when a snippet changes.
	locBody := func(path string) string {
		return `{"name":"loc","kind":"proxy","domains":["loc.example.com"],"network":{"mode":"everyone"},` +
			`"proxy":{"scheme":"http","forward_host":"app","forward_port":8080,` +
			`"locations":[{"path":"` + path + `","snippet":"add_header X 1;"}]}}`
	}
	rec = f.do("POST", "/api/v1/hosts", locBody("/a"), map[string]string{"X-NPME-Request": "1"}, f.sessionCookie(t))
	if rec.Code != 201 {
		t.Fatalf("session create: %d %s", rec.Code, rec.Body)
	}
	url := "/api/v1/hosts/" + decode(t, rec)["host"].(map[string]any)["id"].(string)
	if rec := f.do("PUT", url, locBody("/a"), bearer, ""); rec.Code != 200 {
		t.Fatalf("unchanged snippet: %d %s", rec.Code, rec.Body)
	}
	for _, u := range []string{url, url + "?dry_run=true"} {
		rec := f.do("PUT", u, locBody("/b"), bearer, "")
		if rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
			t.Fatalf("changed snippet %s: %d %s", u, rec.Code, rec.Body)
		}
	}
	// Responses (host and diff) show no snippet text to a caller without hosts:snippets.
	rec = f.do("POST", url+"/disable?dry_run=true", "", bearer, "")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "add_header") || !strings.Contains(decode(t, rec)["diff"].(string), "# snippet hidden") {
		t.Fatalf("disable dry run: %d %s", rec.Code, rec.Body)
	}
}

func TestUpdateKeepsHiddenSnippet(t *testing.T) {
	f := newFixture(t)
	bearer := tokenWith(t, f, authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindAll, ID: "*"})
	body := func(name, snippet string) string {
		return `{"name":"` + name + `","kind":"proxy","domains":["keep.example.com"],"snippet":"` + snippet + `","network":{"mode":"everyone"},` +
			`"proxy":{"scheme":"http","forward_host":"app","forward_port":8080}}`
	}
	rec := f.do("POST", "/api/v1/hosts", body("keep", "add_header X 1;"), map[string]string{"X-NPME-Request": "1"}, f.sessionCookie(t))
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec)["host"].(map[string]any)["id"].(string)
	if rec := f.do("PUT", "/api/v1/hosts/"+id, body("renamed", ""), bearer, ""); rec.Code != 200 {
		t.Fatalf("update: %d %s", rec.Code, rec.Body)
	}
	// The audit log shows no snippet text without hosts:snippets.
	auditTok := tokenWith(t, f, authz.Grant{Scope: authz.ScopeAuditRead, Kind: authz.KindAll, ID: "*"})
	if rec := f.do("GET", "/api/v1/audit", "", auditTok, ""); rec.Code != 200 || strings.Contains(rec.Body.String(), "add_header") {
		t.Fatalf("audit: %d %s", rec.Code, rec.Body)
	}
	h, err := f.deps.Proxy.GetHost(context.Background(), id)
	if err != nil || h.Name != "renamed" || h.Snippet != "add_header X 1;" {
		t.Fatalf("stored host: %+v %v", h, err)
	}
}

func TestRedactedDiff(t *testing.T) {
	f := newFixture(t)
	bearer := tokenWith(t, f, authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindAll, ID: "*"})
	csrf := map[string]string{"X-NPME-Request": "1"}
	cookie := f.sessionCookie(t)
	rec := f.do("POST", "/api/v1/access-lists", `{"name":"acl","satisfy":"any","rules":[{"action":"allow","cidr":"10.0.0.0/8"}]}`, csrf, cookie)
	if rec.Code != 201 {
		t.Fatalf("acl: %d %s", rec.Code, rec.Body)
	}
	aclID := decode(t, rec)["access_list"].(map[string]any)["id"].(string)
	rec = f.do("POST", "/api/v1/hosts", hostJSON("a", "a.example.com", `,"snippet":"return 418;","access_list_id":"`+aclID+`"`), csrf, cookie)
	if rec.Code != 201 {
		t.Fatalf("host: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("PUT", "/api/v1/access-lists/"+aclID, `{"name":"acl","satisfy":"any","rules":[{"action":"allow","cidr":"192.168.0.0/16"}]}`, bearer, "")
	if rec.Code != 200 {
		t.Fatalf("update acl: %d %s", rec.Code, rec.Body)
	}
	diff, _ := decode(t, rec)["diff"].(string)
	if diff == "" || strings.Contains(diff, "return 418") || !strings.Contains(diff, "192.168.0.0/16") {
		t.Fatalf("diff: %q", diff)
	}
}

func TestHostDryRun(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	csrf := map[string]string{"X-NPME-Request": "1"}
	rec := f.do("POST", "/api/v1/hosts?dry_run=true", hostJSON("a", "a.example.com", ""), csrf, cookie)
	if rec.Code != 200 || decode(t, rec)["dry_run"] != true {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	rec = f.do("GET", "/api/v1/hosts", "", nil, cookie)
	if rec.Code != 200 || len(decode(t, rec)["hosts"].([]any)) != 0 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
}

func TestNginxErrorIs422(t *testing.T) {
	f := newFixture(t)
	f.applier.err = &nginx.TestError{Output: "unknown directive"}
	rec := f.do("POST", "/api/v1/hosts", hostJSON("a", "a.example.com", ""),
		map[string]string{"X-NPME-Request": "1"}, f.sessionCookie(t))
	m := decode(t, rec)
	if rec.Code != 422 || m["code"] != "nginx_config_invalid" || !strings.Contains(m["detail"].(string), "unknown directive") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestAdminHostNeedsSettingsWrite(t *testing.T) {
	f := newFixture(t)
	if _, err := f.deps.Store.DB.ExecContext(context.Background(),
		`INSERT INTO certificates (id, name, source, domains_json, challenge, dns_credential_id, email, staging, key_type, status, cert_pem, key_sealed, not_before, not_after, last_error, failures, next_attempt_at, created_at, updated_at)
		 VALUES ('cert-1', 'c', 'acme', '[]', 'http', '', '', 0, 'ec256', 'pending', '', '', 0, 0, '', 0, 0, 0, 0)`); err != nil {
		t.Fatal(err)
	}
	csrf, cookie := map[string]string{"X-NPME-Request": "1"}, f.sessionCookie(t)
	aclBody := `{"name":"acl","satisfy":"any","rules":[{"action":"allow","cidr":"10.0.0.0/8"}]}`
	rec := f.do("POST", "/api/v1/access-lists", aclBody, csrf, cookie)
	if rec.Code != 201 {
		t.Fatalf("acl: %d %s", rec.Code, rec.Body)
	}
	aclID := decode(t, rec)["access_list"].(map[string]any)["id"].(string)
	admin := func(domain string) string {
		return `{"name":"admin","kind":"admin","domains":["` + domain + `"],"certificate_id":"cert-1","access_list_id":"` + aclID + `","network":{"mode":"everyone"}}`
	}
	bearer := tokenWith(t, f, authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindAll, ID: "*"})
	rec = f.do("POST", "/api/v1/hosts", admin("npme.example.com"), bearer, "")
	if rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("token create: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("POST", "/api/v1/hosts", admin("npme.example.com"), csrf, cookie)
	if rec.Code != 201 {
		t.Fatalf("session create: %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec)["host"].(map[string]any)["id"].(string)
	if rec := f.do("POST", "/api/v1/hosts/"+id+"/disable", "", bearer, ""); rec.Code != 403 {
		t.Fatalf("token disable: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("PUT", "/api/v1/access-lists/"+aclID, `{"name":"acl","satisfy":"any"}`, bearer, ""); rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("token updates the admin host's access list: %d %s", rec.Code, rec.Body)
	}
	stream := `{"name":"s","kind":"stream","stream":{"port":2222,"protocol":"tcp","forward_host":"10.0.0.5","forward_port":443},"network":{"mode":"everyone"}}`
	if rec := f.do("POST", "/api/v1/hosts", stream, bearer, ""); rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("token creates a stream host while an admin host exists: %d %s", rec.Code, rec.Body)
	}
	certTok := tokenWith(t, f, authz.Grant{Scope: authz.ScopeCertsWrite, Kind: authz.KindAll, ID: "*"})
	if rec := f.do("PUT", "/api/v1/certificates/cert-1", `{"name":"c","source":"acme","domains":["npme.example.com"],"challenge":"http"}`, certTok, ""); rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("token changes the admin host's certificate: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("POST", "/api/v1/hosts", admin("other.example.com"), csrf, cookie)
	if rec.Code != 409 || decode(t, rec)["code"] != "admin_host_exists" {
		t.Fatalf("second admin host: %d %s", rec.Code, rec.Body)
	}
}

// TestStreamUDPOnHTTPSPort: the UDP side of the HTTPS port serves HTTP/3, so a UDP stream there is 422 port_unavailable.
func TestStreamUDPOnHTTPSPort(t *testing.T) {
	f := newFixture(t)
	f.deps.Proxy.SetHTTPSPort(8443)
	bearer := tokenWith(t, f, authz.Grant{Scope: authz.ScopeHostsWrite, Kind: authz.KindAll, ID: "*"})
	for _, proto := range []string{"udp", "both"} {
		body := `{"name":"s","kind":"stream","stream":{"port":8443,"protocol":"` + proto + `","forward_host":"10.0.0.5","forward_port":443},"network":{"mode":"everyone"}}`
		m := wantProblem(t, proto, f.do("POST", "/api/v1/hosts", body, bearer, ""), 422, "port_unavailable")
		if d, _ := m["detail"].(string); !strings.Contains(d, "the UDP side of the HTTPS port serves HTTP/3") {
			t.Errorf("%s: detail %q", proto, d)
		}
	}
}
