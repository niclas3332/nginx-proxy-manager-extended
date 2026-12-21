package nginx

import (
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// TestResponsesRender checks the rendered answers of every kind: the block checks close (default), rewrite to a status
// page, an empty body or a static site; the DoS limits answer 444, a status page (429 or 503) or a site; a honeypot
// answers with a site; a missing site falls back to the built-in page; the default server uses the instance setting.
func TestResponsesRender(t *testing.T) {
	const site = "0190ab12-0000-7000-8000-0000000000f1"
	o := opts()
	o.BlockDir, o.SitesDir = "/run/npme/blocks", "/data/sites"
	flat := func(st hosts.State, file string) string {
		t.Helper()
		return strings.Join(strings.Fields(string(mustRender(t, st, o)[file])), " ")
	}
	limited := func(h hosts.Host) hosts.Host {
		h.Limits.Rate = hosts.LimitSetting{Mode: hosts.LimitOwn, Value: 5}
		return h
	}
	host := func(b, l *hosts.Response) hosts.Host {
		h := limited(proxyHost(idA, "10.0.0.5"))
		h.BlockResponse, h.LimitResponse = b, l
		return h
	}
	file := "http/" + idA + ".conf"
	names := map[string]string{site: "sorry"}

	// defaults: close for blocked addresses, the 429 page for limited requests
	text := flat(hosts.State{Hosts: []hosts.Host{host(nil, nil)}, Sites: names}, file)
	mustContain(t, "defaults", text, "if (-f /run/npme/blocks/$remote_addr) { set $npme_blk scanner; return 444; }",
		"error_page 429 @npme_limited;", "location @npme_limited { default_type text/html; return 429 \"", "Too many requests")
	for _, bad := range []string{"npme-blocked", "npme_page_pass", "limit_req_status"} {
		if strings.Contains(text, bad) {
			t.Errorf("defaults render %q:\n%s", bad, text)
		}
	}

	// a status page and an empty body
	text = flat(hosts.State{Hosts: []hosts.Host{host(&hosts.Response{Kind: hosts.ResponseStatus, Status: 451, Body: hosts.ResponseBodyPage},
		&hosts.Response{Kind: hosts.ResponseStatus, Status: 503, Body: hosts.ResponseBodyEmpty})}}, file)
	mustContain(t, "status", text, "set $npme_blk scanner; rewrite ^ /.npme-blocked last; }",
		"location = /.npme-blocked { internal; default_type text/html; return 451 \"", "451 Unavailable For Legal Reasons",
		"limit_req_status 503;", "error_page 503 @npme_limited;", `set $npme_empty ""; return 503 $npme_empty;`)

	// a static site for both
	text = flat(hosts.State{Hosts: []hosts.Host{host(&hosts.Response{Kind: hosts.ResponseSite, Status: 403, SiteID: site},
		&hosts.Response{Kind: hosts.ResponseSite, Status: 429, SiteID: site})}, Sites: names}, file)
	mustContain(t, "site", text, "if ($npme_page_pass) { break; } set $npme_page_seen 1; set $npme_page_uri $uri;",
		"location = /.npme-blocked { internal; error_page 403 /.npme-page-blocked; return 403; }",
		"location = /.npme-page-blocked { internal;", "root /data/sites/"+site+"/current; disable_symlinks on from=$document_root;",
		"try_files $npme_page_file /index.html =403;", "error_page 429 /.npme-page-limited;", "location = /.npme-page-limited {")
	conf := strings.Join(strings.Fields(string(mustRender(t, hosts.State{Hosts: []hosts.Host{host(&hosts.Response{Kind: hosts.ResponseSite,
		Status: 403, SiteID: site}, nil)}, Sites: names}, o)["nginx.conf"])), " ")
	mustContain(t, "nginx.conf", conf, `map $npme_page_uri $npme_page_file { "~/\." /index.html; default $npme_page_uri; }`,
		`map "$npme_page_seen:$uri" $npme_page_pass { volatile;`, `map "$npme_rl_exempt:$npme_blk" $npme_rl_free`)

	// limited close: 444 for both limits
	text = flat(hosts.State{Hosts: []hosts.Host{host(nil, &hosts.Response{Kind: hosts.ResponseClose})}}, file)
	mustContain(t, "limited close", text, "limit_req_status 444; limit_conn_status 444;")

	// a site that does not exist here: the built-in page with 403 and 429
	text = flat(hosts.State{Hosts: []hosts.Host{host(&hosts.Response{Kind: hosts.ResponseSite, Status: 410, SiteID: site},
		&hosts.Response{Kind: hosts.ResponseSite, Status: 503, SiteID: site})}}, file)
	mustContain(t, "fallback", text, "return 403 \"", "error_page 429 @npme_limited;")
	if strings.Contains(text, "/data/sites/") {
		t.Errorf("a missing site renders its root:\n%s", text)
	}

	// the instance setting (a fleet default names its site by name) is used by hosts without their own and the
	// default server
	st := hosts.State{Hosts: []hosts.Host{host(nil, nil)}, Sites: names, Responses: hosts.Responses{
		Blocked: hosts.Response{Kind: hosts.ResponseSite, Status: 403, SiteName: "sorry"},
		Limited: hosts.Response{Kind: hosts.ResponseStatus, Status: 429, Body: hosts.ResponseBodyPage}}}
	mustContain(t, "instance", flat(st, file), "error_page 403 /.npme-page-blocked;", "root /data/sites/"+site+"/current;")
	f := mustRender(t, st, o)
	mustContain(t, "default server", strings.Join(strings.Fields(string(f["nginx.conf"])), " "),
		"set $npme_blk scanner; rewrite ^ /.npme-blocked last; }", "location = /.npme-page-blocked {")

	// a honeypot answering with a site: 200 serves it, another status through error_page
	hp := hosts.Host{ID: idB, Name: "trap", Kind: hosts.KindHoneypot, Enabled: true, Domains: []string{"trap.example.com"},
		Network:  hosts.NetworkPolicy{Mode: "everyone", Deny: "403"},
		Honeypot: &hosts.HoneypotConfig{Response: hosts.HoneypotSite, Ban: hosts.HoneypotBanRule, Status: 200, SiteID: site}}
	mustContain(t, "honeypot 200", flat(hosts.State{Hosts: []hosts.Host{hp}, Sites: names}, "http/"+idB+".conf"),
		"root /data/sites/"+site+"/current;", "try_files $npme_page_file /index.html =404;")
	hp.Honeypot.Status = 404
	mustContain(t, "honeypot 404", flat(hosts.State{Hosts: []hosts.Host{hp}, Sites: names}, "http/"+idB+".conf"),
		"error_page 404 /.npme-page-honeypot; return 404;", "location = /.npme-page-honeypot {")
}
