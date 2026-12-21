package nginx

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const (
	idA = "0190ab12-0000-7000-8000-00000000000a"
	idB = "0190ab12-0000-7000-8000-00000000000b"
)

func opts() Options {
	return Options{
		GenDir: "/data/nginx/gens/1", RunDir: "/tmp/npme", HTTPPort: 8080, HTTPSPort: 8443, IPv6: true, Resolver: "127.0.0.11",
		CertsDir: "/data/certs", ACMEWebroot: "/data/acme",
	}
}

func proxyHost(id, host string) hosts.Host {
	return hosts.Host{
		ID: id, Name: "h", Kind: hosts.KindProxy, Enabled: true,
		Domains: []string{"app.example.com"},
		Proxy:   &hosts.ProxyConfig{Scheme: "http", Host: host, Port: 8080},
		Network: hosts.NetworkPolicy{Mode: "everyone", Deny: "403"},
	}
}

func mustRender(t *testing.T, st hosts.State, o Options) Files {
	t.Helper()
	f, err := Render(st, o)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	return f
}

func all(f Files) string {
	var b strings.Builder
	for _, c := range f {
		b.Write(c)
	}
	return b.String()
}

func mustContain(t *testing.T, name, text string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("%s does not contain %q:\n%s", name, w, text)
		}
	}
}

func TestRenderProxyHost(t *testing.T) {
	h := proxyHost(idA, "10.0.0.5")
	h.Proxy.Websockets = true
	h.Snippet = "add_header X-Test 1;"
	h.Proxy.Caching = true
	h.Proxy.BlockExploits = true
	n := proxyHost(idB, "web")
	n.Domains = []string{"web.example.com"}
	n.Proxy.Port = 3000
	f := mustRender(t, hosts.State{Hosts: []hosts.Host{n, h}}, opts())

	a := string(f["http/"+idA+".conf"])
	mustContain(t, "ip host", a, "proxy_pass http://10.0.0.5:8080;", "Connection $connection_upgrade", "server_name app.example.com;",
		`proxy_cache_key "`+idA+`$scheme$host$request_uri";`, `/\.git(/|$)`, `proxy_set_header CF-Connecting-IP "";`)
	if got := strings.Count(a, "proxy_set_header X-NPME-Proxied 1;"); got != 2 { // main and cache location
		t.Errorf("X-NPME-Proxied in %d locations, want 2:\n%s", got, a)
	}
	if i, j := strings.Index(a, "location /"), strings.Index(a, "add_header X-Test 1;"); i < 0 || j < i {
		t.Errorf("snippet must come after location /:\n%s", a)
	}
	b := string(f["http/"+idB+".conf"])
	mustContain(t, "name host", b, "set $npme_upstream http://web:3000;", "proxy_pass $npme_upstream;")
	mustContain(t, "nginx.conf", string(f["nginx.conf"]), "include /data/nginx/gens/1/http/*.conf;", "resolver 127.0.0.11 valid=10s;")
}

func TestRenderNetworkRestriction(t *testing.T) {
	h := proxyHost(idA, "10.0.0.5")
	h.Network = hosts.NetworkPolicy{Mode: "local", Deny: "close"}
	f := mustRender(t, hosts.State{Hosts: []hosts.Host{h}}, opts())
	mustContain(t, "nginx.conf", string(f["nginx.conf"]), "geo $npme_net_0190ab12_0000_7000_8000_00000000000a {", "192.168.0.0/16 1;",
		"variables_hash_bucket_size 128;", "variables_hash_max_size 4096;")
	mustContain(t, "host", string(f["http/"+idA+".conf"]), "if ($npme_deny_0190ab12_0000_7000_8000_00000000000a) {", "return 444;")
}

func TestRenderRealIPHeaderRules(t *testing.T) {
	prof := func(id, header, cidr string) hosts.ProxyProfile {
		return hosts.ProxyProfile{ID: id, Name: id, Kind: "custom", Header: header, CIDRs: []string{cidr}, Enabled: true}
	}
	cf := prof("p-cf", "CF-Connecting-IP", "173.245.48.0/20")
	xff := prof("p-xff", "X-Forwarded-For", "10.1.0.0/16")
	xri := prof("p-xri", "X-Real-IP", "10.2.0.0/16")
	tests := []struct {
		name     string
		profiles []hosts.ProxyProfile
		want     []string
		err      error
	}{
		{"cf only", []hosts.ProxyProfile{cf}, []string{"real_ip_header CF-Connecting-IP;", "set_real_ip_from 173.245.48.0/20;", "proxy_set_header CF-Connecting-IP $remote_addr;"}, nil},
		{"cf and xff", []hosts.ProxyProfile{cf, xff}, []string{"real_ip_header X-Forwarded-For;", "real_ip_recursive on;"}, nil},
		{"xri and cf", []hosts.ProxyProfile{xri, cf}, nil, ErrProfilesConflict},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := hosts.State{Hosts: []hosts.Host{proxyHost(idA, "10.0.0.5")}, Profiles: tc.profiles}
			f, err := Render(st, opts())
			if tc.err != nil {
				if !errors.Is(err, tc.err) || !errors.Is(err, hosts.ErrInvalid) {
					t.Fatalf("err = %v, want %v wrapping ErrInvalid", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			mustContain(t, "host", string(f["http/"+idA+".conf"]), tc.want...)
		})
	}
}

func TestRenderIPv6Toggle(t *testing.T) {
	st := hosts.State{Hosts: []hosts.Host{proxyHost(idA, "10.0.0.5")}}
	o := opts()
	if s := all(mustRender(t, st, o)); !strings.Contains(s, "[::]") {
		t.Errorf("IPv6 true: expected [::] listen")
	}
	o.IPv6 = false
	if s := all(mustRender(t, st, o)); strings.Contains(s, "[::]") {
		t.Errorf("IPv6 false: found [::]:\n%s", s)
	}
	o.Resolver = "fd00::53"
	mustContain(t, "nginx.conf", string(mustRender(t, st, o)["nginx.conf"]), "resolver [fd00::53] valid=10s;")
}

func TestRenderAccessList(t *testing.T) {
	h := proxyHost(idA, "10.0.0.5")
	h.AccessListID = "acl-1"
	al := hosts.AccessList{
		ID: "acl-1", Name: "team", Satisfy: "any",
		Users: []hosts.BasicUser{{Username: "alice", PasswordHash: "$2a$10$abcdefghijklmnopqrstuv"}},
		Rules: []hosts.IPRule{{Action: "allow", CIDR: "10.0.0.0/8"}},
	}
	f := mustRender(t, hosts.State{Hosts: []hosts.Host{h}, AccessLists: []hosts.AccessList{al}}, opts())
	mustContain(t, "host", string(f["http/"+idA+".conf"]),
		"satisfy any;", "allow 10.0.0.0/8;", "deny all;",
		"auth_basic_user_file /data/nginx/gens/1/htpasswd/acl-1;", `proxy_set_header Authorization "";`)
	rd := proxyHost(idB, "")
	rd.Kind, rd.Proxy, rd.AccessListID = hosts.KindRedirect, nil, "acl-1"
	rd.Redirect = &hosts.RedirectConfig{Scheme: "auto", Domain: "example.org", Code: 301}
	rf := mustRender(t, hosts.State{Hosts: []hosts.Host{rd}, AccessLists: []hosts.AccessList{al}}, opts())
	rtext := string(rf["http/"+idB+".conf"])
	mustContain(t, "redirect", rtext, "@npme_redirect", "auth_basic_user_file", "return 301 $npme_proto://example.org;")
	if strings.Contains(rtext, "\n    return 30") {
		t.Errorf("redirect must not have a server-level return:\n%s", rtext)
	}
	if got := string(f["htpasswd/acl-1"]); got != "alice:$2a$10$abcdefghijklmnopqrstuv\n" {
		t.Errorf("htpasswd = %q", got)
	}
}

func TestRenderStream(t *testing.T) {
	h := hosts.Host{
		ID: idA, Name: "dns", Kind: hosts.KindStream, Enabled: true,
		Stream:  &hosts.StreamConfig{Port: 5353, Protocol: "udp", Host: "fd00::5", ForwardPort: 53},
		Network: hosts.NetworkPolicy{Mode: "everyone"},
	}
	o := opts()
	o.StreamModule = "/usr/lib/nginx/modules/ngx_stream_module.so"
	f := mustRender(t, hosts.State{Hosts: []hosts.Host{h}}, o)
	mustContain(t, "stream", string(f["stream/"+idA+".conf"]), "listen 5353 udp;", "proxy_pass [fd00::5]:53;")
	mustContain(t, "nginx.conf", string(f["nginx.conf"]), "load_module /usr/lib/nginx/modules/ngx_stream_module.so;", "stream {\n    variables_hash_bucket_size 128;")

	clash := h
	clash.Stream = &hosts.StreamConfig{Port: 8080, Protocol: "both", Host: "10.0.0.1", ForwardPort: 53}
	var ve *hosts.ValidationError
	if _, err := Render(hosts.State{Hosts: []hosts.Host{clash}}, o); !errors.As(err, &ve) || ve.Field != "stream.port" {
		t.Fatalf("err = %v, want stream.port ValidationError", err)
	}

	o.StreamModule = ""
	if _, err := Render(hosts.State{Hosts: []hosts.Host{h}}, o); !errors.Is(err, ErrStreamUnsupported) || !errors.Is(err, hosts.ErrInvalid) {
		t.Fatalf("err = %v, want ErrStreamUnsupported", err)
	}
}

func TestRenderTLS(t *testing.T) {
	h := proxyHost(idA, "10.0.0.5")
	h.CertificateID = "cert-1"
	h.TLS = hosts.TLSOptions{ForceHTTPS: true, HTTP2: true, HSTS: true, HSTSSubdomains: true}
	st := hosts.State{Hosts: []hosts.Host{h}, ReadyCerts: map[string]bool{"cert-1": true}}
	f := mustRender(t, st, opts())
	text := string(f["http/"+idA+".conf"])
	mustContain(t, "ready host", text, "listen 8443 ssl;", "listen [::]:8443 ssl;",
		"ssl_certificate /data/certs/cert-1/fullchain.pem;", "ssl_certificate_key /data/certs/cert-1/privkey.pem;",
		"http2 on;", "if ($npme_need_https) {", "return 301 https://$host$request_uri;",
		`add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;`,
		"location ^~ /.well-known/acme-challenge/ {", "root /data/acme;")
	mustContain(t, "nginx.conf", string(f["nginx.conf"]), "ssl_reject_handshake on;", "listen 8443 ssl default_server;", "ssl_session_cache shared:npme_ssl:10m;")

	st.ReadyCerts = map[string]bool{} // certificate without PEM yet, or unknown
	text = string(mustRender(t, st, opts())["http/"+idA+".conf"])
	for _, bad := range []string{" ssl", "http2", "npme_need_https", "Strict-Transport-Security"} {
		if strings.Contains(text, bad) {
			t.Errorf("not-ready host contains %q:\n%s", bad, text)
		}
	}
	mustContain(t, "not-ready host", text, "location ^~ /.well-known/acme-challenge/ {", "listen 8080;")
}

func TestRenderHTTP3(t *testing.T) {
	a := proxyHost(idA, "10.0.0.5")
	a.CertificateID, a.TLS = "cert-1", hosts.TLSOptions{HTTP2: true}
	b := proxyHost(idB, "10.0.0.6")
	b.Domains, b.CertificateID, b.TLS = []string{"b.example.com"}, "cert-1", hosts.TLSOptions{HTTP2: true}
	off := proxyHost("0190ab12-0000-7000-8000-00000000000c", "10.0.0.7")
	off.Domains, off.CertificateID = []string{"off.example.com"}, "cert-1" // HTTP/2 off
	admin := proxyHost("0190ab12-0000-7000-8000-00000000000d", "")
	admin.Kind, admin.Proxy, admin.Domains, admin.CertificateID = hosts.KindAdmin, nil, []string{"npme.example.com"}, "cert-1"
	st := hosts.State{Hosts: []hosts.Host{a, b, off, admin}, ReadyCerts: map[string]bool{"cert-1": true}}
	o := opts()
	o.HTTP3, o.AdminSocket = true, "/run/npme/admin/admin.sock"
	f := mustRender(t, st, o)

	text := all(f)
	// exactly one reuseport per address and port: the default TLS server's quic listens
	if got := strings.Count(text, "quic reuseport"); got != 2 {
		t.Errorf("quic reuseport %d times, want 2 (IPv4 and IPv6 of the default server):\n%s", got, text)
	}
	conf := string(f["nginx.conf"])
	mustContain(t, "nginx.conf", conf, "listen 8443 quic reuseport default_server;", "listen [::]:8443 quic reuseport default_server;",
		`map $http_host $npme_h3_port { "~:(?<p>[0-9]+)$" $p; default 443; }`,
		`map "$https:$http3" $npme_alt_svc { "on:" 'h3=":$npme_h3_port"; ma=86400'; default ""; }`)
	for _, id := range []string{idA, idB} {
		h := string(f["http/"+id+".conf"])
		mustContain(t, id, h, "listen 8443 ssl;", "listen [::]:8443 ssl;", "http2 on;", "add_header Alt-Svc $npme_alt_svc always;")
		if strings.Count(h, "listen 8443 quic;") != 1 || strings.Count(h, "listen [::]:8443 quic;") != 1 || strings.Contains(h, "reuseport") {
			t.Errorf("%s: want one quic listen per address without reuseport:\n%s", id, h)
		}
	}
	if h := string(f["http/"+off.ID+".conf"]); strings.Contains(h, "quic") || strings.Contains(h, "Alt-Svc") {
		t.Errorf("host with HTTP/2 off has HTTP/3:\n%s", h)
	}
	// the admin host keeps its HTTP/2 but never gets HTTP/3 (no Host header over HTTP/3, so no port in its origin)
	if h := string(f["http/"+admin.ID+".conf"]); !strings.Contains(h, "http2 on;") || strings.Contains(h, "quic") || strings.Contains(h, "Alt-Svc") {
		t.Errorf("admin host with HTTP/3:\n%s", h)
	}

	o.HTTP3 = false // nginx without the HTTP/3 module
	text = all(mustRender(t, st, o))
	for _, bad := range []string{"quic", "Alt-Svc", "npme_h3_port"} {
		if strings.Contains(text, bad) {
			t.Errorf("HTTP3=false renders %q", bad)
		}
	}
}

// HTTP/3 connection coalescing: a request for a host without a QUIC listen (the admin host, HTTP/2 off) that arrives on
// another host's QUIC connection gets 421, so the browser retries over its own TCP connection; the same for a Host that
// matches no server.
func TestRenderHTTP3CoalescingGuard(t *testing.T) {
	a := proxyHost(idA, "10.0.0.5")
	a.Domains, a.CertificateID, a.TLS = []string{"*.example.com"}, "cert-1", hosts.TLSOptions{HTTP2: true} // covers the admin
	off := proxyHost(idB, "10.0.0.6")
	off.Domains, off.CertificateID = []string{"off.example.com"}, "cert-1" // HTTP/2 off: no QUIC
	admin := proxyHost("0190ab12-0000-7000-8000-00000000000d", "")
	admin.Kind, admin.Proxy, admin.Domains, admin.CertificateID = hosts.KindAdmin, nil, []string{"npme.example.com"}, "cert-1"
	st := hosts.State{Hosts: []hosts.Host{a, off, admin}, ReadyCerts: map[string]bool{"cert-1": true}}
	o := opts()
	o.HTTP3, o.AdminSocket = true, "/run/npme/admin/admin.sock"
	conf := string(mustRender(t, st, o)["nginx.conf"])
	guard := "        listen 8443 quic;\n        listen [::]:8443 quic;\n        server_name off.example.com npme.example.com;\n" +
		"        set $npme_host \"\";\n        ssl_reject_handshake on;\n        return 421;\n"
	mustContain(t, "nginx.conf", conf, guard)
	if strings.Count(conf, "return 421;") != 2 { // the guard and the default TLS server
		t.Errorf("want 421 in the guard and the default TLS server:\n%s", conf)
	}

	o.HTTP3 = false
	if conf := string(mustRender(t, st, o)["nginx.conf"]); strings.Contains(conf, "quic") || strings.Count(conf, "return 421;") != 1 {
		t.Errorf("HTTP3=false: want no guard, only the default server's 421:\n%s", conf)
	}
}

func TestRenderACMEAndProto(t *testing.T) {
	h := proxyHost(idA, "10.0.0.5")
	h.Network = hosts.NetworkPolicy{Mode: "local", Deny: "404"}
	rd := proxyHost(idB, "")
	rd.Kind, rd.Proxy = hosts.KindRedirect, nil
	rd.Redirect = &hosts.RedirectConfig{Scheme: "auto", Domain: "example.org", Code: 301}
	rd.Domains = []string{"old.example.com"}
	profiles := []hosts.ProxyProfile{
		{ID: "p1", Name: "p1", Kind: "custom", Header: "X-Forwarded-For", CIDRs: []string{"10.1.0.0/16"}, Enabled: true},
		{ID: "p2", Name: "p2", Kind: "custom", Header: "X-Forwarded-For", CIDRs: []string{"10.2.0.0/16"}, Enabled: true},
		{ID: "p3", Name: "p3", Kind: "custom", Header: "X-Forwarded-For", CIDRs: []string{"10.3.0.0/16"}, Enabled: false},
	}
	f := mustRender(t, hosts.State{Hosts: []hosts.Host{h, rd}, Profiles: profiles}, opts())
	mustContain(t, "proxy host", string(f["http/"+idA+".conf"]),
		"if ($npme_deny_0190ab12_0000_7000_8000_00000000000a) {", "return 404;",
		"proxy_set_header X-Forwarded-Proto $npme_proto;")
	text := string(f["http/"+idA+".conf"])
	if i, j := strings.Index(text, "acme-challenge"), strings.Index(text, "location /"); i < 0 || j < 0 || i > j {
		t.Errorf("ACME location must come before the others:\n%s", text)
	}
	mustContain(t, "redirect", string(f["http/"+idB+".conf"]), "return 301 $npme_proto://example.org;", "location ^~ /.well-known/acme-challenge/ {")
	mustContain(t, "nginx.conf", string(f["nginx.conf"]),
		`map "$npme_net_0190ab12_0000_7000_8000_00000000000a$npme_acme" $npme_deny_0190ab12_0000_7000_8000_00000000000a {`, `"00" 1;`,
		"geo $realip_remote_addr $npme_trusted_proxy {", "10.1.0.0/16 1;", "10.2.0.0/16 1;",
		`map "$npme_trusted_proxy:$http_x_forwarded_proto" $npme_proto {`, `map "$npme_proto:$npme_acme" $npme_need_https {`)
	if strings.Contains(string(f["nginx.conf"]), "10.3.0.0/16") {
		t.Errorf("disabled profile must not be trusted")
	}
}

func TestRenderAdminHost(t *testing.T) {
	h := hosts.Host{
		ID: idA, Name: "admin", Kind: hosts.KindAdmin, Enabled: true, Domains: []string{"npme.example.com"},
		CertificateID: "cert-1", Network: hosts.NetworkPolicy{Mode: "everyone", Deny: "403"},
	}
	o := opts()
	o.AdminSocket = "/tmp/npme/admin.sock"
	st := hosts.State{Hosts: []hosts.Host{h}, ReadyCerts: map[string]bool{"cert-1": true}}
	text := string(mustRender(t, st, o)["http/"+idA+".conf"])
	mustContain(t, "ready admin host", text, "proxy_pass http://unix:/tmp/npme/admin.sock:;", `proxy_set_header X-NPME-Proxied "";`,
		"proxy_set_header X-Forwarded-Host $http_host;",
		"listen 8443 ssl;", "http2 on;", "if ($npme_need_https) {", `add_header Strict-Transport-Security "max-age=63072000" always;`,
		"location ^~ /.well-known/acme-challenge/ {", "location ~ ^/api/v1/(?:import/npm/upload|sites/[^/]+/versions|site-uploads|apps/[^/]+/versions|app-uploads)$ {", "client_max_body_size 256m;",
		"proxy_request_buffering off;", "proxy_read_timeout 600s;",
		"location = /api/v1/backups/upload {", "client_max_body_size 8g;", "proxy_read_timeout 3600s;")
	// an answer of npme (or of a fleet instance it proxies) can never make nginx serve another file
	if n := strings.Count(text, "proxy_ignore_headers X-Accel-Redirect X-Accel-Expires X-Accel-Limit-Rate X-Accel-Charset;"); n != 3 {
		t.Errorf("proxy_ignore_headers in %d admin locations, want 3:\n%s", n, text)
	}
	if strings.Contains(text, "X-NPME-Proxied 1") {
		t.Errorf("admin host must not mark requests as proxied:\n%s", text)
	}

	if strings.Contains(text, "/api/fleet/") {
		t.Errorf("fleet location without FleetSocket:\n%s", text)
	}
	o.FleetSocket = "/tmp/npme/fleet.sock"
	text = string(mustRender(t, st, o)["http/"+idA+".conf"])
	mustContain(t, "admin host with fleet socket", text, "location ~ ^/api/fleet/(?:pair|connect)$ {", "proxy_set_header Upgrade $http_upgrade;", "proxy_pass http://unix:/tmp/npme/fleet.sock:;")
	o.FleetSocket = ""

	st.ReadyCerts = nil
	text = string(mustRender(t, st, o)["http/"+idA+".conf"])
	mustContain(t, "not-ready admin host", text, "return 503;", "listen 8080;", "location ^~ /.well-known/acme-challenge/ {")
	if strings.Contains(text, "proxy_pass") || strings.Contains(text, " ssl") {
		t.Errorf("not-ready admin host must not proxy or listen on HTTPS:\n%s", text)
	}
}

func TestRenderStatusHost(t *testing.T) {
	h := hosts.Host{
		ID: idA, Name: "status", Kind: hosts.KindStatus, Enabled: true, Domains: []string{"status.example.com"},
		Network: hosts.NetworkPolicy{Mode: "everyone", Deny: "403"},
	}
	o := opts()
	o.StatusSocket = "/run/npme/status/status.sock"
	st := hosts.State{Hosts: []hosts.Host{h}}
	text := string(mustRender(t, st, o)["http/"+idA+".conf"])
	mustContain(t, "status host", text, "proxy_pass http://unix:/run/npme/status/status.sock:;", `proxy_set_header X-NPME-Status-Host "`+idA+`";`,
		"limit_except GET HEAD { deny all; }", `proxy_set_header Authorization "";`, `set $npme_host "`+idA+`";`,
		"location ^~ /.well-known/acme-challenge/ {")

	o.StatusSocket = ""
	if _, err := Render(st, o); err == nil || !strings.Contains(err.Error(), "StatusSocket is required") {
		t.Fatalf("Render without StatusSocket: err = %v", err)
	}
}

func TestRenderAccessLog(t *testing.T) {
	px := proxyHost(idA, "10.0.0.5")
	rd := proxyHost(idB, "")
	rd.Kind, rd.Proxy, rd.Domains = hosts.KindRedirect, nil, []string{"old.example.com"}
	rd.Redirect = &hosts.RedirectConfig{Scheme: "auto", Domain: "example.org", Code: 301}
	const idC, idD = "0190ab12-0000-7000-8000-00000000000c", "0190ab12-0000-7000-8000-00000000000d"
	dead := proxyHost(idC, "")
	dead.Kind, dead.Proxy, dead.Domains = hosts.KindDead, nil, []string{"dead.example.com"}
	admin := proxyHost(idD, "")
	admin.Kind, admin.Proxy, admin.Domains, admin.CertificateID = hosts.KindAdmin, nil, []string{"npme.example.com"}, "cert-1"
	st := hosts.State{Hosts: []hosts.Host{px, rd, dead, admin}}

	o := opts()
	o.AccessLogSocket = "/run/npme/log/access.sock"
	f := mustRender(t, st, o)
	conf := string(f["nginx.conf"])
	mustContain(t, "nginx.conf", conf, "log_format npme_json escape=json",
		`"fwd":"$npme_fwd","fwd_ip":"$npme_fwd_ip","blk":"$npme_blk$npme_limited","uab":"$npme_ua_hit"}';`, `map $npme_fwd $npme_fwd_ip { cf $http_cf_connecting_ip; xff $npme_xff_last; default ""; }`,
		"access_log syslog:server=unix:/run/npme/log/access.sock,nohostname,tag=npme npme_json;",
		"large_client_header_buffers 4 32k;", "server_names_hash_bucket_size 512;", `set $npme_host "";`)
	if strings.Contains(conf, "access_log off") {
		t.Errorf("nginx.conf with socket contains access_log off:\n%s", conf)
	}
	for _, id := range []string{idA, idB, idC, idD} {
		text := string(f["http/"+id+".conf"])
		lines := strings.Split(text, "\n")
		i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "    server_name ") })
		if want := `    set $npme_host "` + id + `";`; i < 0 || i+1 >= len(lines) || lines[i+1] != want {
			t.Errorf("host %s: line after server_name is not %q:\n%s", id, want, text)
		}
	}

	mustContain(t, "nginx.conf without socket", string(mustRender(t, st, opts())["nginx.conf"]), "access_log off;")
}

func TestRenderErrorLogAndBlocks(t *testing.T) {
	const idC, idD, idE = "0190ab12-0000-7000-8000-00000000000c", "0190ab12-0000-7000-8000-00000000000d", "0190ab12-0000-7000-8000-00000000000e"
	px := proxyHost(idA, "10.0.0.5")
	px.Network = hosts.NetworkPolicy{Mode: "local", Deny: "403"}
	px.Proxy.BlockExploits = true
	rd := proxyHost(idB, "")
	rd.Kind, rd.Proxy, rd.Domains = hosts.KindRedirect, nil, []string{"old.example.com"}
	rd.Redirect = &hosts.RedirectConfig{Scheme: "auto", Domain: "example.org", Code: 301}
	dead := proxyHost(idC, "")
	dead.Kind, dead.Proxy, dead.Domains = hosts.KindDead, nil, []string{"dead.example.com"}
	status := proxyHost(idD, "")
	status.Kind, status.Proxy, status.Domains = hosts.KindStatus, nil, []string{"status.example.com"}
	admin := proxyHost(idE, "")
	admin.Kind, admin.Proxy, admin.Domains, admin.CertificateID = hosts.KindAdmin, nil, []string{"npme.example.com"}, "cert-1"
	stream := hosts.Host{
		ID: "0190ab12-0000-7000-8000-00000000000f", Name: "db", Kind: hosts.KindStream, Enabled: true,
		Stream:  &hosts.StreamConfig{Port: 5432, Protocol: "tcp", Host: "10.0.0.6", ForwardPort: 5432},
		Network: hosts.NetworkPolicy{Mode: "everyone"},
	}
	st := hosts.State{Hosts: []hosts.Host{px, rd, dead, status, admin, stream}}

	o := opts()
	o.ErrorLogSocket, o.BlockDir, o.StatusSocket = "/run/npme/log/error.sock", "/run/npme/blocks", "/run/npme/status/status.sock"
	o.CrowdSecBlockDir = "/run/npme/blocks-cs"
	o.StreamModule = "/usr/lib/nginx/modules/ngx_stream_module.so"
	f := mustRender(t, st, o)
	conf := string(f["nginx.conf"])
	if n := strings.Count(conf, "error_log stderr warn;"); n != 1 {
		t.Errorf("nginx.conf has %d main error_log lines, want 1:\n%s", n, conf)
	}
	mustContain(t, "nginx.conf", conf,
		"error_log syslog:server=unix:/run/npme/log/error.sock,nohostname,tag=npme_err error;",
		"error_log syslog:server=unix:/run/npme/log/error.sock,nohostname,tag=npme_serr error;")

	// blockFirst checks that the block check is the first "if" of text and is followed by the block source and return 444.
	blockFirst := func(name, text string) {
		t.Helper()
		const check = "if (-f /run/npme/blocks/$remote_addr) {"
		i := strings.Index(text, check)
		if i < 0 || strings.Index(text, "if (") != i {
			t.Errorf("%s: block check is not the first if:\n%s", name, text)
			return
		}
		if rest := strings.Join(strings.Fields(text[i+len(check):]), " "); !strings.HasPrefix(rest, "set $npme_blk scanner; return 444;") {
			t.Errorf("%s: block check is not followed by return 444:\n%s", name, text)
		}
	}
	blockFirst("nginx.conf (default server)", conf)
	for _, id := range []string{idA, idB, idC, idD} {
		blockFirst("host "+id, string(f["http/"+id+".conf"]))
	}
	if text := string(f["http/"+idE+".conf"]); strings.Contains(text, "-f") {
		t.Errorf("admin host contains a block check:\n%s", text)
	}

	// crowdsec: the CrowdSec check comes right after the scanner check, in the same server blocks (P16b G5).
	csAfter := func(name, text string) {
		t.Helper()
		const pair = "if (-f /run/npme/blocks/$remote_addr) { set $npme_blk scanner; return 444; } if (-f /run/npme/blocks-cs/$remote_addr) { set $npme_blk crowdsec; return 444; }"
		if !strings.Contains(strings.Join(strings.Fields(text), " "), pair) {
			t.Errorf("%s: the CrowdSec check does not follow the scanner check:\n%s", name, text)
		}
	}
	csAfter("nginx.conf (default server)", conf)
	for _, id := range []string{idA, idB, idC, idD} {
		csAfter("host "+id, string(f["http/"+id+".conf"]))
	}
	o.CrowdSecBlockDir = ""
	if text := all(mustRender(t, st, o)); strings.Contains(text, "blocks-cs") {
		t.Errorf("without CrowdSecBlockDir the config contains a CrowdSec check")
	}

	o.ErrorLogSocket, o.BlockDir = "", ""
	text := all(mustRender(t, st, o))
	for _, bad := range []string{"-f", "syslog:server=unix:/run/npme/log/error.sock"} {
		if strings.Contains(text, bad) {
			t.Errorf("without ErrorLogSocket and BlockDir the config contains %q", bad)
		}
	}

	o.BlockDir = "/run/npme/my blocks"
	if err := o.Validate(); err == nil {
		t.Errorf("Validate accepted BlockDir with a space")
	}
}

// locationBlocks returns the top-level location blocks of a server file, each from its "location" line to its "}".
func locationBlocks(text string) []string {
	var out []string
	var cur []string
	for _, l := range strings.Split(text, "\n") {
		switch {
		case cur == nil && strings.HasPrefix(l, "    location "):
			cur = []string{l}
		case cur != nil:
			cur = append(cur, l)
			if l == "    }" {
				out = append(out, strings.Join(cur, "\n"))
				cur = nil
			}
		}
	}
	return out
}

func TestRenderSiteHost(t *testing.T) {
	const siteID = "0190ab12-0000-7000-8000-000000000051"
	h := hosts.Host{
		ID: idA, Name: "www", Kind: hosts.KindSite, Enabled: true, Domains: []string{"www.example.test"},
		Site:          &hosts.SiteConfig{SiteID: siteID, SPA: true, CacheAssets: true},
		CertificateID: "cert-1", TLS: hosts.TLSOptions{HSTS: true}, DeployEndpoint: true,
		Network: hosts.NetworkPolicy{Mode: "everyone", Deny: "403"}, Snippet: `add_header X-Frame-Options "DENY";`,
	}
	o := opts()
	o.SitesDir, o.DeploySocket, o.BlockDir = "/data/sites", "/run/npme/deploy/deploy.sock", "/run/npme/blocks"
	st := hosts.State{Hosts: []hosts.Host{h}, ReadyCerts: map[string]bool{"cert-1": true}}
	f := mustRender(t, st, o)
	text := string(f["http/"+idA+".conf"])
	mustContain(t, "spa site", text, "root /data/sites/"+siteID+"/current;", "disable_symlinks on from=$document_root;",
		"absolute_redirect off;", "try_files $uri $uri.html $uri/ /index.html;", "if (-f /run/npme/blocks/$remote_addr)",
		"gzip_static on;", `add_header Strict-Transport-Security "max-age=63072000" always;`,
		"add_header Cache-Control $npme_site_cache;", `add_header X-Frame-Options "DENY";`)

	// headers are added at server level only (an add_header in a location drops the server-level ones, e.g. the
	// snippet's); each location sets the Cache-Control value
	block := func(text, first string) string {
		t.Helper()
		for _, b := range locationBlocks(text) {
			if strings.HasPrefix(b, "    location "+first+" {") {
				if strings.Contains(b, "add_header") {
					t.Errorf("location with add_header:\n%s", b)
				}
				return b
			}
		}
		t.Errorf("no location %s in:\n%s", first, text)
		return ""
	}
	const immutable, noCache = `set $npme_site_cache "public, max-age=31536000, immutable";`, `set $npme_site_cache "no-cache";`
	assetRe := `~ "^/(?:assets|static|_astro)/(?:.+/)?[^/]*[.-](?=[a-z_-]*[0-9A-Z])[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9]+)+$"`
	for first, want := range map[string][]string{
		"^~ /_next/static/":    {immutable, "try_files $uri =404;", `location ~ /\. {`},
		"^~ /_app/immutable/":  {immutable, "try_files $uri =404;", `location ~ /\. {`},
		assetRe:                {immutable, "try_files $uri =404;"},
		"= /index.html":        {noCache, "try_files $uri =404;"},
		"/":                    {noCache},
		`~ /\.(?!well-known/)`: {"return 404;"},
		"= /api/deploy": {`if ($npme_proto != "https") { return 403; }`, "limit_except POST { deny all; }", "auth_basic off;",
			"client_max_body_size 256m;", "proxy_request_buffering off;", `proxy_set_header X-NPME-Proxied "";`,
			"proxy_pass http://unix:/run/npme/deploy/deploy.sock:;"},
	} {
		mustContain(t, "location "+first, block(text, first), want...)
	}

	h.Site = &hosts.SiteConfig{SiteID: siteID, CacheAssets: true}
	st.Hosts = []hosts.Host{h}
	text = string(mustRender(t, st, o)["http/"+idA+".conf"])
	mustContain(t, "non-spa site", text, "try_files $uri $uri.html $uri/ =404;")
	if strings.Contains(text, "location = /index.html") {
		t.Errorf("non-SPA site has location = /index.html:\n%s", text)
	}
	if strings.Count(text, "error_page") != 1 {
		t.Errorf("non-SPA site: want exactly one error_page:\n%s", text)
	}
	for _, b := range locationBlocks(text) {
		if strings.Contains(b, "error_page 404 /404.html;") != strings.HasPrefix(b, "    location / {") {
			t.Errorf("error_page must sit in location / only:\n%s", b)
		}
	}

	h.Site = &hosts.SiteConfig{SiteID: siteID, SPA: true}
	st.Hosts = []hosts.Host{h}
	if text = string(mustRender(t, st, o)["http/"+idA+".conf"]); strings.Contains(text, "immutable") {
		t.Errorf("cache_assets false still caches:\n%s", text)
	}

	px := proxyHost(idB, "10.0.0.5")
	px.CertificateID, px.DeployEndpoint = "cert-1", true
	admin := hosts.Host{
		ID: "0190ab12-0000-7000-8000-00000000000c", Name: "admin", Kind: hosts.KindAdmin, Enabled: true, Domains: []string{"npme.example.test"},
		CertificateID: "cert-1", Network: hosts.NetworkPolicy{Mode: "everyone", Deny: "403"},
	}
	o.AdminSocket = "/run/npme/admin/admin.sock"
	st.Hosts = []hosts.Host{h, px, admin}
	f = mustRender(t, st, o)
	mustContain(t, "proxy host with deploy endpoint", string(f["http/"+idB+".conf"]), "location = /api/deploy {", "proxy_pass http://unix:/run/npme/deploy/deploy.sock:;")
	mustContain(t, "admin host", string(f["http/"+admin.ID+".conf"]), "location ~ ^/api/v1/(?:import/npm/upload|sites/[^/]+/versions|site-uploads|apps/[^/]+/versions|app-uploads)$ {")
	mustContain(t, "nginx.conf", string(f["nginx.conf"]), "application/wasm")

	noDeploy := o
	noDeploy.DeploySocket = ""
	if _, err := Render(hosts.State{Hosts: []hosts.Host{px}, ReadyCerts: st.ReadyCerts}, noDeploy); err == nil || !strings.Contains(err.Error(), "DeploySocket is required") {
		t.Errorf("Render without DeploySocket: err = %v", err)
	}
	noSites := o
	noSites.SitesDir = ""
	if _, err := Render(hosts.State{Hosts: []hosts.Host{h}, ReadyCerts: st.ReadyCerts}, noSites); err == nil || !strings.Contains(err.Error(), "SitesDir is required") {
		t.Errorf("Render without SitesDir: err = %v", err)
	}
}

func TestRenderAppHost(t *testing.T) {
	const appID, vid = "0190ab12-0000-7000-8000-0000000000a1", "0190ab12-0000-7000-8000-0000000000f1"
	h := hosts.Host{
		ID: idA, Name: "shop", Kind: hosts.KindApp, Enabled: true, Domains: []string{"shop.example.test"},
		App: &hosts.AppConfig{AppID: appID, Websockets: true}, Network: hosts.NetworkPolicy{Mode: "everyone", Deny: "403"},
	}
	o := opts()
	o.AppsDir, o.AppMarkerDir = "/data/apps", "/run/npme/apps"
	node := hosts.State{Hosts: []hosts.Host{h}, Apps: map[string]hosts.AppTarget{appID: {Port: 20001, Runtime: "node", VersionID: vid}}}
	text := string(mustRender(t, node, o)["http/"+idA+".conf"])
	mustContain(t, "node app", text, "proxy_pass http://127.0.0.1:20001;", "if (!-f /run/npme/apps/"+appID+".up) { return 503; }",
		"proxy_set_header Upgrade $http_upgrade;", "proxy_set_header X-NPME-Proxied 1;", "proxy_set_header X-Forwarded-Proto $npme_proto;")

	if strings.Contains(text, "client_max_body_size") {
		t.Errorf("node app with the default body size sets client_max_body_size:\n%s", text)
	}
	big := hosts.State{Hosts: []hosts.Host{h}, Apps: map[string]hosts.AppTarget{appID: {Port: 20001, Runtime: "node", VersionID: vid, MaxBodyMB: 200}}}
	mustContain(t, "node app max_body_mb", string(mustRender(t, big, o)["http/"+idA+".conf"]), "client_max_body_size 200m;")

	noWS := h
	noWS.App = &hosts.AppConfig{AppID: appID}
	if text := string(mustRender(t, hosts.State{Hosts: []hosts.Host{noWS}, Apps: node.Apps}, o)["http/"+idA+".conf"]); strings.Contains(text, "Upgrade") {
		t.Errorf("node app without websockets forwards Upgrade:\n%s", text)
	}

	php := hosts.State{Hosts: []hosts.Host{h}, Apps: map[string]hosts.AppTarget{appID: {Port: 20001, Runtime: "php", VersionID: vid, DocumentRoot: "public", UploadMaxMB: 32}}}
	text = string(mustRender(t, php, o)["http/"+idA+".conf"])
	mustContain(t, "php app", text, "root /data/apps/"+appID+"/versions/"+vid+"/app/public;", "disable_symlinks if_not_owner from=/data/apps;",
		"fastcgi_pass 127.0.0.1:20001;", "fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;", "client_max_body_size 32m;",
		"if (!-f /run/npme/apps/"+appID+".up) { return 503; }", "try_files $uri =404;", `location ~ /\.(?!well-known/) {`)
	if strings.Contains(text, "proxy_pass") {
		t.Errorf("php app proxies:\n%s", text)
	}

	for name, st := range map[string]hosts.State{
		"port 0":     {Hosts: []hosts.Host{h}, Apps: map[string]hosts.AppTarget{appID: {Runtime: "node", VersionID: vid}}},
		"no version": {Hosts: []hosts.Host{h}, Apps: map[string]hosts.AppTarget{appID: {Port: 20001, Runtime: "php", DocumentRoot: "public", UploadMaxMB: 32}}},
	} {
		text = string(mustRender(t, st, o)["http/"+idA+".conf"])
		mustContain(t, name, text, "return 503;")
		if strings.Contains(text, "proxy_pass") || strings.Contains(text, "fastcgi_pass") || strings.Contains(text, "/versions/") {
			t.Errorf("%s: app without a running instance is served:\n%s", name, text)
		}
	}

	admin := hosts.Host{
		ID: idB, Name: "admin", Kind: hosts.KindAdmin, Enabled: true, Domains: []string{"npme.example.test"},
		CertificateID: "cert-1", Network: hosts.NetworkPolicy{Mode: "everyone", Deny: "403"},
	}
	o.AdminSocket = "/run/npme/admin/admin.sock"
	f := mustRender(t, hosts.State{Hosts: []hosts.Host{admin}, ReadyCerts: map[string]bool{"cert-1": true}}, o)
	mustContain(t, "admin host", string(f["http/"+idB+".conf"]), "apps/[^/]+/versions|app-uploads")

	noApps := o
	noApps.AppsDir = ""
	if _, err := Render(node, noApps); err == nil || !strings.Contains(err.Error(), "AppsDir is required for an app host") {
		t.Errorf("Render without AppsDir: err = %v", err)
	}
}

func TestRenderPreviewHosts(t *testing.T) {
	const siteID, appID, phpID = "0190ab12-0000-7000-8000-000000000051", "0190ab12-0000-7000-8000-0000000000a1", "0190ab12-0000-7000-8000-0000000000a2"
	const vid = "0190ab12-0000-7000-8000-0000000000f1"
	o := opts()
	o.SitesDir, o.DeploySocket, o.AppsDir, o.AppMarkerDir = "/data/sites", "/run/npme/deploy/deploy.sock", "/data/apps", "/run/npme/apps"
	local := hosts.NetworkPolicy{Mode: "local", Deny: "403"}
	site := hosts.Host{ID: idA, Name: "previews", Kind: hosts.KindSite, Enabled: true, Domains: []string{"*.preview.example.test"},
		Site: &hosts.SiteConfig{SiteID: siteID, SPA: true, Previews: true}, Network: local}
	node := hosts.Host{ID: idB, Name: "node previews", Kind: hosts.KindApp, Enabled: true, Domains: []string{"*.node.example.test"},
		App: &hosts.AppConfig{AppID: appID, Websockets: true, Previews: true}, Network: local}
	php := hosts.Host{ID: "0190ab12-0000-7000-8000-00000000000c", Name: "php previews", Kind: hosts.KindApp, Enabled: true,
		Domains: []string{"*.php.example.test"}, App: &hosts.AppConfig{AppID: phpID, Previews: true}, Network: local}
	previews := []hosts.AppPreview{{Slug: "feat", Port: 20011, VersionID: vid}, {Slug: "fix-a", Port: 20012, VersionID: vid}}
	st := hosts.State{Hosts: []hosts.Host{site, node, php}, Apps: map[string]hosts.AppTarget{
		appID: {Port: 20001, Runtime: "node", VersionID: vid, Previews: previews},
		phpID: {Runtime: "php", DocumentRoot: "public", UploadMaxMB: 32, Previews: previews}, // production not running
	}}
	f := mustRender(t, st, o)

	pv := "$npme_pv_" + strings.ReplaceAll(idA, "-", "")
	text := string(f["http/"+idA+".conf"])
	mustContain(t, "site preview host", text, "map $host "+pv+" {", `\.preview\.example\.test$" $pv;`, `default "-";`,
		"root /data/sites/"+siteID+"/previews/"+pv+";", "disable_symlinks on from=$document_root;")
	if strings.Index(text, "map $host") > strings.Index(text, "server {") {
		t.Errorf("site preview host: the map must come before the server block:\n%s", text)
	}

	pv, port := "$npme_pv_"+strings.ReplaceAll(idB, "-", ""), "$npme_pvport_"+strings.ReplaceAll(idB, "-", "")
	text = string(f["http/"+idB+".conf"])
	mustContain(t, "node preview host", text, "map "+pv+" "+port+" {", `"feat" 20011;`, `"fix-a" 20012;`, `default "";`,
		`if (`+port+` = "") { return 404; }`, "if (!-f /run/npme/apps/"+appID+"~"+pv+".up) { return 503; }",
		"proxy_pass http://127.0.0.1:"+port+";", "proxy_set_header X-NPME-Proxied 1;")
	if strings.Contains(text, "20001") {
		t.Errorf("node preview host serves the production instance:\n%s", text)
	}

	hex := strings.ReplaceAll(php.ID, "-", "")
	text = string(f["http/"+php.ID+".conf"])
	mustContain(t, "php preview host", text, "map $npme_pv_"+hex+" $npme_pvroot_"+hex+" {",
		`"feat" "/data/apps/`+phpID+`/previews/feat/versions/`+vid+`/app/public";`, "root $npme_pvroot_"+hex+";",
		"disable_symlinks if_not_owner from=/data/apps;", "fastcgi_pass 127.0.0.1:$npme_pvport_"+hex+";",
		`if ($npme_pvport_`+hex+` = "") { return 404; }`, "if (!-f /run/npme/apps/"+phpID+"~$npme_pv_"+hex+".up) { return 503; }")

	// an invalid slug never reaches the config
	bad := st
	bad.Apps = map[string]hosts.AppTarget{appID: {Runtime: "node", Previews: []hosts.AppPreview{{Slug: `x" 1; }`, Port: 20011, VersionID: vid}}}}
	bad.Hosts = []hosts.Host{node}
	if _, err := Render(bad, o); !errors.Is(err, hosts.ErrInvalid) {
		t.Errorf("Render with an invalid slug: err = %v, want ErrInvalid", err)
	}

	// the git webhook location sits next to the deploy location of a host with a deploy endpoint
	dep := hosts.Host{ID: idA, Name: "www", Kind: hosts.KindSite, Enabled: true, Domains: []string{"www.example.test"},
		Site: &hosts.SiteConfig{SiteID: siteID}, CertificateID: "cert-1", DeployEndpoint: true, Network: local}
	text = string(mustRender(t, hosts.State{Hosts: []hosts.Host{dep}, ReadyCerts: map[string]bool{"cert-1": true}}, o)["http/"+idA+".conf"])
	hookBlock := func(text string) string {
		for _, b := range locationBlocks(text) {
			if strings.HasPrefix(b, "    location ^~ /api/hooks/git/ {") {
				return b
			}
		}
		return ""
	}
	mustContain(t, "hooks location", hookBlock(text), `        location ~ "^/api/hooks/git/[A-Za-z0-9_-]{22}$" {`,
		`if ($npme_proto != "https") { return 403; }`, "limit_except POST { deny all; }", "auth_basic off;",
		"client_max_body_size 5m;", `proxy_set_header X-NPME-Proxied "";`, "proxy_pass http://unix:/run/npme/deploy/deploy.sock:;",
		"        return 404;")

	// a cached proxy host renders custom locations as ^~ prefixes: /api must not catch the hooks (longest prefix wins)
	px := proxyHost(idB, "10.0.0.5")
	px.CertificateID, px.DeployEndpoint = "cert-1", true
	px.Proxy.Caching, px.Proxy.Locations = true, []hosts.Location{{Path: "/api"}}
	text = string(mustRender(t, hosts.State{Hosts: []hosts.Host{px}, ReadyCerts: map[string]bool{"cert-1": true}}, o)["http/"+idB+".conf"])
	mustContain(t, "cached proxy host", text, "location ^~ /api {")
	mustContain(t, "cached proxy host hooks location", hookBlock(text), "proxy_pass http://unix:/run/npme/deploy/deploy.sock:;")
}

func TestRenderSecurityHeaders(t *testing.T) {
	const appID, vid, siteID = "0190ab12-0000-7000-8000-0000000000a1", "0190ab12-0000-7000-8000-0000000000f1", "0190ab12-0000-7000-8000-000000000051"
	basic := []string{`add_header X-Content-Type-Options "nosniff" always;`, `add_header X-Frame-Options "SAMEORIGIN" always;`,
		`add_header Referrer-Policy "strict-origin-when-cross-origin" always;`}
	strict := []string{`add_header X-Content-Type-Options "nosniff" always;`, `add_header X-Frame-Options "DENY" always;`,
		`add_header Referrer-Policy "no-referrer" always;`,
		`add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=(), usb=()" always;`,
		`add_header Cross-Origin-Opener-Policy "same-origin" always;`, `add_header X-Permitted-Cross-Domain-Policies "none" always;`}

	proxy := proxyHost(idA, "10.0.0.5")
	proxy.SecurityHeaders = "basic"
	proxy.Proxy.Caching, proxy.Proxy.Locations = true, []hosts.Location{{Path: "/api"}}
	site := hosts.Host{
		ID: idB, Name: "www", Kind: hosts.KindSite, Enabled: true, Domains: []string{"www.example.test"}, SecurityHeaders: "strict",
		Site: &hosts.SiteConfig{SiteID: siteID, SPA: true, CacheAssets: true}, Network: hosts.NetworkPolicy{Mode: "everyone", Deny: "403"},
	}
	const phpHost = "0190ab12-0000-7000-8000-00000000000c"
	php := hosts.Host{
		ID: phpHost, Name: "shop", Kind: hosts.KindApp, Enabled: true, Domains: []string{"shop.example.test"}, SecurityHeaders: "strict",
		App: &hosts.AppConfig{AppID: appID}, Network: hosts.NetworkPolicy{Mode: "everyone", Deny: "403"},
	}
	o := opts()
	o.SitesDir, o.AppsDir, o.AppMarkerDir = "/data/sites", "/data/apps", "/run/npme/apps"
	f := mustRender(t, hosts.State{Hosts: []hosts.Host{proxy, site, php},
		Apps: map[string]hosts.AppTarget{appID: {Port: 20001, Runtime: "php", VersionID: vid, DocumentRoot: "public", UploadMaxMB: 32}}}, o)

	text := string(f["http/"+idA+".conf"])
	mustContain(t, "basic proxy", text, append(basic, "proxy_hide_header X-Frame-Options;", "proxy_hide_header Referrer-Policy;")...)
	if strings.Contains(text, "Permissions-Policy") {
		t.Errorf("basic proxy sends a strict header:\n%s", text)
	}
	text = string(f["http/"+idB+".conf"])
	mustContain(t, "strict site", text, strict...)
	if strings.Contains(text, "proxy_hide_header") || strings.Contains(text, "fastcgi_hide_header") {
		t.Errorf("site hides upstream headers:\n%s", text)
	}
	text = string(f["http/"+phpHost+".conf"])
	mustContain(t, "strict php app", text, append(strict, "fastcgi_hide_header X-Frame-Options;", "fastcgi_hide_header Cross-Origin-Opener-Policy;",
		"fastcgi_param HTTP_X_FORWARDED_FOR $proxy_add_x_forwarded_for;")...)
	if strings.Contains(text, "proxy_hide_header") {
		t.Errorf("php app hides proxy headers:\n%s", text)
	}

	none := proxyHost(idA, "10.0.0.5")
	if text := all(mustRender(t, hosts.State{Hosts: []hosts.Host{none}}, o)); strings.Contains(text, "X-Content-Type-Options") || strings.Contains(text, "_hide_header") {
		t.Errorf("host without security headers sends them:\n%s", text)
	}

	// a header added in a location drops every server-level add_header of that request (nginx inheritance)
	for name, c := range f {
		for _, b := range locationBlocks(string(c)) {
			if strings.Contains(b, "add_header") {
				t.Errorf("%s: location with add_header:\n%s", name, b)
			}
		}
	}
}

// With the user-agent file every non-admin server answers 444 for a blocked user agent after the address checks and
// names the block source; the admin host and the HTTPS default server have no user-agent check; every server starts
// with an empty block source.
func TestUABlockRender(t *testing.T) {
	px := proxyHost(idA, "10.0.0.5")
	admin := proxyHost(idB, "")
	admin.Kind, admin.Proxy, admin.Domains, admin.CertificateID = hosts.KindAdmin, nil, []string{"npme.example.com"}, "cert-1"
	st := hosts.State{Hosts: []hosts.Host{px, admin}, ReadyCerts: map[string]bool{"cert-1": true}}
	o := opts()
	o.AdminSocket, o.BlockDir, o.CrowdSecBlockDir = "/run/npme/admin.sock", "/run/npme/blocks", "/run/npme/blocks-cs"
	o.BlockNetFile, o.UABlockFile, o.HTTP3 = "/run/npme/blocks-net.conf", "/run/npme/blocks-ua.conf", true
	f := mustRender(t, st, o)
	conf := string(f["nginx.conf"])
	mustContain(t, "nginx.conf", conf, "include /run/npme/blocks-ua.conf;",
		`map $uri $npme_ua_exempt { ~^/\.well-known/acme-challenge/ 1; ~^/api/deploy$ 1; ~^/api/hooks/git/ 1; ~^/api/fleet/ 1; default 0; }`,
		`map "$npme_ua_exempt:$npme_ua_match" $npme_ua_hit { "~^0:(?<npme_uam>.+)$" $npme_uam; default ""; }`,
		`"fwd_ip":"$npme_fwd_ip","blk":"$npme_blk$npme_limited","uab":"$npme_ua_hit"}';`)

	flat := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	checks := "if (-f /run/npme/blocks/$remote_addr) { set $npme_blk scanner; return 444; } " +
		"if (-f /run/npme/blocks-cs/$remote_addr) { set $npme_blk crowdsec; return 444; } " +
		"if ($npme_block_net) { set $npme_blk $npme_block_net; return 444; } " +
		"if ($npme_ua_hit) { set $npme_blk ua; return 444; }"
	proxy := string(f["http/"+idA+".conf"])
	if !strings.Contains(flat(proxy), checks) {
		t.Errorf("proxy host lacks the block checks in order:\n%s", proxy)
	}
	if text := string(f["http/"+idB+".conf"]); strings.Contains(text, "npme_ua_hit") || strings.Contains(text, "return 444") {
		t.Errorf("admin host has a block check:\n%s", text)
	}
	i := strings.Index(conf, "listen 8443 ssl default_server;")
	if i < 0 || !strings.Contains(flat(conf[:i]), checks) {
		t.Errorf("HTTP default server lacks the block checks:\n%s", conf)
	}
	if strings.Count(conf, "npme_blk ua;") != 1 || strings.Count(conf, "return 444;") != 4 {
		t.Errorf("the HTTPS default server or the HTTP/3 guard has a block check:\n%s", conf)
	}

	// every HTTP server block starts with the empty block source
	starts := regexp.MustCompile(`server \{\n\s*set \$npme_blk "";\n`)
	for name, content := range f {
		text := string(content)
		if n, m := strings.Count(text, "server {"), len(starts.FindAllString(text, -1)); n != m {
			t.Errorf("%s: %d server blocks, %d start with set $npme_blk:\n%s", name, n, m, text)
		}
	}
	if n := len(starts.FindAllString(conf, -1)); n != 3 { // both default servers and the HTTP/3 guard
		t.Errorf("nginx.conf: %d server blocks start with set $npme_blk, want 3", n)
	}

	// without the user-agent file: no map, no check, the log field stays empty
	o.UABlockFile = ""
	f = mustRender(t, st, o)
	if text := all(f); strings.Contains(text, "npme_ua_match") || strings.Contains(text, "if ($npme_ua_hit)") {
		t.Errorf("user-agent check without UABlockFile:\n%s", text)
	}
	mustContain(t, "nginx.conf", string(f["nginx.conf"]), `map "" $npme_ua_hit { default ""; }`)
}

// TestLimitsRender: the DoS limits render per host from the global defaults and the host's inherit/off/own settings.
func TestLimitsRender(t *testing.T) {
	const idC, idD, idE = "0190ab12-0000-7000-8000-00000000000c", "0190ab12-0000-7000-8000-00000000000d",
		"0190ab12-0000-7000-8000-00000000000e"
	px := proxyHost(idA, "10.0.0.5")
	px.Proxy.Locations, px.DeployEndpoint, px.CertificateID = []hosts.Location{{Path: "/api"}}, true, "cert-1"
	site := proxyHost(idB, "")
	site.Kind, site.Proxy, site.Domains = hosts.KindSite, nil, []string{"site.example.com"}
	site.Site = &hosts.SiteConfig{SiteID: "0190ab12-0000-7000-8000-000000000051"}
	app := proxyHost(idC, "")
	app.Kind, app.Proxy, app.Domains = hosts.KindApp, nil, []string{"app2.example.com"}
	app.App = &hosts.AppConfig{AppID: "0190ab12-0000-7000-8000-0000000000a1"}
	admin := proxyHost(idD, "")
	admin.Kind, admin.Proxy, admin.Domains, admin.CertificateID = hosts.KindAdmin, nil, []string{"npme.example.com"}, "cert-1"
	status := proxyHost(idE, "")
	status.Kind, status.Proxy, status.Domains = hosts.KindStatus, nil, []string{"status.example.com"}
	st := hosts.State{Hosts: []hosts.Host{px, site, app, admin, status}, ReadyCerts: map[string]bool{"cert-1": true},
		Apps:   map[string]hosts.AppTarget{app.App.AppID: {Port: 20001, Runtime: "node", VersionID: "0190ab12-0000-7000-8000-0000000000f1"}},
		Limits: Limits{Enabled: true, Rate: 50, Burst: 1000}}
	o := opts()
	o.AdminSocket, o.StatusSocket, o.SitesDir, o.DeploySocket = "/run/npme/admin.sock", "/run/npme/status.sock", "/data/sites", "/run/npme/deploy.sock"
	o.AppsDir, o.AppMarkerDir, o.RateExemptFile = "/data/apps", "/run/npme/apps", "/run/npme/ratelimit-exempt.conf"
	render := func(st hosts.State) Files {
		t.Helper()
		return mustRender(t, st, o)
	}
	file := func(f Files, id string) string { return string(f["http/"+id+".conf"]) }
	const rate50 = "limit_req zone=npme_rl_50 burst=1000 nodelay;"

	// default: one zone of the shared rate on proxy, site and app hosts and the plain-HTTP default server
	f := render(st)
	conf := string(f["nginx.conf"])
	mustContain(t, "nginx.conf", conf, "include /run/npme/ratelimit-exempt.conf;",
		`map $npme_rl_exempt $npme_rl_addr { 1 ""; default $binary_remote_addr; }`,
		`limit_req_zone $npme_rl_key zone=npme_rl_50:20m rate=50r/s;`, "limit_req_status 429;", "limit_conn_status 503;",
		`map "$limit_req_status:$limit_conn_status" $npme_limited { ~^REJECTED: rate; ~:REJECTED$ conn; default ""; }`,
		`map $limit_req_status $npme_retry_after { REJECTED 1; default ""; }`, `"blk":"$npme_blk$npme_limited"`)
	if n := strings.Count(conf, "limit_req_zone"); n != 1 {
		t.Errorf("nginx.conf: %d limit_req_zone, want 1:\n%s", n, conf)
	}
	if i := strings.Index(conf, "listen 8443 ssl default_server;"); i < 0 || !strings.Contains(conf[:i], rate50) || strings.Contains(conf[i:], "limit_req ") {
		t.Errorf("the plain-HTTP default server (only) has the shared rate:\n%s", conf)
	}
	for _, id := range []string{idA, idB, idC} {
		text := file(f, id)
		mustContain(t, id, text, rate50, "add_header Retry-After $npme_retry_after always;", `set $npme_hid "`+id+`";`)
		if strings.Contains(text, "limit_conn") {
			t.Errorf("%s: connection limits without a setting:\n%s", id, text)
		}
	}
	for _, id := range []string{idD, idE} {
		if text := file(f, id); strings.Contains(text, "limit_req") || strings.Contains(text, "Retry-After") {
			t.Errorf("%s (admin/status) is limited:\n%s", id, text)
		}
	}

	// own rate 5 → a second zone; mode off → no limit_req on that host
	own, off := st, st
	own.Hosts = slices.Clone(st.Hosts)
	own.Hosts[1].Limits.Rate = hosts.LimitSetting{Mode: hosts.LimitOwn, Value: 5, Burst: 2}
	f = render(own)
	mustContain(t, "nginx.conf", string(f["nginx.conf"]), "zone=npme_rl_5:20m rate=5r/s;", "zone=npme_rl_50:20m rate=50r/s;")
	mustContain(t, "site", file(f, idB), "limit_req zone=npme_rl_5 burst=2 nodelay;")
	own.Hosts[1].Limits.Rate.Burst = 0 // nginx refuses "burst=0": no burst at all
	mustContain(t, "site", file(render(own), idB), "limit_req zone=npme_rl_5;")
	off.Hosts = slices.Clone(st.Hosts)
	off.Hosts[0].Limits.Rate = hosts.LimitSetting{Mode: hosts.LimitOff}
	f = render(off)
	if text := file(f, idA); strings.Contains(text, "limit_req") {
		t.Errorf("mode off renders a limit_req:\n%s", text)
	}

	// a global upstream concurrency of 20 is inherited only in the proxied locations; own 5 wins; off drops it
	conc := st
	conc.Limits.UpstreamConcurrency = 20
	f = render(conc)
	text := file(f, idA)
	if n := strings.Count(text, "limit_conn npme_conn_host 20;"); n != 2 { // location / and /api
		t.Errorf("proxy host: %d upstream limits, want 2 (the proxied locations):\n%s", n, text)
	}
	for _, b := range locationBlocks(text) {
		if (strings.Contains(b, "acme-challenge") || strings.Contains(b, "/api/deploy") || strings.Contains(b, "/api/hooks/git/")) && strings.Contains(b, "limit_conn") {
			t.Errorf("an ACME/deploy/git hook location has the upstream limit:\n%s", b)
		}
	}
	mustContain(t, "nginx.conf", string(f["nginx.conf"]), "limit_conn_zone $npme_hid zone=npme_conn_host:1m;")
	mustContain(t, "app", file(f, idC), "limit_conn npme_conn_host 20;")
	if strings.Contains(file(f, idB), "limit_conn") {
		t.Errorf("a site host has an upstream limit:\n%s", file(f, idB))
	}
	conc.Hosts = slices.Clone(st.Hosts)
	conc.Hosts[0].Limits.UpstreamConcurrency = hosts.LimitSetting{Mode: hosts.LimitOwn, Value: 5}
	conc.Hosts[2].Limits.UpstreamConcurrency = hosts.LimitSetting{Mode: hosts.LimitOff}
	f = render(conc)
	if text := file(f, idA); strings.Count(text, "limit_conn npme_conn_host 5;") != 2 || strings.Contains(text, "npme_conn_host 20") {
		t.Errorf("own concurrency 5 does not win:\n%s", text)
	}
	if text := file(f, idC); strings.Contains(text, "limit_conn") {
		t.Errorf("concurrency off renders a limit:\n%s", text)
	}

	// the total: a zone keyed by address only and a second limit_req in every limited server, also with the rate off
	tot := off
	tot.Limits.Total, tot.Limits.TotalRate, tot.Limits.TotalBurst = true, 200, 2000
	f = render(tot)
	conf = string(f["nginx.conf"])
	mustContain(t, "nginx.conf", conf, "limit_req_zone $npme_rl_addr zone=npme_rl_total:20m rate=200r/s;")
	const total = "limit_req zone=npme_rl_total burst=2000 nodelay;"
	if i := strings.Index(conf, "listen 8443 ssl default_server;"); i < 0 || !strings.Contains(conf[:i], total) {
		t.Errorf("the plain-HTTP default server lacks the total:\n%s", conf)
	}
	for _, id := range []string{idA, idB, idC} {
		mustContain(t, id, file(f, id), total, "add_header Retry-After $npme_retry_after always;")
	}
	if text := file(f, idA); strings.Contains(text, "npme_rl_50") {
		t.Errorf("rate off still uses the shared rate:\n%s", text)
	}
	if text := file(f, idD) + file(f, idE); strings.Contains(text, "npme_rl_total") {
		t.Errorf("admin or status host has the total:\n%s", text)
	}

	// nothing in use: no zone, the log field map stays
	none := st
	none.Limits = Limits{}
	f = render(none)
	if text := all(f); strings.Contains(text, "limit_req") || strings.Contains(text, "limit_conn") || strings.Contains(text, "ratelimit-exempt") {
		t.Errorf("limits without a limit in use:\n%s", text)
	}
	mustContain(t, "nginx.conf", string(f["nginx.conf"]), `map "" $npme_limited { default ""; }`)

	// 17 distinct rates (16 own + the shared one) → 422
	many := st
	many.Hosts = slices.Clone(st.Hosts)
	for i := range 16 {
		h := proxyHost(fmt.Sprintf("0190ab12-0000-7000-8000-0000000001%02d", i), "10.0.0.5")
		h.Domains = []string{fmt.Sprintf("r%d.example.com", i)}
		h.Limits.Rate = hosts.LimitSetting{Mode: hosts.LimitOwn, Value: 100 + i}
		many.Hosts = append(many.Hosts, h)
	}
	_, err := Render(many, o)
	var ve *hosts.ValidationError
	if !errors.As(err, &ve) || !strings.Contains(ve.Reason, "Too many different request rates") {
		t.Fatalf("17 rates: err = %v, want a ValidationError about too many rates", err)
	}
	many.Hosts = many.Hosts[:len(many.Hosts)-1] // 16 rates are fine
	if _, err := Render(many, o); err != nil {
		t.Fatalf("16 rates: %v", err)
	}
}

// TestHoneypotRender: a honeypot host has the block checks, the ACME location and its fixed answer; no QUIC listen,
// no Alt-Svc, no redirect, no captcha, AppSec, limits or upstream.
func TestHoneypotRender(t *testing.T) {
	hp := hosts.Host{ID: idA, Name: "trap", Kind: hosts.KindHoneypot, Enabled: true, Domains: []string{"trap.example.com"},
		CertificateID: "cert-1", TLS: hosts.TLSOptions{HTTP2: true}, Network: hosts.NetworkPolicy{Mode: "everyone", Deny: "403"},
		Honeypot: &hosts.HoneypotConfig{Response: hosts.HoneypotClose, Ban: hosts.HoneypotBanRule}}
	st := hosts.State{Hosts: []hosts.Host{hp}, ReadyCerts: map[string]bool{"cert-1": true},
		Limits: hosts.GlobalLimits{Enabled: true, Rate: 50, Burst: 100, ConnPerAddress: 10, Total: true, TotalRate: 200, TotalBurst: 2000}}
	o := opts()
	o.BlockDir, o.CrowdSecBlockDir, o.BlockNetFile, o.UABlockFile = "/run/npme/blocks", "/run/npme/blocks-cs", "/run/npme/blocks-net.conf", "/run/npme/blocks-ua.conf"
	o.CaptchaDir, o.CaptchaSocket, o.HTTP3 = "/run/npme/blocks-captcha", "/run/npme/captcha/captcha.sock", true
	f := mustRender(t, st, o)
	text := string(f["http/"+idA+".conf"])
	flat := strings.Join(strings.Fields(text), " ")
	mustContain(t, "honeypot", flat, `set $npme_blk "";`, `set $npme_hid "`+idA+`";`, `set $npme_host "`+idA+`";`,
		"server_name trap.example.com;", "listen 8080;", "listen 8443 ssl;", "http2 on;",
		"if (-f /run/npme/blocks/$remote_addr) { set $npme_blk scanner; return 444; }",
		"if (-f /run/npme/blocks-cs/$remote_addr) { set $npme_blk crowdsec; return 444; }",
		"if ($npme_ua_hit) { set $npme_blk ua; return 444; }",
		"location ^~ /.well-known/acme-challenge/ {", "root /data/acme;",
		"location / { return 444; }")
	for _, bad := range []string{"quic", "Alt-Svc", "npme_need_https", "Strict-Transport-Security", "npme-captcha", "auth_request",
		"limit_req", "limit_conn", "proxy_pass", "X-NPME-Proxied"} {
		if strings.Contains(text, bad) {
			t.Errorf("honeypot renders %q:\n%s", bad, text)
		}
	}
	// the QUIC guard lists the honeypot's domain (no QUIC listen of its own)
	mustContain(t, "nginx.conf", string(f["nginx.conf"]), "trap.example.com")

	hp.Honeypot.Response = hosts.HoneypotItWorks
	st.Hosts = []hosts.Host{hp}
	mustContain(t, "it_works", strings.Join(strings.Fields(string(mustRender(t, st, o)["http/"+idA+".conf"])), " "),
		`location / { default_type text/html; return 200 "<html><body><h1>It works!</h1></body></html>"; }`)
	hp.Honeypot.Response = hosts.HoneypotNotFound
	st.Hosts = []hosts.Host{hp}
	mustContain(t, "not_found", strings.Join(strings.Fields(string(mustRender(t, st, o)["http/"+idA+".conf"])), " "),
		"location / { return 404; }")
}
