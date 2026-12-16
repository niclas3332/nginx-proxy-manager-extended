package analytics

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

const testJSON = `{"msec":"1765886400.123","host_id":"h1","host":"example.com","method":"GET","uri":"/a?b=1",` +
	`"status":"200","proto":"HTTP/1.1","bytes_sent":"512","request_length":"80","request_time":"0.015",` +
	`"upstream_time":"0.010","upstream_addr":"10.0.0.2:80","upstream_status":"200","remote_addr":"203.0.113.7",` +
	`"realip_remote_addr":"203.0.113.7","ua":"a\u0000b","referer":"","tls":"TLSv1.3","cache":"","request_id":"abc",` +
	`"cf_ray":"","cf_country":"","trusted_proxy":"0"}`

func TestParseDatagram(t *testing.T) {
	l, err := ParseDatagram([]byte("<190>Dec 16 12:00:00 npme: " + testJSON))
	if err != nil {
		t.Fatal(err)
	}
	if l.Msec != "1765886400.123" || l.HostID != "h1" || l.URI != "/a?b=1" || l.UpstreamAddr != "10.0.0.2:80" || l.TrustedProxy != "0" {
		t.Fatalf("fields: %+v", l)
	}
	if _, err := ParseDatagram([]byte("<190>Dec  6 12:00:00 other: " + testJSON)); err == nil {
		t.Fatal("other tag accepted")
	}
	if _, err := ParseDatagram([]byte("<190>Dec 16 12:00:00 npme: " + testJSON[:60])); err == nil {
		t.Fatal("cut-off JSON accepted")
	}

	r, err := Normalize(l, &Snapshot{})
	if err != nil {
		t.Fatal(err)
	}
	if r.UA != "ab" || r.TS != 1765886400123 {
		t.Fatalf("UA %q TS %d", r.UA, r.TS)
	}
	bad := strings.Replace(testJSON, `"ua":"a\u0000b"`, "\"ua\":\"x\xffy\"", 1)
	l, err = ParseDatagram([]byte("<190>Dec  6 12:00:00 npme: " + bad))
	if err != nil {
		t.Fatal(err)
	}
	if r, err = Normalize(l, nil); err != nil || r.UA != "x�y" {
		t.Fatalf("invalid UTF-8: %q %v", r.UA, err)
	}
}

func TestStripQuery(t *testing.T) {
	for in, want := range map[string]string{
		"a=1&token=x&b=2":     "a=1&b=2",
		"Password=1":          "",
		"%74oken=x&c":         "c",
		"api_key=1&x=2&jwt=3": "x=2",
		"a=1;token=x&b=2;c=3": "a=1&b=2;c=3",
		"":                    "",
	} {
		if got := StripQuery(in); got != want {
			t.Errorf("StripQuery(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalize(t *testing.T) {
	s := &Snapshot{Hosts: map[string]HostInfo{"h1": {Domains: []string{"*.example.com", "example.com"}}}}
	base, err := ParseDatagram([]byte("<190>Dec 16 12:00:00 npme: " + testJSON))
	if err != nil {
		t.Fatal(err)
	}
	norm := func(edit func(*Line)) Request {
		t.Helper()
		l := base
		edit(&l)
		r, err := Normalize(l, s)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for host, want := range map[string]string{"a.b.example.com": "a.b.example.com", "Example.COM:8080": "example.com", "other.org": "*.example.com"} {
		if r := norm(func(l *Line) { l.Host = host }); r.Domain != want {
			t.Errorf("host %q: domain %q, want %q", host, r.Domain, want)
		}
	}
	if r := norm(func(l *Line) { l.HostID = "" }); r.Domain != "_" {
		t.Errorf("empty host ID: domain %q", r.Domain)
	}
	r := norm(func(l *Line) { l.UpstreamTime, l.UpstreamStatus = "0.002, 0.010", "502, 200" })
	if r.UpstreamMS != 10 || r.UpstreamStatus != 200 || r.UpstreamError {
		t.Errorf("upstream: %d ms, status %d, error %v", r.UpstreamMS, r.UpstreamStatus, r.UpstreamError)
	}
	if r := norm(func(l *Line) { l.CFRay = "8a1b" }); r.CFRay != "" {
		t.Errorf("untrusted cf_ray kept: %q", r.CFRay)
	}
	if r := norm(func(l *Line) { l.CFRay, l.TrustedProxy = "8a1b", "1" }); r.CFRay != "8a1b" {
		t.Errorf("trusted cf_ray: %q", r.CFRay)
	}
	if r := norm(func(l *Line) { l.URI = "/app;JSESSIONID=abc/x;v=1?q=1" }); r.Path != "/app/x;v=1" || r.Query != "q=1" {
		t.Errorf("path parameters: path %q query %q", r.Path, r.Query)
	}
	r = norm(func(l *Line) { l.Referer = "https://x.org/p?token=a&q=1" })
	if r.Referrer != "https://x.org/p?q=1" || r.ReferrerDomain != "x.org" {
		t.Errorf("referrer %q domain %q", r.Referrer, r.ReferrerDomain)
	}
}

func TestWildcardDomainCap(t *testing.T) {
	s := &Snapshot{Hosts: map[string]HostInfo{"h1": {Domains: []string{"*.example.com"}}}, caps: newWildcardCap()}
	day := int64(1765843200000) // 2025-12-16 00:00 UTC
	for i := range wildcardDomainsPerDay {
		if d := fmt.Sprintf("a%d.example.com", i); s.Domain("h1", d, day) != d {
			t.Fatalf("domain %d of the day not stored as itself", i)
		}
	}
	for host, want := range map[string]string{"new.example.com": "*.example.com", "a0.example.com": "a0.example.com"} {
		if got := s.Domain("h1", host, day+1); got != want {
			t.Errorf("after the cap: %s → %q, want %q", host, got, want)
		}
	}
	if got := s.Domain("h1", "new.example.com", day+dayMS); got != "new.example.com" {
		t.Errorf("next day: %q", got)
	}
}

func TestTruncateIPAndUA(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.77":    "203.0.113.0/24",
		"2001:db8:1:2::5": "2001:db8:1::/48",
		"::ffff:1.2.3.4":  "1.2.3.0/24",
	} {
		if got := TruncateIP(netip.MustParseAddr(in)); got != want {
			t.Errorf("TruncateIP(%s) = %s, want %s", in, got, want)
		}
	}
	for _, ua := range []string{"", "curl/8.5"} {
		if c := ClassifyUA(ua); !c.Bot || c.Device != "bot" {
			t.Errorf("ClassifyUA(%q) = %+v, want bot", ua, c)
		}
	}
	c := ClassifyUA("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	if c.Browser != "Chrome" || c.Device != "desktop" || c.Bot {
		t.Errorf("desktop Chrome: %+v", c)
	}
	c = ClassifyUA("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1")
	if c.Device != "mobile" || c.Bot {
		t.Errorf("iPhone Safari: %+v", c)
	}
}
