package errorlog

import (
	"strings"
	"testing"
	"unicode/utf8"
)

const (
	httpLine   = `<187>Dec 17 10:00:00 npme_err: 2026/12/17 10:00:00 [error] 21#21: *7 connect() failed (111: Connection refused) while connecting to upstream, client: 192.0.2.10, server: shop.example.test, request: "GET / HTTP/1.1", upstream: "http://192.0.2.50:8080/", host: "shop.example.test"`
	streamLine = `<187>Dec 17 10:00:00 npme_serr: 2026/12/17 10:00:00 [error] 21#21: *9 connect() failed (111: Connection refused) while connecting to upstream, client: 192.0.2.10, server: 0.0.0.0:5432, upstream: "192.0.2.50:5432", bytes from/to client:0/0, bytes from/to upstream:0/0`
)

func TestParseDatagram(t *testing.T) {
	const refused = "connect() failed (111: Connection refused) while connecting to upstream"
	long := strings.Repeat("a", 3000)
	tests := []struct {
		name string
		in   string
		want Line
		err  bool
	}{
		{name: "http", in: httpLine, want: Line{Level: "error", PID: 21, Conn: 7, Message: refused}},
		{name: "stream", in: streamLine, want: Line{Stream: true, Level: "error", PID: 21, Conn: 9, Message: refused, ServerPort: 5432}},
		{name: "stream ipv6", in: `<187>Dec  7 10:00:00 npme_serr: 2026/12/07 10:00:00 [error] 3#3: *1 x, client: 192.0.2.10, server: [::]:5432, upstream: "a"`,
			want: Line{Stream: true, Level: "error", PID: 3, Conn: 1, Message: "x", ServerPort: 5432}},
		{name: "no conn", in: `<187>Dec 17 10:00:00 npme_err: 2026/12/17 10:00:00 [error] 21#21: no live upstreams while connecting to upstream, client: 192.0.2.10`,
			want: Line{Level: "error", PID: 21, Message: "no live upstreams while connecting to upstream"}},
		{name: "no date", in: `<187>Dec 17 10:00:00 npme_err: [crit] 5#5: *2 boom`,
			want: Line{Level: "crit", PID: 5, Conn: 2, Message: "boom"}},
		{name: "forged request field", in: `<187>Dec 17 10:00:00 npme_err: 2026/12/17 10:00:00 [error] 21#21: *7 upstream timed out, client: 192.0.2.10, server: a, request: "GET /x", upstream: "http://evil.example.test/ HTTP/1.1"`,
			want: Line{Level: "error", PID: 21, Conn: 7, Message: "upstream timed out"}},
		{name: "invalid bytes", in: "<187>Dec 17 10:00:00 npme_err: [error] 1#1: a\xffb\x00c",
			want: Line{Level: "error", PID: 1, Message: "a?bc"}},
		{name: "wrong tag", in: `<187>Dec 17 10:00:00 npme: [error] 1#1: x`, err: true},
		{name: "no pri", in: `Dec 17 10:00:00 npme_err: [error] 1#1: x`, err: true},
		{name: "no level", in: `<187>Dec 17 10:00:00 npme_err: 2026/12/17 10:00:00 1#1: x`, err: true},
		{name: "bad pid", in: `<187>Dec 17 10:00:00 npme_err: [error] x#1: y`, err: true},
		{name: "truncated", in: `<187>Dec 17 1`, err: true},
		{name: "empty", in: ``, err: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseDatagram([]byte(tt.in))
			if (err != nil) != tt.err {
				t.Fatalf("err = %v, want error %v", err, tt.err)
			}
			if !tt.err && got != tt.want {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}

	got, err := ParseDatagram([]byte("<187>Dec 17 10:00:00 npme_err: [error] 1#1: " + long + "\xff, client: x"))
	if err != nil || len(got.Message) > maxMessage || !utf8.ValidString(got.Message) {
		t.Fatalf("long message: len %d err %v", len(got.Message), err)
	}
	multi := strings.Repeat("ä", 400)
	got, err = ParseDatagram([]byte("<187>Dec 17 10:00:00 npme_err: [error] 1#1: " + multi))
	if err != nil || len(got.Message) > maxMessage || !utf8.ValidString(got.Message) {
		t.Fatalf("multibyte message: len %d err %v", len(got.Message), err)
	}
}

func TestClassify(t *testing.T) {
	tests := map[string]string{
		"upstream timed out (110: Connection timed out) while reading response header from upstream": "upstream_timeout",
		"connect() failed (111: Connection refused) while connecting to upstream":                    "upstream_refused",
		"connect() failed (113: No route to host) while connecting to upstream":                      "upstream_unreachable",
		"connect() failed (101: Network is unreachable) while connecting to upstream":                "upstream_unreachable",
		"connect() failed (112: Host is down) while connecting to upstream":                          "upstream_unreachable",
		"backend.example.test could not be resolved (3: Host not found)":                             "dns_failed",
		"no resolver defined to resolve backend.example.test":                                        "dns_failed",
		"SSL_do_handshake() failed (SSL: error:0A000086) while SSL handshaking to upstream":          "upstream_tls",
		"upstream SSL certificate verify error: (10:certificate has expired)":                        "upstream_tls",
		"upstream prematurely closed connection while reading response header from upstream":         "upstream_closed",
		"recv() failed (104: Connection reset by peer) while reading response header from upstream":  "upstream_closed",
		"no live upstreams while connecting to upstream":                                             "upstream_unavailable",
		"upstream sent invalid header while reading response header from upstream":                   "upstream_bad_response",
		"access forbidden by rule":                                                   "",
		`client sent invalid header line: "Connection refused"`:                      "",
		"recv() failed (104: Connection reset by peer) while reading client request": "",
	}
	for msg, want := range tests {
		if got := Classify(msg); got != want {
			t.Errorf("Classify(%q) = %q, want %q", msg, got, want)
		}
	}

	fb := []struct {
		status, up int
		want       string
	}{
		{502, 0, "bad_gateway"}, {504, 0, "upstream_timeout"}, {500, 503, "upstream_5xx"},
		{503, 0, "nginx_error"}, {500, 200, "server_error"},
	}
	for _, f := range fb {
		if got := FallbackCause(f.status, f.up); got != f.want {
			t.Errorf("FallbackCause(%d, %d) = %q, want %q", f.status, f.up, got, f.want)
		}
	}

	cs := Causes()
	if len(cs) != 16 {
		t.Fatalf("len(Causes()) = %d, want 16", len(cs))
	}
	seen := map[string]bool{}
	for _, c := range cs {
		if seen[c.Code] || c.Name == "" || c.Description == "" {
			t.Errorf("bad cause row %+v", c)
		}
		seen[c.Code] = true
		if CauseName(c.Code) != c.Name {
			t.Errorf("CauseName(%q) mismatch", c.Code)
		}
	}
	if CauseName("nope") != "" {
		t.Error("unknown code must give empty name")
	}
}
