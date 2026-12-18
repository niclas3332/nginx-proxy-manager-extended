package errorlog

import "strings"

// Cause is one row of the error cause table.
type Cause struct{ Code, Name, Description, Source string } // Source: error_log | access | system

var causes = []Cause{
	{"upstream_timeout", "Upstream timeout", "The upstream server did not answer in time.", "error_log"},
	{"upstream_refused", "Connection refused", "The upstream server refused the connection. It is probably not running or listens on another port.", "error_log"},
	{"upstream_unreachable", "Upstream unreachable", "There is no network route to the upstream server, or the server is down.", "error_log"},
	{"dns_failed", "Upstream not found", "The upstream host name could not be resolved. For a Docker container name: the container is stopped or not in a Docker network shared with npme.", "error_log"},
	{"upstream_tls", "Upstream TLS or certificate error", "The TLS handshake with the upstream server failed or its certificate was rejected.", "error_log"},
	{"upstream_closed", "Upstream closed the connection", "The upstream server closed or reset the connection before it answered.", "error_log"},
	{"upstream_unavailable", "No live upstream", "All upstream servers are marked as unavailable.", "error_log"},
	{"upstream_bad_response", "Invalid upstream response", "The upstream server sent a response nginx could not use.", "error_log"},
	{"upstream_5xx", "Upstream server error", "The upstream server answered with a status of 500 or higher.", "access"},
	{"bad_gateway", "Bad gateway", "nginx answered 502 without a more specific cause.", "access"},
	{"nginx_error", "Error inside nginx", "nginx answered 5xx without contacting an upstream server.", "access"},
	{"server_error", "Server error", "A 5xx status with no further cause information.", "access"},
	{"config_test_failed", "nginx config test failed", "The generated nginx configuration was rejected by nginx -t.", "system"},
	{"reload_failed", "nginx reload failed", "nginx could not load the new configuration.", "system"},
	{"certificate_failed", "Certificate order failed", "A certificate could not be issued or renewed.", "system"},
	{"certificate_expiring", "Certificate expiring", "A certificate is close to its expiry date.", "system"},
}

// Causes returns the cause table in table order.
func Causes() []Cause { return append([]Cause(nil), causes...) }

// CauseName returns the display name of a cause code, "" for an unknown code.
func CauseName(code string) string {
	for _, c := range causes {
		if c.Code == code {
			return c.Name
		}
	}
	return ""
}

// Classify maps an error log message to a cause code (first match wins).
// "" means the message is not a cause.
func Classify(m string) string {
	up := strings.Contains(m, "upstream")
	switch {
	case strings.Contains(m, "upstream timed out"):
		return "upstream_timeout"
	case up && strings.Contains(m, "(111: Connection refused)"):
		return "upstream_refused"
	case strings.Contains(m, "(113: No route to host)"),
		strings.Contains(m, "(101: Network is unreachable)"),
		strings.Contains(m, "(112: Host is down)"):
		return "upstream_unreachable"
	case strings.Contains(m, "could not be resolved"),
		strings.Contains(m, "no resolver defined to resolve"):
		return "dns_failed"
	case up && strings.Contains(m, "SSL_do_handshake() failed"),
		strings.Contains(m, "upstream SSL certificate"):
		return "upstream_tls"
	case strings.Contains(m, "upstream prematurely closed connection"),
		up && strings.Contains(m, "(104: Connection reset by peer)"):
		return "upstream_closed"
	case strings.Contains(m, "no live upstreams"):
		return "upstream_unavailable"
	case strings.Contains(m, "upstream sent"):
		return "upstream_bad_response"
	}
	return ""
}

// FallbackCause is the cause of a 5xx access line without a matching error line.
func FallbackCause(status, upstreamStatus int) string {
	switch {
	case upstreamStatus >= 500:
		return "upstream_5xx"
	case status == 504:
		return "upstream_timeout"
	case status == 502:
		return "bad_gateway"
	case upstreamStatus == 0:
		return "nginx_error"
	}
	return "server_error"
}
