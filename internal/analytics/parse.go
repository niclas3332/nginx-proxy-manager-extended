package analytics

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// Line is one access log entry as nginx writes it (log_format npme_json). All values are strings;
// "-" or "" means empty for most variables.
type Line struct {
	Msec             string `json:"msec"`
	HostID           string `json:"host_id"`
	Host             string `json:"host"`
	Method           string `json:"method"`
	URI              string `json:"uri"`
	Status           string `json:"status"`
	Proto            string `json:"proto"`
	BytesSent        string `json:"bytes_sent"`
	RequestLength    string `json:"request_length"`
	RequestTime      string `json:"request_time"`
	UpstreamTime     string `json:"upstream_time"`
	UpstreamAddr     string `json:"upstream_addr"`
	UpstreamStatus   string `json:"upstream_status"`
	RemoteAddr       string `json:"remote_addr"`
	RealIPRemoteAddr string `json:"realip_remote_addr"`
	UA               string `json:"ua"`
	Referer          string `json:"referer"`
	TLS              string `json:"tls"`
	Cache            string `json:"cache"`
	RequestID        string `json:"request_id"`
	PID              string `json:"pid"`
	Connection       string `json:"connection"`
	CFRay            string `json:"cf_ray"`
	CFCountry        string `json:"cf_country"`
	TrustedProxy     string `json:"trusted_proxy"`
	CType            string `json:"ctype"` // response Content-Type ($sent_http_content_type)
	// Fwd is "cf" (CF-Connecting-IP) or "xff" (X-Forwarded-For) when the request carried that header while no enabled
	// proxy profile trusts the address it came from.
	Fwd string `json:"fwd"`
	// FwdIP is the client address that untrusted proxy named (CF-Connecting-IP, else the right-most X-Forwarded-For
	// entry); empty without Fwd. Raw header text: Normalize keeps it only when it is an IP address.
	FwdIP string `json:"fwd_ip"`
	// Blk names the nginx block check that refused the request with 444: "scanner", "crowdsec" or "ua" (a blocked user
	// agent), or the DoS limit that refused it: "rate" (429 of a request rate) or "conn" (503 of a connection limit);
	// empty otherwise. Lines without it parse as before.
	Blk string `json:"blk"`
	// UAB is the blocked user-agent pattern that matched (with Blk "ua"); empty otherwise.
	UAB string `json:"uab"`
}

// syslogTag is the tag nginx sets with "nohostname,tag=npme".
var syslogTag = []byte("npme: ")

// ParseDatagram parses one syslog datagram from nginx: "<PRI>Mmm dd hh:mm:ss npme: <json>".
// Any other framing or tag and invalid JSON are errors.
func ParseDatagram(b []byte) (Line, error) {
	var l Line
	if len(b) < 2 || b[0] != '<' {
		return l, errors.New("syslog: missing priority")
	}
	end := bytes.IndexByte(b[:min(len(b), 5)], '>')
	if end < 2 {
		return l, errors.New("syslog: invalid priority")
	}
	for _, c := range b[1:end] {
		if c < '0' || c > '9' {
			return l, errors.New("syslog: invalid priority")
		}
	}
	rest := b[end+1:]
	// Timestamp "Mmm dd hh:mm:ss" (15 bytes, day space-padded) and one space.
	if len(rest) < 16 || rest[15] != ' ' {
		return l, errors.New("syslog: invalid timestamp")
	}
	rest = rest[16:]
	if !bytes.HasPrefix(rest, syslogTag) {
		return l, errors.New("syslog: unexpected tag")
	}
	if err := json.Unmarshal(rest[len(syslogTag):], &l); err != nil {
		return Line{}, fmt.Errorf("access log json: %w", err)
	}
	return l, nil
}
