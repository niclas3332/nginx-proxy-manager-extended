package analytics

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/mileusna/useragent"
)

// Request is one normalized access log entry. Every string is valid UTF-8 without NUL bytes and cut to its limit.
type Request struct {
	TS                                       int64 // unix ms UTC
	HostID, Domain, Method, Path, Query      string
	Proto                                    string
	Status                                   int
	BytesOut, BytesIn, RequestMS, UpstreamMS int64 // UpstreamMS -1 = no upstream
	UpstreamAddr                             string
	UpstreamStatus                           int // 0 = none
	UpstreamError                            bool
	IP                                       netip.Addr // full client IP (IPv4-mapped IPv6 unmapped)
	UA, Referrer, ReferrerDomain, TLS        string
	Cache, RequestID, CFRay, CFCountry       string
	PID                                      int   // nginx worker PID; 0 = unknown
	Conn                                     int64 // nginx connection serial number; 0 = unknown
	// LongLived marks a WebSocket upgrade (status 101) or a server-sent events answer (Content-Type
	// text/event-stream): its RequestMS is how long the connection stayed open, so it counts as a request but never
	// in response times.
	LongLived bool
	// Forwarded is ForwardedCF or ForwardedXFF when the request carried that header while no enabled proxy profile
	// trusts IP (then IP is the proxy's address); empty otherwise.
	Forwarded string
	// ForwardedIP is the client address that proxy named in that header (invalid when it is not an IP address). It is
	// stored with the row, so a proxy profile created later can correct the row (Jobs.FixForwarded).
	ForwardedIP netip.Addr
	// Blocked is the nginx check that refused the request (log field blk): BlockedScanner, BlockedCrowdSec, BlockedUA
	// (444 or the block response, see RefusedByBlock), BlockedRate, BlockedConn, BlockedAppSec or BlockedCaptcha; empty otherwise (also for an unknown value).
	Blocked string
	// UAHit is the blocked user-agent pattern that matched (lowercase, at most 64 bytes) when Blocked is BlockedUA.
	UAHit string
	// Traffic is the traffic class (TrafficRemote … TrafficHoneypot) and BlockClass the class of the check that refused
	// the request (BlockNone … BlockHoneypot), both set by Classify from the full client address before privacy.
	Traffic, BlockClass int
	// Rule is the scanner rule the request hit (RuleNone … RuleHoneypot), set by the scanner's request observer.
	Rule int
}

// Values of Request.Blocked (log field blk).
const (
	BlockedScanner  = "scanner"
	BlockedCrowdSec = "crowdsec"
	BlockedUA       = "ua"
	BlockedRate     = "rate"
	BlockedConn     = "conn"
	BlockedAppSec   = "appsec"
	BlockedCaptcha  = "captcha"
)

// RefusedByBlock reports whether a block check refused the request (blk scanner, crowdsec or ua: the scanner and
// CrowdSec marker files, a blocked range, a blocked user agent). nginx answers it with 444 (close) or with the block
// response the host or the instance chose (a status page or a static site with its status code), so the status alone
// does not tell a refused request.
func RefusedByBlock(blocked string) bool {
	return blocked == BlockedScanner || blocked == BlockedCrowdSec || blocked == BlockedUA
}

// maxUAHit is the longest user-agent pattern (scanner.ValidateUAPattern).
const maxUAHit = 64

// longLived reports whether a request with this status and response Content-Type kept its connection open.
func longLived(status int, ctype string) bool {
	return status == 101 || strings.HasPrefix(strings.ToLower(strings.TrimSpace(ctype)), "text/event-stream")
}

// Byte limits of stored strings.
const (
	maxPath         = 32 << 10
	maxQuery        = 8 << 10
	maxReferrer     = 8 << 10
	maxUA           = 4 << 10
	maxUpstreamAddr = 512
	maxField        = 256
)

var hostIDRe = regexp.MustCompile(`^[a-z0-9-]{0,64}$`)

// Normalize turns a parsed log line into a Request (ingest and text hygiene rules).
// It fails when msec, status or remote_addr is missing or invalid, or a number field is not a number.
func Normalize(l Line, s *Snapshot) (Request, error) {
	var r Request
	var err error
	if r.TS, err = parseMsec(l.Msec); err != nil {
		return Request{}, err
	}
	if r.Status, err = strconv.Atoi(l.Status); err != nil {
		return Request{}, fmt.Errorf("status %q: %w", l.Status, err)
	}
	ip, err := netip.ParseAddr(l.RemoteAddr)
	if err != nil {
		return Request{}, fmt.Errorf("remote_addr: %w", err)
	}
	r.IP = ip.Unmap()
	if r.BytesOut, err = parseCount(l.BytesSent); err != nil {
		return Request{}, fmt.Errorf("bytes_sent: %w", err)
	}
	if r.BytesIn, err = parseCount(l.RequestLength); err != nil {
		return Request{}, fmt.Errorf("request_length: %w", err)
	}
	if r.RequestMS, err = parseSeconds(l.RequestTime); err != nil {
		return Request{}, fmt.Errorf("request_time: %w", err)
	}
	if r.RequestMS < 0 {
		r.RequestMS = 0
	}

	if r.UpstreamMS, err = parseUpstreamTime(l.UpstreamTime); err != nil {
		return Request{}, fmt.Errorf("upstream_time: %w", err)
	}
	if v := lastValue(l.UpstreamStatus); v != "" {
		if r.UpstreamStatus, err = strconv.Atoi(v); err != nil {
			return Request{}, fmt.Errorf("upstream_status: %w", err)
		}
	}
	r.UpstreamError = r.UpstreamStatus >= 500 || (r.UpstreamStatus == 0 && (r.Status == 502 || r.Status == 504))
	r.UpstreamAddr = clean(lastValue(l.UpstreamAddr), maxUpstreamAddr)
	r.LongLived = longLived(r.Status, l.CType)

	if hostIDRe.MatchString(l.HostID) {
		r.HostID = l.HostID
	}
	r.Domain = clean(s.Domain(r.HostID, l.Host, r.TS), maxField)

	path, query, _ := strings.Cut(l.URI, "?")
	r.Path = clean(StripPathParams(path), maxPath)
	r.Query = clean(StripQuery(query), maxQuery)
	r.Method = clean(l.Method, maxField)
	r.Proto = clean(l.Proto, maxField)
	r.UA = clean(dash(l.UA), maxUA)
	r.Referrer, r.ReferrerDomain = cleanReferrer(dash(l.Referer))
	r.TLS = clean(dash(l.TLS), maxField)
	r.Cache = clean(dash(l.Cache), maxField)
	r.RequestID = clean(dash(l.RequestID), maxField)
	r.PID = int(positive(l.PID, math.MaxInt32))
	r.Conn = positive(l.Connection, math.MaxInt64)
	if l.TrustedProxy == "1" {
		r.CFRay = clean(dash(l.CFRay), maxField)
		r.CFCountry = clean(dash(l.CFCountry), maxField)
	} else if l.Fwd == ForwardedCF || l.Fwd == ForwardedXFF {
		r.Forwarded = l.Fwd
		r.ForwardedIP = parseForwardedIP(l.FwdIP)
	}
	switch l.Blk {
	case BlockedScanner, BlockedCrowdSec, BlockedRate, BlockedConn, BlockedAppSec, BlockedCaptcha:
		r.Blocked = l.Blk
	case BlockedUA:
		r.Blocked = l.Blk
		if uab := strings.ToLower(dash(l.UAB)); len(uab) <= maxUAHit {
			r.UAHit = clean(uab, maxUAHit)
		}
	}
	return r, nil
}

// maxForwardedIP is longer than any IPv6 address text; longer header values are never an address.
const maxForwardedIP = 64

// parseForwardedIP parses the client address an untrusted proxy sent (IPv4-mapped IPv6 unmapped); anything that is
// not a plain IP address (with a zone, a port or other text) gives the invalid address.
func parseForwardedIP(s string) netip.Addr {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxForwardedIP {
		return netip.Addr{}
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}
	}
	return a.Unmap()
}

// secretParams are query parameter names (lowercased, decoded) that are never stored.
var secretParams = map[string]bool{
	"token": true, "access_token": true, "refresh_token": true, "id_token": true, "password": true, "passwd": true,
	"pass": true, "pwd": true, "secret": true, "client_secret": true, "key": true, "api_key": true, "apikey": true,
	"auth": true, "authorization": true, "code": true, "session": true, "sessionid": true, "sid": true, "sig": true,
	"signature": true, "jwt": true,
}

// isSecretParam reports whether the percent-decoded, lowercased name of the
// parameter p ("name=value") is a secret name. extra are further secret names.
func isSecretParam(p string, extra ...string) bool {
	name, _, _ := strings.Cut(p, "=")
	if dec, err := url.QueryUnescape(name); err == nil {
		name = dec
	}
	name = strings.ToLower(name)
	return secretParams[name] || slices.Contains(extra, name)
}

// StripQuery drops every parameter (separated by & or ;) whose percent-decoded, lowercased name is a
// secret name. The other parameters keep their order, raw form and the separator in front of them.
func StripQuery(q string) string {
	if q == "" {
		return ""
	}
	var b strings.Builder
	sep, wrote := "", false
	for {
		i := strings.IndexAny(q, "&;")
		p := q
		if i >= 0 {
			p = q[:i]
		}
		if !isSecretParam(p) {
			if wrote {
				b.WriteString(sep)
			}
			b.WriteString(p)
			wrote = true
		}
		if i < 0 {
			return b.String()
		}
		sep, q = q[i:i+1], q[i+1:]
	}
}

// StripPathParams removes path parameters (";name=value" in a path segment,
// such as ";jsessionid=...") whose name is a secret name or jsessionid. Other
// path parameters stay as sent.
func StripPathParams(path string) string {
	if !strings.Contains(path, ";") {
		return path
	}
	segs := strings.Split(path, "/")
	for i, seg := range segs {
		if !strings.Contains(seg, ";") {
			continue
		}
		parts := strings.Split(seg, ";")
		kept := parts[:1]
		for _, p := range parts[1:] {
			if !isSecretParam(p, "jsessionid") {
				kept = append(kept, p)
			}
		}
		segs[i] = strings.Join(kept, ";")
	}
	return strings.Join(segs, "/")
}

// TruncateIP returns the /24 (IPv4) or /48 (IPv6) network of a as CIDR text; IPv4-mapped IPv6 is unmapped first.
func TruncateIP(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	a = a.Unmap()
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}

// Client is the classified user agent.
type Client struct {
	Browser, OS, Device string // Device: desktop|mobile|tablet|bot|other
	Bot                 bool
}

var botWords = []string{"bot", "crawl", "spider", "slurp", "curl", "wget", "python-requests", "go-http-client", "headless"}

// ClassifyUA parses a user agent. Empty agents and agents with typical bot words count as bots.
func ClassifyUA(ua string) Client {
	p := useragent.Parse(ua)
	c := Client{Browser: clean(p.Name, maxField), OS: clean(p.OS, maxField), Bot: p.Bot || ua == ""}
	if !c.Bot {
		lower := strings.ToLower(ua)
		for _, w := range botWords {
			if strings.Contains(lower, w) {
				c.Bot = true
				break
			}
		}
	}
	switch {
	case c.Bot:
		c.Device = "bot"
	case p.Tablet:
		c.Device = "tablet"
	case p.Mobile:
		c.Device = "mobile"
	case p.Desktop:
		c.Device = "desktop"
	default:
		c.Device = "other"
	}
	return c
}

// StatusClass returns 1..5 for status codes 100..599, else 0.
func StatusClass(status int) int {
	if status < 100 || status > 599 {
		return 0
	}
	return status / 100
}

// VisitorHash is the first 8 bytes of SHA-256(salt ‖ ip ‖ 0x00 ‖ ua ‖ 0x00 ‖ domain) as int64.
func VisitorHash(salt []byte, ip, ua, domain string) int64 {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(ip))
	h.Write([]byte{0})
	h.Write([]byte(ua))
	h.Write([]byte{0})
	h.Write([]byte(domain))
	return int64(binary.BigEndian.Uint64(h.Sum(nil)[:8]))
}

// clean makes s valid UTF-8 without NUL bytes and cuts it to at most max bytes at a rune boundary.
func clean(s string, max int) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "�"), "\x00", "")
	if len(s) <= max {
		return s
	}
	i := max
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

// cleanReferrer strips secret query and path parameters, the fragment and user info from a referrer URL
// and returns it with its lowercased host name.
func cleanReferrer(ref string) (string, string) {
	if ref == "" {
		return "", ""
	}
	ref, _, _ = strings.Cut(ref, "#")
	base, query, hasQuery := strings.Cut(ref, "?")
	domain := ""
	if u, err := url.Parse(base); err == nil {
		domain = strings.ToLower(u.Hostname())
		if u.User != nil {
			u.User = nil
			base = u.String()
		}
	}
	base = StripPathParams(base)
	if hasQuery {
		if q := StripQuery(query); q != "" {
			base += "?" + q
		}
	}
	return clean(base, maxReferrer), clean(domain, maxField)
}

// dash maps nginx's "-" (no value) to "".
func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

// lastValue returns the last of several upstream values ("a, b" or "a : b"); "-" is none.
func lastValue(s string) string {
	if i := max(strings.LastIndex(s, ", "), strings.LastIndex(s, " : ")); i >= 0 {
		s = s[i+2:]
	}
	return dash(strings.TrimSpace(s))
}

// parseMsec parses nginx $msec ("1765886400.123") into unix ms.
func parseMsec(s string) (int64, error) {
	sec, frac, _ := strings.Cut(s, ".")
	n, err := strconv.ParseInt(sec, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("msec %q: invalid", s)
	}
	ms := int64(0)
	if frac != "" {
		frac = (frac + "000")[:3]
		f, err := strconv.ParseInt(frac, 10, 64)
		if err != nil || f < 0 {
			return 0, fmt.Errorf("msec %q: invalid", s)
		}
		ms = f
	}
	return n*1000 + ms, nil
}

// parseCount parses a non-negative integer; "" and "-" are 0.
func parseCount(s string) (int64, error) {
	if s = dash(s); s == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, errors.New("not a count")
	}
	return n, nil
}

// positive parses a positive decimal number up to limit; anything else (also "", "-") is 0, never an error,
// so lines of an older log format still parse.
func positive(s string, limit int64) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > limit || s[0] == '+' {
		return 0
	}
	return n
}

// maxUpstreamMS caps an upstream time (1 h): a bogus value must not skew the averages.
const maxUpstreamMS = 3_600_000

// parseUpstreamTime parses $upstream_response_time into ms: of a list (servers tried ", ", internal redirects
// " : ") the last value, like upstream status and address; clamped to [0, 1 h]; -1 when there was no upstream.
func parseUpstreamTime(s string) (int64, error) {
	v := lastValue(s)
	if v == "" {
		return -1, nil
	}
	ms, err := parseSeconds(v)
	if err != nil {
		return 0, err
	}
	return min(max(ms, 0), maxUpstreamMS), nil
}

// parseSeconds parses nginx seconds with ms resolution ("0.010") into ms; "" and "-" are 0.
func parseSeconds(s string) (int64, error) {
	if s = dash(s); s == "" {
		return 0, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, errors.New("not a duration")
	}
	return int64(math.Round(f * 1000)), nil
}
