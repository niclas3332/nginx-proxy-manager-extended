// Package uptime holds the uptime monitors: model, validation and storage.
package uptime

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/idna"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

type Type string

const (
	TypeHTTP    Type = "http"
	TypeTCP     Type = "tcp"
	TypePing    Type = "ping"
	TypeCert    Type = "cert"
	TypePassive Type = "passive"
	TypeTraffic Type = "traffic" // traffic of a host against its baseline from the analytics data
)

// allTypes lists the monitor types in API order.
var allTypes = []Type{TypeHTTP, TypeTCP, TypePing, TypeCert, TypePassive, TypeTraffic}

type State string

const (
	StatePending State = "pending"
	StateUp      State = "up"
	StateDown    State = "down"
	StateUnknown State = "unknown"
	StatePaused  State = "paused"
)

const (
	maxMonitors  = 1000
	maxBodyRead  = 1 << 20
	maxRedirects = 5
	flapGuard    = 15 * time.Minute

	trafficInterval = 5 * time.Minute // fixed interval of traffic checks
	maxWorkers      = 16

	maxNameRunes   = 100
	maxURLBytes    = 2048
	maxKeywordLen  = 200
	maxDescription = 1000
	maxStatusParts = 10
	maxPageMonitor = 50
	maxHeaders     = 20
	maxHeaderName  = 100
	maxHeaderValue = 4096
	maxBasicAuth   = 200
)

// reservedHeaders are request headers a monitor cannot set: npme or Go's HTTP client owns them (Host has
// http.host_header).
var reservedHeaders = map[string]bool{
	"Host": true, "Content-Length": true, "Transfer-Encoding": true, "Connection": true, "Upgrade": true, "Te": true,
	"Trailer": true, "Keep-Alive": true, "Proxy-Connection": true, "Proxy-Authorization": true,
}

// ErrManaged is returned for changes the default check of a host does not allow.
var ErrManaged = fmt.Errorf("monitor is the default check of a host: %w", hosts.ErrConflict)

type Monitor struct {
	ID, Name          string
	Type              Type
	Enabled           bool
	HostID            string // "" = none
	Managed           string // "" | "http" | "tcp" | "passive"
	Interval, Timeout time.Duration
	FailureThreshold  int
	Severity          events.Severity // warning | critical

	// CheckFrom says where the checks run (fleet controller only; default: this instance). DownRule combines the
	// states of the locations (any | majority | all, default all). Both are stored in config_json.
	CheckFrom CheckFrom
	DownRule  string

	// Exactly the one block of Type is set.
	HTTP    *HTTPConfig
	TCP     *TCPConfig
	Ping    *PingConfig
	Cert    *CertConfig
	Passive *PassiveConfig
	Traffic *TrafficConfig

	// State is written by the scheduler only.
	State                                 State
	StateSince, LastCheckAt, CertNotAfter time.Time // zero = never
	Failures                              int
	LastMS                                int // -1 = none
	LastError                             string

	CreatedAt, UpdatedAt time.Time
}

// Check from modes and down rules of a monitor that checks from several locations.
const (
	CheckLocal    = "local"    // this instance only (default)
	CheckSelected = "selected" // the listed instances (Instances; "local" = this instance)
	CheckAll      = "all"      // this instance and every instance of the fleet

	DownAny      = "any"      // down when one location is down
	DownMajority = "majority" // down when more than half of the known locations are down
	DownAll      = "all"      // down when every known location is down (default)

	// LocalLocation is the location ID of this instance (the controller).
	LocalLocation = "local"

	maxLocations = 21 // 20 instances plus local
)

// CheckFrom is where the checks of a monitor run. Instances is set only with mode selected.
type CheckFrom struct {
	Mode      string   `json:"mode"`
	Instances []string `json:"instances,omitempty"`
}

// Multi reports whether the monitor checks from locations other than (or besides) this instance.
func (c CheckFrom) Multi() bool { return c.Mode != "" && c.Mode != CheckLocal }

type HTTPConfig struct {
	URL             string `json:"url"`
	Method          string `json:"method"`
	ExpectedStatus  string `json:"expected_status"`
	Keyword         string `json:"keyword"`
	KeywordMode     string `json:"keyword_mode"` // present | absent
	HostHeader      string `json:"host_header"`
	MaxResponseMS   int    `json:"max_response_ms"` // 0 = off
	FollowRedirects bool   `json:"follow_redirects"`
	VerifyTLS       bool   `json:"verify_tls"`

	// Headers are sent with every check (at most 20). The values of secret headers and the basic auth password
	// are sealed in uptime_monitors.secrets_sealed (AAD uptime_monitor:<id>), never in config_json, never returned.
	Headers           []HTTPHeader `json:"headers,omitempty"`
	BasicAuthUser     string       `json:"basic_auth_user,omitempty"` // "" = no basic auth
	BasicAuthPassword string       `json:"-"`                         // sealed
	// BasicAuthKeep (input only): no password was sent, keep the stored one (Service.UpdateMonitor resolves it).
	BasicAuthKeep bool `json:"-"`
}

// HTTPHeader is a custom request header of an HTTP monitor. An API key is a secret header.
type HTTPHeader struct {
	Name   string `json:"name"`
	Value  string `json:"value,omitempty"` // always "" in config_json for a secret header
	Secret bool   `json:"secret,omitempty"`
	// Keep (input only): a secret header sent without value keeps the stored value (Service.UpdateMonitor
	// resolves it).
	Keep bool `json:"-"`
}

type TCPConfig struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type PingConfig struct {
	Host string `json:"host"`
}

type CertConfig struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	ServerName string `json:"server_name"`
	Days       int    `json:"days"`
	Verify     bool   `json:"verify"`
}

type PassiveConfig struct {
	ErrorRatePercent int `json:"error_rate_percent"`
	MinRequests      int `json:"min_requests"`
	WindowMinutes    int `json:"window_minutes"`
}

// TrafficConfig is a traffic check (Ruling P18-2): the requests of the host in the last 60 minutes against the
// average of the same 60 minutes on each of the previous 7 days.
type TrafficConfig struct {
	MinPercent  int `json:"min_percent"`  // fail below this share of the baseline, 1..99 (default 20)
	MinBaseline int `json:"min_baseline"` // judge only with a baseline of at least this many requests per hour (default 100)
}

// Result is one stored check. State is down when the monitor is down after the check, else up.
type Result struct {
	MonitorID      string
	Time           time.Time
	OK             bool
	State          State
	MS, StatusCode int
	Error          string
}

type Incident struct {
	ID, MonitorID      string
	StartedAt, EndedAt time.Time // EndedAt zero = open
	Cause              string
	Notified           bool
}

type Settings struct {
	DefaultChecks  bool `json:"default_checks"`
	DefaultPassive bool `json:"default_passive"`
	ResultsDays    int  `json:"results_days"` // 1..90
}

func DefaultSettings() Settings {
	return Settings{DefaultChecks: true, DefaultPassive: true, ResultsDays: 7}
}

type StatusPage struct {
	ID, Name, HostID, Title, Description string
	HistoryDays                          int  // 30 | 60 | 90
	HidePaused                           bool // the public page leaves out monitors that are paused when it is built
	Monitors                             []StatusPageMonitor
	CreatedAt, UpdatedAt                 time.Time
}

// StatusPageMonitor is one entry of a status page: a monitor of this instance (MonitorID) or, with Instance or
// InstanceName set, a monitor of another instance of the fleet (a remote entry, stored through PageExtras).
// Instance is the controller's ID of that instance or "controller" for a monitor on the controller; a remote entry
// names its monitor by Instance + MonitorID or by InstanceName + MonitorName (the status feeder of the controller
// resolves the rest). FetchedAt, Error and Snapshot are the feeder's data of a remote entry (read only).
type StatusPageMonitor struct {
	MonitorID, Label                    string
	Instance, InstanceName, MonitorName string

	FetchedAt time.Time       // remote: when the feeder fetched Snapshot; zero = never
	Error     string          // remote: the feeder's last problem code
	Snapshot  *PublicSnapshot // remote: the last public data of the monitor; nil = never fetched

	pos int // stored position (merges local and remote entries)
}

// Remote reports whether the entry lists a monitor of another instance.
func (m StatusPageMonitor) Remote() bool { return m.Instance != "" || m.InstanceName != "" }

// DefaultMonitor returns a monitor of type t with every default of Ruling 3 set, including the booleans that
// default to true (a zero bool cannot tell "unset" from "off", so Normalize leaves bools alone).
func DefaultMonitor(t Type) Monitor {
	m := Monitor{Type: t, Enabled: true}
	switch t {
	case TypeHTTP:
		m.HTTP = &HTTPConfig{FollowRedirects: true, VerifyTLS: true}
	case TypeTCP:
		m.TCP = &TCPConfig{}
	case TypePing:
		m.Ping = &PingConfig{}
	case TypeCert:
		m.Cert = &CertConfig{Verify: true}
	case TypePassive:
		m.Passive = &PassiveConfig{}
	case TypeTraffic:
		m.Traffic = &TrafficConfig{}
	}
	m.applyDefaults()
	return m
}

var (
	hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?)*$`)
	numericRe  = regexp.MustCompile(`^[0-9.]+$`)
	idRe       = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
)

func invalid(field, format string, args ...any) error {
	return &hosts.ValidationError{Field: field, Reason: fmt.Sprintf(format, args...)}
}

// plainText rejects invalid UTF-8 and NUL (Postgres refuses NUL in text columns).
func plainText(field, s string) error {
	if !utf8.ValidString(s) {
		return invalid(field, "must be valid UTF-8")
	}
	if strings.ContainsRune(s, 0) {
		return invalid(field, "must not contain NUL bytes")
	}
	return nil
}

// label checks 1..100 characters without control characters (names, labels, titles).
func label(field, s string) error {
	if err := plainText(field, s); err != nil {
		return err
	}
	n := utf8.RuneCountInString(s)
	if strings.Trim(s, " ") == "" || n < 1 || n > maxNameRunes {
		return invalid(field, "must be 1 to 100 characters")
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return invalid(field, "must not contain control characters")
		}
	}
	return nil
}

func validID(field, s string) error {
	if !idRe.MatchString(s) {
		return invalid(field, "not a valid id")
	}
	return nil
}

// normalizeHost trims, lowercases, canonicalizes IP literals and converts names to punycode, then validates.
func normalizeHost(field, s string) (string, error) {
	if err := plainText(field, s); err != nil {
		return "", err
	}
	s = strings.ToLower(strings.Trim(s, " "))
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return "", invalid(field, "IP address zones are not allowed")
		}
		return a.String(), nil
	}
	for _, r := range s {
		if r > unicode.MaxASCII {
			ascii, err := idna.Lookup.ToASCII(s)
			if err != nil {
				return "", invalid(field, "must be an IP address or a host name")
			}
			s = strings.ToLower(ascii)
			break
		}
	}
	if numericRe.MatchString(s) {
		return "", invalid(field, "a numeric host must be a full IP address")
	}
	if len(s) > 253 || !hostnameRe.MatchString(s) {
		return "", invalid(field, "must be an IP address or a host name")
	}
	return s, nil
}

func validPort(field string, p int) error {
	if p < 1 || p > 65535 {
		return invalid(field, "port must be between 1 and 65535")
	}
	return nil
}

// ParseExpectedStatus parses "200-399,418" into inclusive ranges.
func ParseExpectedStatus(s string) ([][2]int, error) {
	parts := strings.Split(s, ",")
	if len(parts) > maxStatusParts {
		return nil, fmt.Errorf("at most %d parts", maxStatusParts)
	}
	out := make([][2]int, 0, len(parts))
	code := func(t string) (int, error) {
		t = strings.TrimSpace(t)
		if t == "" || len(t) > 3 {
			return 0, fmt.Errorf("%q is not a status code", t)
		}
		for _, r := range t {
			if r < '0' || r > '9' {
				return 0, fmt.Errorf("%q is not a status code", t)
			}
		}
		n, _ := strconv.Atoi(t)
		if n < 100 || n > 599 {
			return 0, fmt.Errorf("status codes are 100 to 599")
		}
		return n, nil
	}
	for _, p := range parts {
		lo, hi, isRange := strings.Cut(p, "-")
		a, err := code(lo)
		if err != nil {
			return nil, err
		}
		b := a
		if isRange {
			if b, err = code(hi); err != nil {
				return nil, err
			}
			if b < a {
				return nil, fmt.Errorf("range %d-%d is backwards", a, b)
			}
		}
		out = append(out, [2]int{a, b})
	}
	return out, nil
}

func canonicalStatus(r [][2]int) string {
	parts := make([]string, len(r))
	for i, p := range r {
		if p[0] == p[1] {
			parts[i] = strconv.Itoa(p[0])
		} else {
			parts[i] = strconv.Itoa(p[0]) + "-" + strconv.Itoa(p[1])
		}
	}
	return strings.Join(parts, ",")
}

// Normalize fills the defaults of Ruling 3 and validates the monitor. The rules for managed monitors are checked
// by the service.
func (m *Monitor) Normalize() error {
	m.Name = strings.Trim(m.Name, " ")
	if err := label("name", m.Name); err != nil {
		return err
	}
	if err := plainText("host_id", m.HostID); err != nil {
		return err
	}
	if m.HostID != "" {
		if err := validID("host_id", m.HostID); err != nil {
			return err
		}
	}
	switch m.Managed {
	case "":
	case "http", "tcp", "passive":
		if m.HostID == "" {
			return invalid("managed", "a default check needs a host")
		}
	default:
		return invalid("managed", "must be empty, http, tcp or passive")
	}
	if (m.Type == TypePassive || m.Type == TypeTraffic) && m.HostID == "" {
		return invalid("host_id", "a traffic check needs a host")
	}

	blocks := map[Type]bool{TypeHTTP: m.HTTP != nil, TypeTCP: m.TCP != nil, TypePing: m.Ping != nil, TypeCert: m.Cert != nil,
		TypePassive: m.Passive != nil, TypeTraffic: m.Traffic != nil}
	if !slices.Contains(allTypes, m.Type) {
		return invalid("type", "must be http, tcp, ping, cert, passive or traffic")
	}
	for _, t := range allTypes {
		if t != m.Type && blocks[t] {
			return invalid(string(t), "does not belong to a monitor of type %s", m.Type)
		}
	}
	if !blocks[m.Type] {
		return invalid(string(m.Type), "is required")
	}

	m.applyDefaults()
	if err := m.normalizeLocations(); err != nil {
		return err
	}
	if m.Interval%time.Second != 0 || m.Interval < 20*time.Second || m.Interval > 24*time.Hour {
		return invalid("interval", "must be a whole number of seconds between 20 and 86400")
	}
	if m.Timeout%time.Second != 0 || m.Timeout < time.Second || m.Timeout > 60*time.Second {
		return invalid("timeout", "must be a whole number of seconds between 1 and 60")
	}
	if m.Timeout >= m.Interval {
		return invalid("timeout", "must be shorter than the interval")
	}
	if m.FailureThreshold < 1 || m.FailureThreshold > 10 {
		return invalid("failure_threshold", "must be between 1 and 10")
	}
	if m.Severity != events.Warning && m.Severity != events.Critical {
		return invalid("severity", "must be warning or critical")
	}

	switch m.Type {
	case TypeHTTP:
		return m.HTTP.normalize()
	case TypeTCP:
		h, err := normalizeHost("tcp.host", m.TCP.Host)
		if err != nil {
			return err
		}
		m.TCP.Host = h
		return validPort("tcp.port", m.TCP.Port)
	case TypePing:
		h, err := normalizeHost("ping.host", m.Ping.Host)
		if err != nil {
			return err
		}
		m.Ping.Host = h
	case TypeCert:
		return m.Cert.normalize()
	case TypePassive:
		return m.Passive.normalize()
	case TypeTraffic:
		return m.Traffic.normalize()
	}
	return nil
}

// normalizeLocations validates check_from and down_rule: several locations only for http, tcp, ping and cert monitors
// of your own, at most 21 unique entries (20 instances plus local).
func (m *Monitor) normalizeLocations() error {
	if m.CheckFrom.Mode == "" {
		m.CheckFrom.Mode = CheckLocal
	}
	if m.DownRule == "" {
		m.DownRule = DownAll
	}
	switch m.DownRule {
	case DownAny, DownMajority, DownAll:
	default:
		return invalid("down_rule", "must be any, majority or all")
	}
	switch m.CheckFrom.Mode {
	case CheckLocal, CheckAll:
		m.CheckFrom.Instances = nil
		if m.CheckFrom.Mode == CheckLocal {
			return nil
		}
	case CheckSelected:
		n := len(m.CheckFrom.Instances)
		if n < 1 || n > maxLocations {
			return invalid("check_from.instances", "must list 1 to 21 locations (instances or local)")
		}
		seen := map[string]bool{}
		for i, id := range m.CheckFrom.Instances {
			f := "check_from.instances[" + strconv.Itoa(i) + "]"
			if err := plainText(f, id); err != nil {
				return err
			}
			if id != LocalLocation {
				if err := validID(f, id); err != nil {
					return err
				}
			}
			if seen[id] {
				return invalid(f, "is listed twice")
			}
			seen[id] = true
		}
	default:
		return invalid("check_from.mode", "must be local, selected or all")
	}
	switch {
	case m.Managed != "":
		return invalid("check_from", "a default check of a host checks from this instance only")
	case m.Type != TypeHTTP && m.Type != TypeTCP && m.Type != TypePing && m.Type != TypeCert:
		return invalid("check_from", "only http, tcp, ping and cert monitors can check from other instances")
	}
	return nil
}

// applyDefaults fills the defaults of Ruling 3 for zero values (the type and its block are set).
func (m *Monitor) applyDefaults() {
	if m.Interval == 0 {
		m.Interval = 60 * time.Second
		if m.Type == TypeCert {
			m.Interval = 6 * time.Hour
		}
	}
	if m.Type == TypePassive {
		m.Interval = 60 * time.Second
	}
	if m.Type == TypeTraffic {
		m.Interval = trafficInterval
	}
	if m.Timeout == 0 {
		m.Timeout = 10 * time.Second
		if m.Type == TypeCert {
			m.Timeout = 15 * time.Second
		}
	}
	if m.FailureThreshold == 0 {
		m.FailureThreshold = 3
		if m.Type == TypePassive {
			m.FailureThreshold = 2
		}
		if m.Type == TypeTraffic {
			m.FailureThreshold = 1
		}
	}
	if m.Severity == "" {
		m.Severity = events.Warning
	}
	switch {
	case m.HTTP != nil:
		if m.HTTP.Method == "" {
			m.HTTP.Method = "GET"
		}
		if strings.TrimSpace(m.HTTP.ExpectedStatus) == "" {
			m.HTTP.ExpectedStatus = "200-399"
		}
	case m.Cert != nil:
		if m.Cert.Port == 0 {
			m.Cert.Port = 443
		}
		if m.Cert.Days == 0 {
			m.Cert.Days = 14
		}
	case m.Traffic != nil:
		m.Traffic.defaults()
	case m.Passive != nil:
		if m.Passive.ErrorRatePercent == 0 {
			m.Passive.ErrorRatePercent = 50
		}
		if m.Passive.MinRequests == 0 {
			m.Passive.MinRequests = 10
		}
		if m.Passive.WindowMinutes == 0 {
			m.Passive.WindowMinutes = 5
		}
	}
}

func (c *HTTPConfig) normalize() error {
	if c.URL = strings.Trim(c.URL, " "); c.URL == "" {
		return invalid("http.url", "is required")
	}
	if err := plainText("http.url", c.URL); err != nil {
		return err
	}
	if len(c.URL) > maxURLBytes {
		return invalid("http.url", "must be at most 2048 bytes")
	}
	for _, r := range c.URL {
		if r <= ' ' || r == 0x7f {
			return invalid("http.url", "must not contain spaces or control characters")
		}
	}
	u, err := url.Parse(c.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.Opaque != "" {
		return invalid("http.url", "must be an http or https URL")
	}
	if u.User != nil {
		return invalid("http.url", "credentials are not allowed")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return invalid("http.url", "port must be between 1 and 65535")
		}
	}

	switch c.Method {
	case "":
		c.Method = "GET"
	case "GET", "HEAD":
	default:
		return invalid("http.method", "must be GET or HEAD")
	}
	if strings.TrimSpace(c.ExpectedStatus) == "" {
		c.ExpectedStatus = "200-399"
	}
	if err := plainText("http.expected_status", c.ExpectedStatus); err != nil {
		return err
	}
	ranges, err := ParseExpectedStatus(c.ExpectedStatus)
	if err != nil {
		return invalid("http.expected_status", "%s", err.Error())
	}
	c.ExpectedStatus = canonicalStatus(ranges)

	if err := plainText("http.keyword", c.Keyword); err != nil {
		return err
	}
	if len(c.Keyword) > maxKeywordLen {
		return invalid("http.keyword", "must be at most 200 bytes")
	}
	if err := plainText("http.keyword_mode", c.KeywordMode); err != nil {
		return err
	}
	switch {
	case c.Keyword == "":
		if c.KeywordMode != "" && c.KeywordMode != "present" && c.KeywordMode != "absent" {
			return invalid("http.keyword_mode", "must be present or absent")
		}
		c.KeywordMode = ""
	case c.Method == "HEAD":
		return invalid("http.keyword", "a HEAD request has no body to search")
	case c.KeywordMode == "":
		c.KeywordMode = "present"
	case c.KeywordMode != "present" && c.KeywordMode != "absent":
		return invalid("http.keyword_mode", "must be present or absent")
	}

	if c.MaxResponseMS < 0 || c.MaxResponseMS > 60000 {
		return invalid("http.max_response_ms", "must be between 0 and 60000")
	}
	if c.HostHeader = strings.Trim(c.HostHeader, " "); c.HostHeader != "" {
		h, err := normalizeHostHeader(c.HostHeader)
		if err != nil {
			return err
		}
		c.HostHeader = h
	}
	return c.normalizeAuth()
}

// normalizeAuth validates the custom headers and the basic auth fields.
func (c *HTTPConfig) normalizeAuth() error {
	if len(c.Headers) > maxHeaders {
		return invalid("http.headers", "at most 20 headers are allowed")
	}
	seen := map[string]bool{}
	for i := range c.Headers {
		h := &c.Headers[i]
		f := "http.headers[" + strconv.Itoa(i) + "]"
		h.Name = strings.TrimSpace(h.Name)
		if err := plainText(f+".name", h.Name); err != nil {
			return err
		}
		if h.Name == "" || len(h.Name) > maxHeaderName || !httpguts.ValidHeaderFieldName(h.Name) {
			return invalid(f+".name", "must be a header name of 1 to 100 letters, digits and !#$%%&'*+-.^_`|~")
		}
		h.Name = http.CanonicalHeaderKey(h.Name)
		switch {
		case reservedHeaders[h.Name]:
			return invalid(f+".name", "%s is set by npme and cannot be changed here", h.Name)
		case h.Name == "Authorization" && c.BasicAuthUser != "":
			return invalid(f+".name", "Authorization cannot be set together with basic auth")
		case seen[h.Name]:
			return invalid(f+".name", "%s is listed twice", h.Name)
		}
		seen[h.Name] = true
		if h.Keep && (!h.Secret || h.Value != "") {
			h.Keep = false
		}
		if err := plainText(f+".value", h.Value); err != nil {
			return err
		}
		if len(h.Value) > maxHeaderValue || !httpguts.ValidHeaderFieldValue(h.Value) {
			return invalid(f+".value", "must be at most 4096 bytes without control characters")
		}
	}
	if err := plainText("http.basic_auth_user", c.BasicAuthUser); err != nil {
		return err
	}
	if c.BasicAuthUser == "" {
		c.BasicAuthPassword, c.BasicAuthKeep = "", false
		return nil
	}
	if len(c.BasicAuthUser) > maxBasicAuth || strings.Contains(c.BasicAuthUser, ":") || hasControl(c.BasicAuthUser) {
		return invalid("http.basic_auth_user", "must be at most 200 bytes without colon or control characters")
	}
	if c.BasicAuthKeep && c.BasicAuthPassword != "" {
		c.BasicAuthKeep = false
	}
	if err := plainText("http.basic_auth_password", c.BasicAuthPassword); err != nil {
		return err
	}
	if len(c.BasicAuthPassword) > maxBasicAuth || hasControl(c.BasicAuthPassword) {
		return invalid("http.basic_auth_password", "must be at most 200 bytes without control characters")
	}
	return nil
}

func hasControl(s string) bool { return strings.IndexFunc(s, unicode.IsControl) >= 0 }

// origin is scheme://host:port of an http(s) URL ("" when it does not parse); stored secrets are kept only while it
// stays the same.
func origin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return strings.ToLower(u.Scheme + "://" + net.JoinHostPort(u.Hostname(), port))
}

// resolveSecrets fills the secret header values and the basic auth password that were not sent (Keep) from old,
// the stored config (nil for a new monitor). They are kept only while the URL's origin stays the same, so a secret
// never goes to another server without being sent again.
func (c *HTTPConfig) resolveSecrets(old *HTTPConfig) error {
	same := old != nil && origin(old.URL) == origin(c.URL)
	again := func(field string, stored bool) error {
		if !stored {
			return invalid(field, "is required: no value is stored yet")
		}
		return invalid(field, "is required again because the URL now points to another server")
	}
	for i := range c.Headers {
		h := &c.Headers[i]
		if !h.Keep {
			continue
		}
		var prev *HTTPHeader
		if old != nil {
			for j := range old.Headers {
				if old.Headers[j].Secret && old.Headers[j].Name == h.Name {
					prev = &old.Headers[j]
				}
			}
		}
		if prev == nil || !same {
			return again("http.headers["+strconv.Itoa(i)+"].value", prev != nil)
		}
		h.Value, h.Keep = prev.Value, false
	}
	if c.BasicAuthKeep {
		stored := old != nil && old.BasicAuthUser != ""
		if !stored || !same {
			return again("http.basic_auth_password", stored)
		}
		c.BasicAuthPassword, c.BasicAuthKeep = old.BasicAuthPassword, false
	}
	return nil
}

// redacted is c without the values of secret headers (config_json and audit form).
func (c HTTPConfig) redacted() HTTPConfig {
	c.Headers = slices.Clone(c.Headers)
	for i := range c.Headers {
		if c.Headers[i].Secret {
			c.Headers[i].Value = ""
		}
	}
	c.BasicAuthPassword = ""
	return c
}

// hasSecrets reports whether c holds a value that is sealed.
func (c *HTTPConfig) hasSecrets() bool {
	if c == nil {
		return false
	}
	return c.BasicAuthUser != "" || slices.ContainsFunc(c.Headers, func(h HTTPHeader) bool { return h.Secret })
}

// normalizeHostHeader accepts host, host:port and [ipv6]:port.
func normalizeHostHeader(s string) (string, error) {
	const field = "http.host_header"
	if err := plainText(field, s); err != nil {
		return "", err
	}
	host, port := s, ""
	if strings.HasPrefix(s, "[") {
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			h = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
			if !strings.HasSuffix(s, "]") {
				return "", invalid(field, "must be a host name")
			}
		} else {
			port = p
		}
		host = h
		if a, err := netip.ParseAddr(host); err != nil || !a.Is6() {
			return "", invalid(field, "must be a host name")
		}
		out := "[" + strings.ToLower(host) + "]"
		if port != "" {
			if err := headerPort(field, port); err != nil {
				return "", err
			}
			out += ":" + port
		}
		return out, nil
	}
	if i := strings.LastIndex(s, ":"); i >= 0 && strings.Count(s, ":") == 1 {
		host, port = s[:i], s[i+1:]
		if err := headerPort(field, port); err != nil {
			return "", err
		}
	}
	if _, err := netip.ParseAddr(host); err == nil && strings.Contains(host, ":") {
		return "", invalid(field, "an IPv6 address needs brackets")
	}
	h, err := normalizeHost(field, host)
	if err != nil {
		return "", err
	}
	if port != "" {
		h += ":" + port
	}
	return h, nil
}

func headerPort(field, p string) error {
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
		return invalid(field, "port must be between 1 and 65535")
	}
	return nil
}

func (c *CertConfig) normalize() error {
	h, err := normalizeHost("cert.host", c.Host)
	if err != nil {
		return err
	}
	c.Host = h
	if c.Port == 0 {
		c.Port = 443
	}
	if err := validPort("cert.port", c.Port); err != nil {
		return err
	}
	if c.ServerName = strings.Trim(c.ServerName, " "); c.ServerName == "" {
		c.ServerName = c.Host
	}
	sn, err := normalizeHost("cert.server_name", c.ServerName)
	if err != nil {
		return err
	}
	c.ServerName = sn
	if c.Days == 0 {
		c.Days = 14
	}
	if c.Days < 1 || c.Days > 365 {
		return invalid("cert.days", "must be between 1 and 365")
	}
	return nil
}

func (c *PassiveConfig) normalize() error {
	if c.ErrorRatePercent == 0 {
		c.ErrorRatePercent = 50
	}
	if c.MinRequests == 0 {
		c.MinRequests = 10
	}
	if c.WindowMinutes == 0 {
		c.WindowMinutes = 5
	}
	if c.ErrorRatePercent < 5 || c.ErrorRatePercent > 100 {
		return invalid("passive.error_rate_percent", "must be between 5 and 100")
	}
	if c.MinRequests < 1 || c.MinRequests > 100000 {
		return invalid("passive.min_requests", "must be between 1 and 100000")
	}
	if c.WindowMinutes < 1 || c.WindowMinutes > 60 {
		return invalid("passive.window_minutes", "must be between 1 and 60")
	}
	return nil
}

func (c *TrafficConfig) defaults() {
	if c.MinPercent == 0 {
		c.MinPercent = 20
	}
	if c.MinBaseline == 0 {
		c.MinBaseline = 100
	}
}

func (c *TrafficConfig) normalize() error {
	c.defaults()
	if c.MinPercent < 1 || c.MinPercent > 99 {
		return invalid("traffic.min_percent", "must be between 1 and 99")
	}
	if c.MinBaseline < 1 || c.MinBaseline > 10000000 {
		return invalid("traffic.min_baseline", "must be between 1 and 10000000")
	}
	return nil
}

// Normalize trims, fills the defaults and validates the page.
func (p *StatusPage) Normalize() error {
	p.Name = strings.Trim(p.Name, " ")
	p.Title = strings.Trim(p.Title, " ")
	if err := label("name", p.Name); err != nil {
		return err
	}
	if err := label("title", p.Title); err != nil {
		return err
	}
	if err := plainText("description", p.Description); err != nil {
		return err
	}
	if utf8.RuneCountInString(p.Description) > maxDescription {
		return invalid("description", "must be at most 1000 characters")
	}
	if p.HostID != "" {
		if err := plainText("host_id", p.HostID); err != nil {
			return err
		}
		if err := validID("host_id", p.HostID); err != nil {
			return err
		}
	}
	if p.HistoryDays == 0 {
		p.HistoryDays = 90
	}
	if p.HistoryDays != 30 && p.HistoryDays != 60 && p.HistoryDays != 90 {
		return invalid("history_days", "must be 30, 60 or 90")
	}
	if len(p.Monitors) < 1 || len(p.Monitors) > maxPageMonitor {
		return invalid("monitors", "must list 1 to 50 monitors")
	}
	seen := map[string]bool{}
	for i := range p.Monitors {
		f := "monitors[" + strconv.Itoa(i) + "]"
		m := &p.Monitors[i]
		m.Label = strings.Trim(m.Label, " ")
		if m.Remote() {
			if err := m.normalizeRemote(f, seen); err != nil {
				return err
			}
			continue
		}
		m.MonitorName = ""
		if err := plainText(f+".monitor_id", m.MonitorID); err != nil {
			return err
		}
		if err := validID(f+".monitor_id", m.MonitorID); err != nil {
			return err
		}
		if seen[m.MonitorID] {
			return invalid(f+".monitor_id", "is listed twice")
		}
		seen[m.MonitorID] = true
		if err := label(f+".label", m.Label); err != nil {
			return err
		}
	}
	return nil
}

// normalizeRemote validates a remote entry f: Instance and MonitorID are IDs, the names labels, and it needs
// Instance + MonitorID or InstanceName + MonitorName. An empty label becomes the monitor name. seen catches an entry
// that names a monitor twice.
func (m *StatusPageMonitor) normalizeRemote(f string, seen map[string]bool) error {
	m.InstanceName, m.MonitorName = strings.Trim(m.InstanceName, " "), strings.Trim(m.MonitorName, " ")
	for _, x := range []struct{ field, v string }{{".instance", m.Instance}, {".monitor_id", m.MonitorID}} {
		if x.v == "" {
			continue
		}
		if err := plainText(f+x.field, x.v); err != nil {
			return err
		}
		if err := validID(f+x.field, x.v); err != nil {
			return err
		}
	}
	for _, x := range []struct{ field, v string }{{".instance_name", m.InstanceName}, {".monitor_name", m.MonitorName}} {
		if x.v == "" {
			continue
		}
		if err := label(f+x.field, x.v); err != nil {
			return err
		}
	}
	byID, byName := m.Instance != "" && m.MonitorID != "", m.InstanceName != "" && m.MonitorName != ""
	if !byID && !byName {
		return invalid(f, "a monitor of another instance needs instance and monitor_id, or instance_name and monitor_name")
	}
	var keys []string
	if byID {
		keys = append(keys, "id\x00"+m.Instance+"\x00"+m.MonitorID)
	}
	if byName {
		keys = append(keys, "name\x00"+m.InstanceName+"\x00"+m.MonitorName)
	}
	for _, key := range keys {
		if seen[key] {
			return invalid(f, "is listed twice")
		}
		seen[key] = true
	}
	if m.Label == "" {
		m.Label = m.MonitorName
	}
	if m.Label == "" {
		return invalid(f+".label", "needs a label or monitor_name")
	}
	return label(f+".label", m.Label)
}
