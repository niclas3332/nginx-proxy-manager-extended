package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
)

// icmpHint is shown when ping checks cannot run (Ruling 9).
const icmpHint = `Ping is not available in this container: start it with --sysctl net.ipv4.ping_group_range="0 2147483647"`

// uptimeFields maps field names of the uptime model to the names of the API.
var uptimeFields = map[string]string{"interval": "interval_seconds", "timeout": "timeout_seconds"}

// uptimeError maps an error of the uptime service to an API problem. Unknown errors are logged and become a 500.
func uptimeError(ctx context.Context, log *slog.Logger, err error) error {
	var verr *hosts.ValidationError
	switch {
	case errors.Is(err, uptime.ErrManaged):
		return Err(http.StatusConflict, "managed_monitor", "This monitor is the default check of a host.",
			"Pause it instead, or turn default checks off in Settings → Uptime.")
	case errors.As(err, &verr):
		field := verr.Field
		if f, ok := uptimeFields[field]; ok {
			field = f
		}
		return Err(http.StatusUnprocessableEntity, "invalid_input", field+": "+verr.Reason,
			"Fix the field named in the detail and send the request again.")
	case errors.Is(err, hosts.ErrInvalid):
		return Err(http.StatusUnprocessableEntity, "invalid_input", err.Error(),
			"Fix the field named in the detail and send the request again.")
	case errors.Is(err, hosts.ErrNotFound):
		return Err(http.StatusNotFound, "not_found", "Not found.",
			"List the objects with the matching GET endpoint to find the ID.")
	case errors.Is(err, hosts.ErrNameTaken):
		return Err(http.StatusConflict, "name_taken", "The name is already taken.", "Choose another name.")
	case errors.Is(err, hosts.ErrConflict):
		// The service wraps the database error after "<what>: "; only <what> is shown.
		what, _, _ := strings.Cut(err.Error(), ": ")
		return Err(http.StatusConflict, "conflict", strings.ToUpper(what[:1])+what[1:]+".", "Load the objects again and choose another host.")
	case errors.Is(err, uptime.ErrRateLimited):
		return huma.ErrorWithHeaders(
			Err(http.StatusTooManyRequests, "rate_limited", "Too many manual checks: at most 10 per minute.",
				"Wait a minute and check again; the monitor keeps running on its interval."),
			http.Header{"Retry-After": {"60"}})
	case errors.Is(err, uptime.ErrOutsideRetention):
		return Err(http.StatusUnprocessableEntity, "range_outside_raw_retention", "The range starts before the oldest stored result.",
			"Raw results are kept for results_days days (GET /api/v1/settings/uptime): use a later from, or get-uptime-history for older data.")
	}
	if p, ok := contextProblem(log, "uptime service", err); ok {
		return p
	}
	log.Error("uptime service", "error", err)
	return internalError()
}

// canMonitor reports whether p has scope on a monitor: through the grants of its host, or globally for a
// monitor without host.
func canMonitor(p authz.Principal, scope authz.Scope, hostID string) bool {
	if hostID == "" {
		return p.Can(scope, authz.KindAll, "*")
	}
	return p.Can(scope, authz.KindHost, hostID)
}

// ---- bodies ----

const managedDoc = "The fields name, type, host_id, http.url, http.host_header, http.verify_tls, http.follow_redirects and tcp of a default check (managed not empty) follow the host and cannot be changed."

type uptimeHTTPInputBody struct {
	URL             string `json:"url" maxLength:"2048" example:"https://shop.example.test/health" doc:"http or https URL without credentials"`
	Method          string `json:"method,omitempty" enum:"GET,HEAD" doc:"Default GET"`
	ExpectedStatus  string `json:"expected_status,omitempty" maxLength:"100" example:"200-399" doc:"Status codes and ranges, comma separated, at most 10 parts. Default 200-399."`
	Keyword         string `json:"keyword,omitempty" doc:"Text (at most 200 bytes, case-sensitive) searched in the first 1 MiB of the body. Not with HEAD."`
	KeywordMode     string `json:"keyword_mode,omitempty" doc:"present (default) or absent: whether the keyword must be in the body"`
	MaxResponseMS   int    `json:"max_response_ms,omitempty" minimum:"0" maximum:"60000" doc:"A slower answer fails the check. 0 (default): off."`
	FollowRedirects *bool  `json:"follow_redirects,omitempty" doc:"Follow up to 5 redirects. Default true."`
	VerifyTLS       *bool  `json:"verify_tls,omitempty" doc:"Verify the certificate of an https URL. Default true."`
	HostHeader      string `json:"host_header,omitempty" maxLength:"260" doc:"Host header to send instead of the URL's host"`

	Headers           []uptimeHeaderInputBody `json:"headers,omitempty" maxItems:"20" doc:"Request headers sent with every check, at most 20. An API key is a header with secret true."`
	BasicAuthUser     string                  `json:"basic_auth_user,omitempty" maxLength:"200" doc:"User name for HTTP basic auth; empty: no basic auth"`
	BasicAuthPassword *string                 `json:"basic_auth_password,omitempty" maxLength:"200" doc:"Password for basic auth (write-only, never returned). Omitted on an update: the stored password stays while the URL keeps its scheme, host and port."`
	BasicAuthPassSet  bool                    `json:"basic_auth_password_set,omitempty" readOnly:"true" doc:"Ignored; returned by the server"`
}

type uptimeHeaderInputBody struct {
	Name   string  `json:"name" minLength:"1" maxLength:"100" example:"X-Api-Key"`
	Value  *string `json:"value,omitempty" maxLength:"4096" doc:"Header value. For a secret header it is write-only; omitted on an update, the stored value stays while the URL keeps its scheme, host and port (else 422 invalid_input)."`
	Secret bool    `json:"secret,omitempty" doc:"Seal the value and never return it (API keys, tokens). Default false."`
}

type uptimeHeaderBody struct {
	Name   string  `json:"name"`
	Value  *string `json:"value,omitempty" doc:"Absent for a secret header"`
	Secret bool    `json:"secret"`
}

type uptimeHTTPBody struct {
	URL             string `json:"url"`
	Method          string `json:"method" doc:"GET or HEAD"`
	ExpectedStatus  string `json:"expected_status" example:"200-399"`
	Keyword         string `json:"keyword"`
	KeywordMode     string `json:"keyword_mode" doc:"present or absent; empty without keyword"`
	MaxResponseMS   int    `json:"max_response_ms" doc:"0: off"`
	FollowRedirects bool   `json:"follow_redirects"`
	VerifyTLS       bool   `json:"verify_tls"`
	HostHeader      string `json:"host_header"`

	Headers          []uptimeHeaderBody `json:"headers" doc:"Request headers; the values of secret headers are never returned"`
	BasicAuthUser    string             `json:"basic_auth_user" doc:"Empty: no basic auth"`
	BasicAuthPassSet bool               `json:"basic_auth_password_set" doc:"A basic auth password is stored (it is never returned)"`
}

type uptimeTCPBody struct {
	Host string `json:"host" maxLength:"253" example:"192.0.2.10" doc:"IP address or host name"`
	Port int    `json:"port" minimum:"1" maximum:"65535" example:"5432"`
}

type uptimePingBody struct {
	Host string `json:"host" maxLength:"253" example:"192.0.2.10" doc:"IP address or host name"`
}

type uptimeCertInputBody struct {
	Host       string `json:"host" maxLength:"253" example:"shop.example.test" doc:"IP address or host name to connect to"`
	Port       int    `json:"port,omitempty" minimum:"0" maximum:"65535" doc:"Default 443"`
	ServerName string `json:"server_name,omitempty" maxLength:"253" doc:"TLS server name (SNI). Default: host."`
	Days       int    `json:"days,omitempty" minimum:"0" maximum:"365" doc:"Fail when the certificate expires in fewer days, 1..365. Default 14."`
	Verify     *bool  `json:"verify,omitempty" doc:"Verify the chain and the name. Default true."`
}

type uptimeCertBody struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	ServerName string `json:"server_name"`
	Days       int    `json:"days"`
	Verify     bool   `json:"verify"`
}

type uptimePassiveInputBody struct {
	ErrorRatePercent int `json:"error_rate_percent,omitempty" minimum:"0" maximum:"100" doc:"Fail when at least this share of the upstream requests fails, 5..100. Default 50."`
	MinRequests      int `json:"min_requests,omitempty" minimum:"0" maximum:"100000" doc:"Only judge a window with at least this many requests. Default 10."`
	WindowMinutes    int `json:"window_minutes,omitempty" minimum:"0" maximum:"60" doc:"Window length in minutes, 1..60. Default 5."`
}

type uptimePassiveBody struct {
	ErrorRatePercent int `json:"error_rate_percent"`
	MinRequests      int `json:"min_requests"`
	WindowMinutes    int `json:"window_minutes"`
}

type uptimeTrafficBody struct {
	MinPercent  int `json:"min_percent,omitempty" minimum:"0" maximum:"99" doc:"Fail when the last 60 minutes have less than this share of the baseline, 1..99. Default 20."`
	MinBaseline int `json:"min_baseline,omitempty" minimum:"0" maximum:"10000000" doc:"Only judge when the baseline has at least this many requests per hour. Default 100."`
}

type uptimeMonitorInputBody struct {
	Name             string                  `json:"name" minLength:"1" maxLength:"100" example:"Shop health"`
	Type             string                  `json:"type" enum:"http,tcp,ping,cert,passive,traffic" doc:"Set exactly the block of this type. passive (error rate of a proxy host's upstream) and traffic (requests of a host against the same hour on the previous 7 days; needs analytics storage) need host_id."`
	Enabled          *bool                   `json:"enabled,omitempty" doc:"Default true; false keeps the monitor paused"`
	HostID           string                  `json:"host_id,omitempty" maxLength:"64" doc:"Host the monitor belongs to: it follows the grants of the host and pauses while the host is disabled. Empty: no host (needs the scope on all resources)."`
	IntervalSeconds  int                     `json:"interval_seconds,omitempty" minimum:"0" maximum:"86400" doc:"20..86400. 0 or omitted: 60 (cert: 21600). passive: always 60, traffic: always 300."`
	TimeoutSeconds   int                     `json:"timeout_seconds,omitempty" minimum:"0" maximum:"60" doc:"1..60 and shorter than the interval. 0 or omitted: 10 (cert: 15)."`
	FailureThreshold int                     `json:"failure_threshold,omitempty" minimum:"0" maximum:"10" doc:"Failed checks in a row before the monitor is down, 1..10. 0 or omitted: 3 (passive: 2, traffic: 1)."`
	Severity         string                  `json:"severity,omitempty" enum:"warning,critical" doc:"Severity of the down notification. Default warning; critical is sent during quiet hours too."`
	HTTP             *uptimeHTTPInputBody    `json:"http,omitempty" doc:"Type http only"`
	TCP              *uptimeTCPBody          `json:"tcp,omitempty" doc:"Type tcp only"`
	Ping             *uptimePingBody         `json:"ping,omitempty" doc:"Type ping only"`
	Cert             *uptimeCertInputBody    `json:"cert,omitempty" doc:"Type cert only"`
	Passive          *uptimePassiveInputBody `json:"passive,omitempty" doc:"Type passive only; omitted: the defaults"`
	Traffic          *uptimeTrafficBody      `json:"traffic,omitempty" doc:"Type traffic only; omitted: the defaults"`
	CheckFrom        *uptimeCheckFromInput   `json:"check_from,omitempty" doc:"Where the checks run (fleet controller only). Omitted: this instance. Not for passive, traffic and default checks."`
	DownRule         string                  `json:"down_rule,omitempty" enum:"any,majority,all" doc:"With several locations: down when any, a majority or all (default) of the locations with a result are down. Locations that are offline or have no recent result are ignored; when none is left the state is unknown (an open incident stays open until a location reports again)."`
}

type uptimeCheckFromInput struct {
	Mode      string   `json:"mode" enum:"local,selected,all" doc:"local: this instance (default); selected: the listed instances; all: this instance and every instance of the fleet"`
	Instances []string `json:"instances,omitempty" maxItems:"21" doc:"With selected: instance IDs or names, local = this instance (the controller); at most 20 instances plus local, each once. Ignored for the other modes."`
}

type uptimeCheckFromBody struct {
	Mode          string   `json:"mode" enum:"local,selected,all"`
	Instances     []string `json:"instances" doc:"With selected: the instance IDs (local = this instance); instances that no longer exist are left out"`
	InstanceNames []string `json:"instance_names" doc:"The names of instances in the same order; local stays local"`
}

type uptimeLocationBody struct {
	ID          string    `json:"id" doc:"Instance ID, or local for this instance"`
	Name        string    `json:"name"`
	State       string    `json:"state" enum:"pending,up,down,unknown" doc:"pending: no result yet; unknown: the instance is offline, runs another version or sent no recent result"`
	LastCheckAt time.Time `json:"last_check_at,omitzero" doc:"Absent before the first result"`
	LastMS      int       `json:"last_ms" doc:"-1 without one"`
	LastError   string    `json:"last_error"`
	StatusCode  int       `json:"status_code" doc:"HTTP status, 0 for other types"`
}

type uptimePercentBody struct {
	H24 *float64 `json:"h24" nullable:"true" doc:"Percent of the checks in the last 24 hours that were not down; null without checks"`
	D7  *float64 `json:"d7" nullable:"true"`
	D30 *float64 `json:"d30" nullable:"true"`
}

type uptimeHourBody struct {
	Start  time.Time `json:"start"`
	Checks int       `json:"checks"`
	Down   int       `json:"down" doc:"Checks in state down"`
}

type uptimePassiveWindowBody struct {
	Requests int `json:"requests" doc:"Upstream requests in the window"`
	Errors   int `json:"errors" doc:"Failed upstream requests (5xx or no answer)"`
}

type uptimeMonitorBody struct {
	ID               string             `json:"id"`
	Name             string             `json:"name"`
	Type             string             `json:"type" enum:"http,tcp,ping,cert,passive,traffic"`
	Enabled          bool               `json:"enabled"`
	HostID           string             `json:"host_id"`
	Managed          string             `json:"managed" doc:"Empty for your own monitors; http, tcp or passive for the default checks of a host, which cannot be deleted (pause them to opt out). Their name, type, host_id, http.url, http.host_header, http.verify_tls, http.follow_redirects and tcp follow the host and cannot be changed."`
	IntervalSeconds  int                `json:"interval_seconds"`
	TimeoutSeconds   int                `json:"timeout_seconds"`
	FailureThreshold int                `json:"failure_threshold"`
	Severity         string             `json:"severity" enum:"warning,critical"`
	HTTP             *uptimeHTTPBody    `json:"http,omitempty"`
	TCP              *uptimeTCPBody     `json:"tcp,omitempty"`
	Ping             *uptimePingBody    `json:"ping,omitempty"`
	Cert             *uptimeCertBody    `json:"cert,omitempty"`
	Passive          *uptimePassiveBody `json:"passive,omitempty"`
	Traffic          *uptimeTrafficBody `json:"traffic,omitempty"`

	State          string                   `json:"state" enum:"pending,up,down,unknown,paused"`
	PausedReason   string                   `json:"paused_reason" doc:"Empty, paused (paused by a user) or host_disabled"`
	StateSince     time.Time                `json:"state_since"`
	Failures       int                      `json:"failures" doc:"Failed checks in a row"`
	LastCheckAt    time.Time                `json:"last_check_at,omitzero" doc:"Absent before the first check"`
	LastMS         int                      `json:"last_ms" doc:"Response time of the last check in ms; -1 without one"`
	LastError      string                   `json:"last_error" doc:"Error of the last check, one of fixed texts such as timeout or HTTP 503"`
	CertNotAfter   time.Time                `json:"cert_not_after,omitzero" doc:"Expiry of the certificate seen by the last https or cert check"`
	OpenIncidentID string                   `json:"open_incident_id" doc:"Empty without an open incident"`
	Uptime         uptimePercentBody        `json:"uptime"`
	Last24h        []uptimeHourBody         `json:"last_24h" doc:"24 hourly buckets, oldest first; the last one is the current hour"`
	PassiveWindow  *uptimePassiveWindowBody `json:"passive_window,omitempty" doc:"Traffic in the current window (passive monitors only)"`
	CheckFrom      uptimeCheckFromBody      `json:"check_from"`
	DownRule       string                   `json:"down_rule" enum:"any,majority,all"`
	Locations      []uptimeLocationBody     `json:"locations" doc:"State per location while check_from is not local (held in memory: unknown after a restart and pending after a resume until results arrive); empty otherwise"`
	CreatedAt      time.Time                `json:"created_at"`
	UpdatedAt      time.Time                `json:"updated_at"`
}

type uptimeResultBody struct {
	Time       time.Time `json:"time"`
	OK         bool      `json:"ok" doc:"Whether the check passed"`
	State      string    `json:"state" doc:"up, down or unknown: the state of the monitor after the check (unknown when every location of a multi-location monitor is unknown; pending before its first known result; paused for a manual check of a paused monitor)"`
	MS         int       `json:"ms" doc:"Response time in ms; -1 without one"`
	StatusCode int       `json:"status_code" doc:"HTTP status, 0 for other types"`
	Error      string    `json:"error"`
}

type uptimeHistoryPointBody struct {
	Start  time.Time `json:"start"`
	Checks int       `json:"checks"`
	Failed int       `json:"failed" doc:"Failed checks"`
	Down   int       `json:"down" doc:"Checks in state down"`
	Uptime *float64  `json:"uptime" nullable:"true" doc:"Percent of the checks that were not down; null without checks"`
	AvgMS  *int      `json:"avg_ms" nullable:"true" doc:"Average response time; null without one"`
	MaxMS  *int      `json:"max_ms" nullable:"true" doc:"Slowest response time; null without one"`
}

type uptimeIncidentBody struct {
	ID              string    `json:"id"`
	MonitorID       string    `json:"monitor_id"`
	MonitorName     string    `json:"monitor_name"`
	StartedAt       time.Time `json:"started_at"`
	EndedAt         time.Time `json:"ended_at,omitzero" doc:"Absent while the incident is open"`
	Cause           string    `json:"cause" doc:"Error of the check that opened the incident"`
	DurationSeconds int64     `json:"duration_seconds" doc:"Until ended_at, or until now while open"`
}

type uptimeDownMonitorBody struct {
	ID     string    `json:"id"`
	Name   string    `json:"name"`
	HostID string    `json:"host_id"`
	Since  time.Time `json:"since"`
	Cause  string    `json:"cause" doc:"Error of the last check"`
}

type uptimeSettingsBody struct {
	DefaultChecks  bool   `json:"default_checks" doc:"Every proxy host gets an http check of its upstream and every TCP stream host a tcp check"`
	DefaultPassive bool   `json:"default_passive" doc:"Every proxy host gets a traffic check (error rate of its upstream)"`
	ResultsDays    int    `json:"results_days" doc:"Days raw check results are kept; hourly summaries are kept 400 days"`
	ICMPAvailable  bool   `json:"icmp_available" doc:"Whether ping monitors can run in this container"`
	ICMPHint       string `json:"icmp_hint" doc:"How to enable ping when icmp_available is false; else empty"`
}

// ---- inputs and outputs ----

type uptimeIDInput struct {
	ID string `path:"id"`
}

type uptimeMutateInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate the change without saving it"`
}

type listUptimeMonitorsInput struct {
	HostID string `query:"host_id" maxLength:"64" doc:"Only monitors of this host"`
	Type   string `query:"type" enum:"http,tcp,ping,cert,passive,traffic" doc:"Only monitors of this type"`
	State  string `query:"state" enum:"pending,up,down,unknown,paused" doc:"Only monitors in this state"`
}

type listUptimeMonitorsOutput struct {
	Body struct {
		Monitors []uptimeMonitorBody `json:"monitors"`
	}
}

type getUptimeMonitorOutput struct {
	Body struct {
		Monitor uptimeMonitorBody `json:"monitor"`
	}
}

type createUptimeMonitorInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the monitor without saving it"`
	Body   uptimeMonitorInputBody
}

type updateUptimeMonitorInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate the monitor without saving it"`
	Body   uptimeMonitorInputBody
}

type uptimeMonitorChangeOutput struct {
	Status int
	Body   struct {
		Monitor uptimeMonitorBody `json:"monitor"`
		DryRun  bool              `json:"dry_run"`
	}
}

type checkUptimeMonitorInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Only check that the monitor exists: no probe, and it does not count against the limit"`
}

type checkUptimeMonitorOutput struct {
	Body struct {
		Result *uptimeResultBody `json:"result,omitempty" doc:"Absent for a dry run"`
		DryRun bool              `json:"dry_run"`
	}
}

type listUptimeResultsInput struct {
	ID    string `path:"id"`
	From  string `query:"from" example:"2026-12-16T00:00:00Z" doc:"Start (inclusive), RFC 3339 or unix ms. Default: to minus 24 h, but not before the raw retention (results_days). An earlier from answers 422 range_outside_raw_retention."`
	To    string `query:"to" example:"2026-12-17T00:00:00Z" doc:"End (exclusive), RFC 3339 or unix ms. Default: now."`
	Limit int    `query:"limit" default:"500" minimum:"1" maximum:"5000" doc:"Maximum number of results"`
}

type listUptimeResultsOutput struct {
	Body struct {
		Results []uptimeResultBody `json:"results" doc:"Newest first"`
	}
}

type getUptimeHistoryInput struct {
	ID    string `path:"id"`
	Range string `query:"range" default:"24h" enum:"24h,7d,30d,90d,365d" doc:"24h, 7d and 30d give hourly points, 90d and 365d daily points (days of the instance time zone)"`
}

type getUptimeHistoryOutput struct {
	Body struct {
		Bucket string                   `json:"bucket" enum:"hour,day"`
		Points []uptimeHistoryPointBody `json:"points" doc:"Oldest first; buckets without checks are left out"`
	}
}

type listUptimeIncidentsInput struct {
	MonitorID string `query:"monitor_id" maxLength:"64" doc:"Only incidents of this monitor"`
	Open      bool   `query:"open" doc:"Only open incidents"`
	Limit     int    `query:"limit" default:"50" minimum:"1" maximum:"200" doc:"Maximum number of incidents"`
	Cursor    string `query:"cursor" maxLength:"100" doc:"next_cursor of the previous page"`
}

type listUptimeIncidentsOutput struct {
	Body struct {
		Incidents  []uptimeIncidentBody `json:"incidents" doc:"Newest first"`
		NextCursor string               `json:"next_cursor" doc:"Pass as cursor to get the next page; empty when this page has fewer incidents than limit"`
	}
}

type getUptimeOverviewOutput struct {
	Body struct {
		Up            int                     `json:"up"`
		Down          int                     `json:"down"`
		Pending       int                     `json:"pending"`
		Unknown       int                     `json:"unknown"`
		Paused        int                     `json:"paused"`
		OpenIncidents int                     `json:"open_incidents"`
		DownMonitors  []uptimeDownMonitorBody `json:"down_monitors"`
	}
}

type uptimeSettingsOutput struct {
	Body uptimeSettingsBody
}

type updateUptimeSettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the settings without saving them"`
	Body   struct {
		DefaultChecks  bool `json:"default_checks" doc:"Give every proxy host an http check and every TCP stream host a tcp check"`
		DefaultPassive bool `json:"default_passive" doc:"Give every proxy host a traffic check"`
		ResultsDays    int  `json:"results_days" minimum:"1" maximum:"90" example:"7" doc:"Days raw check results are kept"`
	}
}

type updateUptimeSettingsOutput struct {
	Body struct {
		uptimeSettingsBody
		DryRun bool `json:"dry_run" doc:"true when the settings were only validated and not saved"`
	}
}

// ---- conversions ----

func boolOr(b *bool, def bool) bool {
	if b == nil {
		return def
	}
	return *b
}

// monitorModel builds a monitor from the defaults of its type (so omitted booleans default to true) and the
// fields of b. Blocks of other types are passed on, so validation rejects them.
func monitorModel(b uptimeMonitorInputBody) uptime.Monitor {
	m := uptime.DefaultMonitor(uptime.Type(b.Type))
	m.Name, m.HostID, m.Enabled = b.Name, b.HostID, boolOr(b.Enabled, true)
	if b.IntervalSeconds != 0 {
		m.Interval = time.Duration(b.IntervalSeconds) * time.Second
	}
	if b.TimeoutSeconds != 0 {
		m.Timeout = time.Duration(b.TimeoutSeconds) * time.Second
	}
	if b.FailureThreshold != 0 {
		m.FailureThreshold = b.FailureThreshold
	}
	if b.Severity != "" {
		m.Severity = events.Severity(b.Severity)
	}
	if h := b.HTTP; h != nil {
		m.HTTP = &uptime.HTTPConfig{URL: h.URL, Method: h.Method, ExpectedStatus: h.ExpectedStatus, Keyword: h.Keyword,
			KeywordMode: h.KeywordMode, HostHeader: h.HostHeader, MaxResponseMS: h.MaxResponseMS,
			FollowRedirects: boolOr(h.FollowRedirects, true), VerifyTLS: boolOr(h.VerifyTLS, true), BasicAuthUser: h.BasicAuthUser}
		for _, hd := range h.Headers {
			x := uptime.HTTPHeader{Name: hd.Name, Secret: hd.Secret}
			if hd.Value != nil {
				x.Value = *hd.Value
			} else {
				x.Keep = hd.Secret
			}
			m.HTTP.Headers = append(m.HTTP.Headers, x)
		}
		if h.BasicAuthPassword != nil {
			m.HTTP.BasicAuthPassword = *h.BasicAuthPassword
		} else {
			m.HTTP.BasicAuthKeep = h.BasicAuthUser != ""
		}
	}
	if c := b.TCP; c != nil {
		m.TCP = &uptime.TCPConfig{Host: c.Host, Port: c.Port}
	}
	if c := b.Ping; c != nil {
		m.Ping = &uptime.PingConfig{Host: c.Host}
	}
	if c := b.Cert; c != nil {
		m.Cert = &uptime.CertConfig{Host: c.Host, Port: c.Port, ServerName: c.ServerName, Days: c.Days, Verify: boolOr(c.Verify, true)}
	}
	if c := b.Passive; c != nil {
		m.Passive = &uptime.PassiveConfig{ErrorRatePercent: c.ErrorRatePercent, MinRequests: c.MinRequests, WindowMinutes: c.WindowMinutes}
	}
	if c := b.Traffic; c != nil {
		m.Traffic = &uptime.TrafficConfig{MinPercent: c.MinPercent, MinBaseline: c.MinBaseline}
	}
	if c := b.CheckFrom; c != nil {
		m.CheckFrom = uptime.CheckFrom{Mode: c.Mode, Instances: c.Instances}
	}
	m.DownRule = b.DownRule
	return m
}

// fleetNames names the fleet instances in monitor answers.
type fleetNames struct {
	ids   map[string]string // instance ID → name
	local string            // name of this instance
	// controller: this instance is a fleet controller (also when the role cannot be read, so a read error never
	// hides a stored check_from); elsewhere a stored check_from is answered as local
	controller bool
}

func instanceNames(ctx context.Context, d Deps) fleetNames {
	n := fleetNames{ids: map[string]string{}, local: localName(ctx, d)}
	if d.Fleet != nil {
		role, err := d.Fleet.Role(ctx)
		n.controller = err != nil || role == fleet.RoleController
		for _, i := range d.Fleet.Instances() {
			n.ids[i.ID] = i.Name
		}
	}
	return n
}

// sameCheckFrom reports whether a and b name the same mode and locations (in any order).
func sameCheckFrom(a, b uptime.CheckFrom) bool {
	if cmp.Or(a.Mode, uptime.CheckLocal) != cmp.Or(b.Mode, uptime.CheckLocal) || len(a.Instances) != len(b.Instances) {
		return false
	}
	x, y := slices.Clone(a.Instances), slices.Clone(b.Instances)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

// resolveCheckFrom checks that a monitor that checks from other instances is created on a fleet controller and
// replaces instance names with their IDs (local stays local). old is the stored monitor of an update (nil on create):
// outside a controller an update that sends the stored check_from unchanged is saved as local (the role ended since).
func resolveCheckFrom(ctx context.Context, d Deps, m *uptime.Monitor, old *uptime.MonitorView) error {
	if !m.CheckFrom.Multi() {
		return nil
	}
	const hint = "Checks from other instances need the fleet controller role."
	notController := func() error {
		if old != nil && sameCheckFrom(old.CheckFrom, m.CheckFrom) {
			m.CheckFrom, m.DownRule = uptime.CheckFrom{Mode: uptime.CheckLocal}, uptime.DownAll
			return nil
		}
		return Err(http.StatusUnprocessableEntity, "invalid_input", "check_from: this instance is not a fleet controller.", hint)
	}
	if d.Fleet == nil {
		return notController()
	}
	if err := d.Fleet.RequireController(ctx); errors.Is(err, fleet.ErrWrongRole) {
		return notController()
	} else if err != nil {
		return fleetError(ctx, d, err)
	}
	if m.CheckFrom.Mode != uptime.CheckSelected {
		return nil
	}
	insts := d.Fleet.Instances()
	out := make([]string, len(m.CheckFrom.Instances))
	for i, ref := range m.CheckFrom.Instances {
		if ref == uptime.LocalLocation {
			out[i] = ref
			continue
		}
		for _, in := range insts {
			if in.ID == ref || in.Name == ref {
				out[i] = in.ID
				break
			}
		}
		if out[i] == "" {
			return Err(http.StatusUnprocessableEntity, "invalid_input",
				fmt.Sprintf("check_from.instances[%d]: no instance with this ID or name.", i),
				"List the instances with list-fleet-instances; local is this instance.")
		}
	}
	m.CheckFrom.Instances = out
	return nil
}

func monitorResponse(v uptime.MonitorView, names fleetNames) uptimeMonitorBody {
	b := uptimeMonitorBody{
		ID: v.ID, Name: v.Name, Type: string(v.Type), Enabled: v.Enabled, HostID: v.HostID, Managed: v.Managed,
		IntervalSeconds: int(v.Interval / time.Second), TimeoutSeconds: int(v.Timeout / time.Second),
		FailureThreshold: v.FailureThreshold, Severity: string(v.Severity),
		State: string(v.State), PausedReason: v.Paused, StateSince: v.StateSince, Failures: v.Failures,
		LastCheckAt: v.LastCheckAt, LastMS: v.LastMS, LastError: v.LastError, CertNotAfter: v.CertNotAfter,
		OpenIncidentID: v.IncidentID,
		Uptime:         uptimePercentBody{H24: v.Uptime["24h"], D7: v.Uptime["7d"], D30: v.Uptime["30d"]},
		Last24h:        make([]uptimeHourBody, 0, len(v.Last24)),
		CreatedAt:      v.CreatedAt, UpdatedAt: v.UpdatedAt,
	}
	switch {
	case v.HTTP != nil:
		h := v.HTTP
		b.HTTP = &uptimeHTTPBody{URL: h.URL, Method: h.Method, ExpectedStatus: h.ExpectedStatus, Keyword: h.Keyword,
			KeywordMode: h.KeywordMode, MaxResponseMS: h.MaxResponseMS, FollowRedirects: h.FollowRedirects,
			VerifyTLS: h.VerifyTLS, HostHeader: h.HostHeader, Headers: make([]uptimeHeaderBody, 0, len(h.Headers)),
			BasicAuthUser: h.BasicAuthUser, BasicAuthPassSet: h.BasicAuthUser != ""}
		for _, hd := range h.Headers {
			x := uptimeHeaderBody{Name: hd.Name, Secret: hd.Secret}
			if !hd.Secret {
				x.Value = &hd.Value
			}
			b.HTTP.Headers = append(b.HTTP.Headers, x)
		}
	case v.TCP != nil:
		b.TCP = &uptimeTCPBody{Host: v.TCP.Host, Port: v.TCP.Port}
	case v.Ping != nil:
		b.Ping = &uptimePingBody{Host: v.Ping.Host}
	case v.Cert != nil:
		c := v.Cert
		b.Cert = &uptimeCertBody{Host: c.Host, Port: c.Port, ServerName: c.ServerName, Days: c.Days, Verify: c.Verify}
	case v.Passive != nil:
		c := v.Passive
		b.Passive = &uptimePassiveBody{ErrorRatePercent: c.ErrorRatePercent, MinRequests: c.MinRequests, WindowMinutes: c.WindowMinutes}
	case v.Traffic != nil:
		b.Traffic = &uptimeTrafficBody{MinPercent: v.Traffic.MinPercent, MinBaseline: v.Traffic.MinBaseline}
	}
	for _, h := range v.Last24 {
		b.Last24h = append(b.Last24h, uptimeHourBody{Start: h.Start, Checks: h.Checks, Down: h.Down})
	}
	if w := v.PassiveWindow; w != nil {
		b.PassiveWindow = &uptimePassiveWindowBody{Requests: w.Requests, Errors: w.Errors}
	}
	b.CheckFrom = uptimeCheckFromBody{Mode: cmp.Or(v.CheckFrom.Mode, uptime.CheckLocal), Instances: []string{}, InstanceNames: []string{}}
	b.DownRule = cmp.Or(v.DownRule, uptime.DownAll)
	if !names.controller && v.CheckFrom.Multi() {
		// no longer a controller: this instance checks alone (the scheduler does the same); a save stores local
		b.CheckFrom.Mode, b.DownRule = uptime.CheckLocal, uptime.DownAll
		v.CheckFrom.Instances = nil
	}
	for _, id := range v.CheckFrom.Instances {
		name, ok := names.ids[id]
		if id == uptime.LocalLocation {
			name, ok = id, true
		}
		if ok { // instances that no longer exist are left out
			b.CheckFrom.Instances = append(b.CheckFrom.Instances, id)
			b.CheckFrom.InstanceNames = append(b.CheckFrom.InstanceNames, name)
		}
	}
	if b.CheckFrom.Mode == uptime.CheckSelected && len(b.CheckFrom.Instances) == 0 {
		b.CheckFrom.Mode = uptime.CheckLocal // no listed instance exists any more: this instance checks
	}
	b.Locations = make([]uptimeLocationBody, 0, len(v.Locations))
	for _, l := range v.Locations {
		name := l.Name
		if l.ID == uptime.LocalLocation {
			name = names.local
		} else if n, ok := names.ids[l.ID]; ok {
			name = n
		}
		b.Locations = append(b.Locations, uptimeLocationBody{ID: l.ID, Name: name, State: string(l.State), LastCheckAt: l.LastCheckAt,
			LastMS: l.LastMS, LastError: l.LastError, StatusCode: l.StatusCode})
	}
	return b
}

func resultResponse(r uptime.Result) uptimeResultBody {
	return uptimeResultBody{Time: r.Time, OK: r.OK, State: string(r.State), MS: r.MS, StatusCode: r.StatusCode, Error: r.Error}
}

func historyPoint(b uptime.Bucket) uptimeHistoryPointBody {
	p := uptimeHistoryPointBody{Start: b.Start, Checks: b.Checks, Failed: b.Failed, Down: b.Down}
	if b.Checks > 0 {
		u := float64(b.Checks-b.Down) * 100 / float64(b.Checks)
		p.Uptime = &u
	}
	if b.AvgMS >= 0 {
		avg, maxMS := b.AvgMS, b.MaxMS
		p.AvgMS, p.MaxMS = &avg, &maxMS
	}
	return p
}

func uptimeSettingsResponse(d Deps, s uptime.Settings) uptimeSettingsBody {
	ok, _ := d.Uptime.ICMP()
	b := uptimeSettingsBody{DefaultChecks: s.DefaultChecks, DefaultPassive: s.DefaultPassive, ResultsDays: s.ResultsDays, ICMPAvailable: ok}
	if !ok {
		b.ICMPHint = icmpHint
	}
	return b
}

func registerUptime(h huma.API, d Deps) {
	const tag = "uptime"
	read, write, del := authz.ScopeUptimeRead, authz.ScopeUptimeWrite, authz.ScopeUptimeDelete

	// monitorFor loads a monitor and checks scope on it.
	monitorFor := func(ctx context.Context, id string, scope authz.Scope) (uptime.MonitorView, error) {
		v, err := d.Uptime.GetMonitor(ctx, id)
		if err != nil {
			return uptime.MonitorView{}, uptimeError(ctx, d.Log, err)
		}
		if p, _ := authz.FromContext(ctx); !canMonitor(p, scope, v.HostID) {
			return uptime.MonitorView{}, missingScope(scope)
		}
		return v, nil
	}
	// visibleIDs returns the IDs of the monitors the principal may read, or nil when it may read all.
	visibleIDs := func(ctx context.Context) ([]string, error) {
		p, _ := authz.FromContext(ctx)
		if p.Can(read, authz.KindAll, "*") {
			return nil, nil
		}
		list, err := d.Uptime.ListMonitors(ctx, uptime.MonitorFilter{})
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		ids := []string{}
		for _, v := range list {
			if canMonitor(p, read, v.HostID) {
				ids = append(ids, v.ID)
			}
		}
		return ids, nil
	}
	changeOut := func(ctx context.Context, status int, v uptime.MonitorView, dryRun bool) *uptimeMonitorChangeOutput {
		out := &uptimeMonitorChangeOutput{Status: status}
		out.Body.Monitor, out.Body.DryRun = monitorResponse(v, instanceNames(ctx, d)), dryRun
		return out
	}

	Register(h, huma.Operation{
		OperationID: "list-uptime-monitors", Method: http.MethodGet, Path: "/api/v1/uptime/monitors",
		Summary: "List uptime monitors", Tags: []string{tag},
		Description: "Monitors with their current state, uptime and the last 24 hours. API tokens only see the monitors of hosts they have an uptime:read grant for; monitors without host need the grant on all resources.",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *listUptimeMonitorsInput) (*listUptimeMonitorsOutput, error) {
		if err := checkText("host_id", in.HostID); err != nil {
			return nil, err
		}
		list, err := d.Uptime.ListMonitors(ctx, uptime.MonitorFilter{HostID: in.HostID, Type: in.Type, State: in.State})
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		p, _ := authz.FromContext(ctx)
		out := &listUptimeMonitorsOutput{}
		out.Body.Monitors = make([]uptimeMonitorBody, 0, len(list))
		names := instanceNames(ctx, d)
		for _, v := range list {
			if canMonitor(p, read, v.HostID) {
				out.Body.Monitors = append(out.Body.Monitors, monitorResponse(v, names))
			}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-uptime-monitor", Method: http.MethodGet, Path: "/api/v1/uptime/monitors/{id}",
		Summary: "Get an uptime monitor", Tags: []string{tag},
	}, OpMeta{Scope: read}, func(ctx context.Context, in *uptimeIDInput) (*getUptimeMonitorOutput, error) {
		v, err := monitorFor(ctx, in.ID, read)
		if err != nil {
			return nil, err
		}
		out := &getUptimeMonitorOutput{}
		out.Body.Monitor = monitorResponse(v, instanceNames(ctx, d))
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-uptime-monitor", Method: http.MethodPost, Path: "/api/v1/uptime/monitors",
		Summary:       "Create an uptime monitor",
		Description:   "Answers 201, or 200 with dry_run=true (nothing is saved). The monitor starts pending and runs its first check within a minute. A monitor with host_id needs uptime:write on that host and the host must exist (else 422 invalid_input); without host_id it needs uptime:write on all resources. Default checks of hosts are created by npme, not here. At most 1000 monitors of your own (default checks do not count).",
		Tags:          []string{tag},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: write}, func(ctx context.Context, in *createUptimeMonitorInput) (*uptimeMonitorChangeOutput, error) {
		if err := checkText("host_id", in.Body.HostID); err != nil {
			return nil, err
		}
		if p, _ := authz.FromContext(ctx); !canMonitor(p, write, in.Body.HostID) {
			return nil, missingScope(write)
		}
		m := monitorModel(in.Body)
		if err := resolveCheckFrom(ctx, d, &m, nil); err != nil {
			return nil, err
		}
		v, err := d.Uptime.CreateMonitor(ctx, actorOf(ctx, in.ip), m, in.DryRun)
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		status := http.StatusCreated
		if in.DryRun {
			status = http.StatusOK
		}
		return changeOut(ctx, status, v, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "update-uptime-monitor", Method: http.MethodPut, Path: "/api/v1/uptime/monitors/{id}",
		Summary:     "Update an uptime monitor",
		Description: "Replaces the whole definition; the state stays. Send the current values back with your changes: omitted fields get their defaults, omitted booleans are true, and an omitted enabled resumes a paused monitor. " + managedDoc + " Sending other values for them answers 422 invalid_input. Moving a monitor to another host needs uptime:write on both hosts.",
		Tags:        []string{tag},
	}, OpMeta{Scope: write}, func(ctx context.Context, in *updateUptimeMonitorInput) (*uptimeMonitorChangeOutput, error) {
		if err := checkText("host_id", in.Body.HostID); err != nil {
			return nil, err
		}
		old, err := monitorFor(ctx, in.ID, write)
		if err != nil {
			return nil, err
		}
		if p, _ := authz.FromContext(ctx); in.Body.HostID != old.HostID && !canMonitor(p, write, in.Body.HostID) {
			return nil, missingScope(write)
		}
		m := monitorModel(in.Body)
		if err := resolveCheckFrom(ctx, d, &m, &old); err != nil {
			return nil, err
		}
		v, err := d.Uptime.UpdateMonitor(ctx, actorOf(ctx, in.ip), in.ID, m, in.DryRun)
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		return changeOut(ctx, http.StatusOK, v, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-uptime-monitor", Method: http.MethodDelete, Path: "/api/v1/uptime/monitors/{id}",
		Summary:     "Delete an uptime monitor",
		Description: "Deletes the monitor with its results and incidents and removes it from status pages. A default check of a host answers 409 managed_monitor: pause it instead.",
		Tags:        []string{tag},
	}, OpMeta{Scope: del}, func(ctx context.Context, in *uptimeMutateInput) (*uptimeMonitorChangeOutput, error) {
		if _, err := monitorFor(ctx, in.ID, del); err != nil {
			return nil, err
		}
		v, err := d.Uptime.DeleteMonitor(ctx, actorOf(ctx, in.ip), in.ID, in.DryRun)
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		return changeOut(ctx, http.StatusOK, v, in.DryRun), nil
	})

	for _, a := range []struct {
		op, path, summary, desc string
		enabled                 bool
	}{
		{"pause-uptime-monitor", "/pause", "Pause an uptime monitor",
			"Stops the checks; an open incident ends now. This is how to opt out of a default check. With dry_run=true it returns the monitor as it would be.", false},
		{"resume-uptime-monitor", "/resume", "Resume an uptime monitor",
			"Starts the checks again; the monitor is pending until the next check (paused while its host is disabled). With dry_run=true it returns the monitor as it would be.", true},
	} {
		Register(h, huma.Operation{
			OperationID: a.op, Method: http.MethodPost, Path: "/api/v1/uptime/monitors/{id}" + a.path,
			Summary: a.summary, Description: a.desc, Tags: []string{tag},
		}, OpMeta{Scope: write}, func(ctx context.Context, in *uptimeMutateInput) (*uptimeMonitorChangeOutput, error) {
			if _, err := monitorFor(ctx, in.ID, write); err != nil {
				return nil, err
			}
			v, err := d.Uptime.SetMonitorEnabled(ctx, actorOf(ctx, in.ip), in.ID, a.enabled, in.DryRun)
			if err != nil {
				return nil, uptimeError(ctx, d.Log, err)
			}
			return changeOut(ctx, http.StatusOK, v, in.DryRun), nil
		})
	}

	Register(h, huma.Operation{
		OperationID: "check-uptime-monitor", Method: http.MethodPost, Path: "/api/v1/uptime/monitors/{id}/check",
		Summary:     "Run a check now",
		Description: "Runs the check now and returns its result; this can take up to the monitor's timeout (timeout_seconds). While a check of the monitor is already running, it waits for that check and returns its result. The result is stored and counted like a scheduled check. A paused monitor is checked too, but nothing is stored and the result has state paused. At most 10 manual checks per minute (429 rate_limited). With dry_run=true only the monitor is checked to exist: no probe, and it does not count against the limit.",
		Tags:        []string{tag},
	}, OpMeta{Scope: write}, func(ctx context.Context, in *checkUptimeMonitorInput) (*checkUptimeMonitorOutput, error) {
		if _, err := monitorFor(ctx, in.ID, write); err != nil {
			return nil, err
		}
		res, err := d.Uptime.CheckNow(ctx, actorOf(ctx, in.ip), in.ID, in.DryRun)
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		out := &checkUptimeMonitorOutput{}
		out.Body.DryRun = in.DryRun
		if !in.DryRun {
			r := resultResponse(res)
			out.Body.Result = &r
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-uptime-results", Method: http.MethodGet, Path: "/api/v1/uptime/monitors/{id}/results",
		Summary:     "List the stored checks of a monitor",
		Description: "Raw results, newest first. They are kept results_days days (GET /api/v1/settings/uptime): a range that starts earlier answers 422 range_outside_raw_retention; use get-uptime-history for longer ranges.",
		Tags:        []string{tag},
	}, OpMeta{Scope: read}, func(ctx context.Context, in *listUptimeResultsInput) (*listUptimeResultsOutput, error) {
		if _, err := monitorFor(ctx, in.ID, read); err != nil {
			return nil, err
		}
		to := d.Now()
		if in.To != "" {
			t, err := parseAnalyticsTime("to", in.To)
			if err != nil {
				return nil, err
			}
			to = t
		}
		var from time.Time // zero: the service uses to minus 24 h, but not before the raw retention
		if in.From != "" {
			t, err := parseAnalyticsTime("from", in.From)
			if err != nil {
				return nil, err
			}
			from = t
		}
		list, err := d.Uptime.Results(ctx, in.ID, from, to, in.Limit)
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		out := &listUptimeResultsOutput{}
		out.Body.Results = make([]uptimeResultBody, 0, len(list))
		for _, r := range list {
			out.Body.Results = append(out.Body.Results, resultResponse(r))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-uptime-history", Method: http.MethodGet, Path: "/api/v1/uptime/monitors/{id}/history",
		Summary:     "Get the uptime history of a monitor",
		Description: "Checks, failures, uptime and response times per hour (24h, 7d, 30d) or per day (90d, 365d) from the hourly summaries, which are kept 400 days.",
		Tags:        []string{tag},
	}, OpMeta{Scope: read}, func(ctx context.Context, in *getUptimeHistoryInput) (*getUptimeHistoryOutput, error) {
		if _, err := monitorFor(ctx, in.ID, read); err != nil {
			return nil, err
		}
		buckets, daily, err := d.Uptime.History(ctx, in.ID, in.Range)
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		out := &getUptimeHistoryOutput{}
		out.Body.Bucket = "hour"
		if daily {
			out.Body.Bucket = "day"
		}
		out.Body.Points = make([]uptimeHistoryPointBody, 0, len(buckets))
		for _, b := range buckets {
			out.Body.Points = append(out.Body.Points, historyPoint(b))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-uptime-incidents", Method: http.MethodGet, Path: "/api/v1/uptime/incidents",
		Summary:     "List uptime incidents, newest first",
		Description: "An incident starts when a monitor goes down and ends when it is up again or paused. API tokens only see incidents of the monitors they can read.",
		Tags:        []string{tag},
	}, OpMeta{Scope: read}, func(ctx context.Context, in *listUptimeIncidentsInput) (*listUptimeIncidentsOutput, error) {
		if err := checkText("monitor_id", in.MonitorID); err != nil {
			return nil, err
		}
		f := uptime.IncidentFilter{OpenOnly: in.Open, Limit: in.Limit}
		if in.Cursor != "" {
			c, err := audit.ParseCursor(in.Cursor)
			if err != nil {
				return nil, invalidAnalyticsInput("cursor", "must be next_cursor of the previous page")
			}
			f.Cursor = &c
		}
		if in.MonitorID != "" {
			if _, err := monitorFor(ctx, in.MonitorID, read); err != nil {
				return nil, err
			}
			f.MonitorIDs = []string{in.MonitorID}
		} else {
			ids, err := visibleIDs(ctx)
			if err != nil {
				return nil, err
			}
			f.MonitorIDs = ids
		}
		list, err := d.Uptime.Incidents(ctx, f)
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		now := d.Now()
		out := &listUptimeIncidentsOutput{}
		out.Body.Incidents = make([]uptimeIncidentBody, 0, len(list))
		for _, i := range list {
			end := i.EndedAt
			if end.IsZero() {
				end = now
			}
			out.Body.Incidents = append(out.Body.Incidents, uptimeIncidentBody{
				ID: i.ID, MonitorID: i.MonitorID, MonitorName: i.MonitorName, StartedAt: i.StartedAt, EndedAt: i.EndedAt,
				Cause: i.Cause, DurationSeconds: max(int64(end.Sub(i.StartedAt)/time.Second), 0),
			})
		}
		if len(list) > 0 && len(list) >= in.Limit {
			out.Body.NextCursor = list[len(list)-1].Cursor().String()
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-uptime-overview", Method: http.MethodGet, Path: "/api/v1/uptime/overview",
		Summary:     "Get the uptime overview",
		Description: "Monitors per state, open incidents and the monitors that are down. API tokens only count the monitors they can read.",
		Tags:        []string{tag},
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*getUptimeOverviewOutput, error) {
		ids, err := visibleIDs(ctx)
		if err != nil {
			return nil, err
		}
		o, err := d.Uptime.Overview(ctx, ids)
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		out := &getUptimeOverviewOutput{}
		b := &out.Body
		b.Up, b.Down, b.Pending, b.Unknown, b.Paused, b.OpenIncidents = o.Up, o.Down, o.Pending, o.Unknown, o.Paused, o.OpenIncidents
		b.DownMonitors = make([]uptimeDownMonitorBody, 0, len(o.DownMonitors))
		for _, v := range o.DownMonitors {
			b.DownMonitors = append(b.DownMonitors, uptimeDownMonitorBody{ID: v.ID, Name: v.Name, HostID: v.HostID, Since: v.StateSince, Cause: v.LastError})
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-uptime-settings", Method: http.MethodGet, Path: "/api/v1/settings/uptime",
		Summary: "Get the uptime settings", Tags: []string{tag},
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*uptimeSettingsOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		s, err := d.Uptime.Settings(ctx)
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		return &uptimeSettingsOutput{Body: uptimeSettingsResponse(d, s)}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-uptime-settings", Method: http.MethodPut, Path: "/api/v1/settings/uptime",
		Summary:     "Change the uptime settings",
		Description: "Replaces all settings and returns the saved settings; with dry_run=true it only validates them and saves nothing. Turning default checks on creates the missing ones; turning them off creates no new ones and keeps the existing ones. Recorded in the audit log as settings.uptime_updated.",
		Tags:        []string{tag},
	}, OpMeta{Scope: write}, func(ctx context.Context, in *updateUptimeSettingsInput) (*updateUptimeSettingsOutput, error) {
		if err := requireGlobal(ctx, write); err != nil {
			return nil, err
		}
		saved, err := d.Uptime.UpdateSettings(ctx, actorOf(ctx, in.ip), uptime.Settings{
			DefaultChecks: in.Body.DefaultChecks, DefaultPassive: in.Body.DefaultPassive, ResultsDays: in.Body.ResultsDays,
		}, in.DryRun)
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		out := &updateUptimeSettingsOutput{}
		out.Body.uptimeSettingsBody, out.Body.DryRun = uptimeSettingsResponse(d, saved), in.DryRun
		return out, nil
	})
}
