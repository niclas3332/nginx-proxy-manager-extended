package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// AnalyticsSettingsBody is the request body of PUT /settings/analytics.
type AnalyticsSettingsBody struct {
	Privacy          string             `json:"privacy" example:"anonymize_after" doc:"Global privacy level: full, anonymize_after, anonymous (IPv4 /24, IPv6 /48), no_ip or off (no rows; metrics still count). Hosts can set their own level. A stricter level also applies to stored rows; a looser level never restores data."`
	AnonymizeDays    int                `json:"anonymize_days" example:"7" doc:"For anonymize_after: days until a full IP is truncated (1..3650)"`
	RawRetentionDays int                `json:"raw_retention_days" example:"30" doc:"Days raw request rows are kept (1..3650). Minute rollups are kept 7 days, hour rollups 365 days, day rollups forever."`
	Bots             string             `json:"bots" example:"store" doc:"store or drop (bot requests get no row; metrics still count)"`
	Hide             *AnalyticsHideBody `json:"hide,omitempty" doc:"Traffic classes the analytics answers leave out unless the query asks for them (traffic=all, remote or local). Omitted: the stored value stays."`
	OwnExtra         []string           `json:"own_extra,omitempty" maxItems:"100" doc:"Further own addresses besides the scanner's never-block entries (its CIDRs, hostname entries and the fleet's addresses): IP addresses, CIDRs and host names (at most 20, resolved every 5 minutes; the last good answer is kept). Requests from them are traffic class own. Omitted: the stored list stays; [] clears it."`
}

// AnalyticsHideBody are the hidden traffic classes of the analytics settings.
type AnalyticsHideBody struct {
	Own     bool `json:"own" doc:"Hide own traffic: requests from the own addresses (default true)"`
	Special bool `json:"special" doc:"Hide special addresses: loopback, private ranges (RFC 1918, fc00::/7), link-local and 100.64.0.0/10 (default true)"`
	Checks  bool `json:"checks" doc:"Hide npme's own checks: uptime probes (User-Agent npme-uptime/…) and app health checks (npme-health) (default true)"`
}

// settingsBody returns the API form of s.
func settingsBody(s analytics.Settings) AnalyticsSettingsBody {
	return AnalyticsSettingsBody{Privacy: s.Privacy, AnonymizeDays: s.AnonymizeDays, RawRetentionDays: s.RawRetentionDays, Bots: s.Bots,
		Hide: &AnalyticsHideBody{Own: s.Hide.Own, Special: s.Hide.Special, Checks: s.Hide.Checks}, OwnExtra: slices.Clone(s.OwnExtra)}
}

// settingsFromBody returns the settings of b; hide and own_extra left out keep their values in cur.
func settingsFromBody(b AnalyticsSettingsBody, cur analytics.Settings) analytics.Settings {
	s := analytics.Settings{Privacy: b.Privacy, AnonymizeDays: b.AnonymizeDays, RawRetentionDays: b.RawRetentionDays, Bots: b.Bots,
		Hide: cur.Hide, OwnExtra: slices.Clone(cur.OwnExtra)}
	if b.Hide != nil {
		s.Hide = analytics.HideSettings{Own: b.Hide.Own, Special: b.Hide.Special, Checks: b.Hide.Checks}
	}
	if b.OwnExtra != nil {
		s.OwnExtra = b.OwnExtra
	}
	if s.OwnExtra == nil {
		s.OwnExtra = []string{}
	}
	return s
}

type analyticsSettingsOutputBody struct {
	AnalyticsSettingsBody
	StoredInvalid bool `json:"stored_invalid" doc:"true when the stored settings could not be read at start: no requests are stored (global level off) until valid settings are saved"`
}

type analyticsSettingsOutput struct {
	Body analyticsSettingsOutputBody
}

type updateAnalyticsSettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the settings without saving them"`
	Body   AnalyticsSettingsBody
}

type updateAnalyticsSettingsOutputBody struct {
	AnalyticsSettingsBody
	StoredInvalid bool `json:"stored_invalid" doc:"always false: a saved or validated settings object is valid"`
	DryRun        bool `json:"dry_run" doc:"true when the settings were only validated and not saved"`
}

type updateAnalyticsSettingsOutput struct {
	Body updateAnalyticsSettingsOutputBody
}

func analyticsSettingsResponse(s analytics.Settings, invalid bool) *analyticsSettingsOutput {
	return &analyticsSettingsOutput{Body: analyticsSettingsOutputBody{AnalyticsSettingsBody: settingsBody(s), StoredInvalid: invalid}}
}

func analyticsUnavailable() error {
	return Err(http.StatusServiceUnavailable, "analytics_unavailable", "Analytics are not available.",
		"Analytics are turned off (NPME_ANALYTICS=off) or the analytics database could not be opened. Check the server logs.")
}

func registerAnalytics(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "get-analytics-settings", Method: http.MethodGet, Path: "/api/v1/settings/analytics",
		Summary: "Get the analytics settings", Tags: []string{"analytics"},
	}, OpMeta{Scope: authz.ScopeAnalyticsRead}, func(ctx context.Context, _ *struct{}) (*analyticsSettingsOutput, error) {
		if d.Analytics == nil {
			return nil, analyticsUnavailable()
		}
		return analyticsSettingsResponse(d.Analytics.Settings(), d.Analytics.SettingsInvalid()), nil
	})

	Register(h, huma.Operation{
		OperationID: "update-analytics-settings", Method: http.MethodPut, Path: "/api/v1/settings/analytics",
		Summary: "Change the analytics settings", Tags: []string{"analytics"},
		Description: "Replaces all settings and returns the saved settings; with dry_run=true it only validates them and saves nothing. Recorded in the audit log as analytics_settings.updated.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateAnalyticsSettingsInput) (*updateAnalyticsSettingsOutput, error) {
		if d.Analytics == nil {
			return nil, analyticsUnavailable()
		}
		p, _ := authz.FromContext(ctx)
		saved, err := d.Analytics.UpdateSettings(ctx, p, in.ip, settingsFromBody(in.Body, d.Analytics.Settings()), in.DryRun)
		if errors.Is(err, hosts.ErrInvalid) {
			return nil, Err(http.StatusUnprocessableEntity, "invalid_input", err.Error(),
				"Fix the field named in the detail and send the request again.")
		}
		if err != nil {
			d.Log.Error("update analytics settings", "error", err)
			return nil, internalError()
		}
		return &updateAnalyticsSettingsOutput{Body: updateAnalyticsSettingsOutputBody{AnalyticsSettingsBody: settingsBody(saved), DryRun: in.DryRun}}, nil
	})

	registerAnalyticsQueries(h, d)
}

// AnalyticsFilterParams are the filter query parameters of every analytics query.
// Text filters are at most 2048 (path, referrer_domain) or 512 characters, valid
// UTF-8 and without NUL bytes (Postgres rejects both in text).
type AnalyticsFilterParams struct {
	From        string `query:"from" example:"2026-12-15T00:00:00Z" doc:"Start of the range (inclusive): unix ms or RFC 3339. Default: to minus 24 h."`
	To          string `query:"to" example:"1765929600000" doc:"End of the range (exclusive): unix ms or RFC 3339. Default: now."`
	Host        string `query:"host" maxLength:"512" doc:"Only this host ID; _ is the default server (requests for unknown domains). Tokens need analytics:read on the host."`
	Domain      string `query:"domain" maxLength:"512" example:"example.com" doc:"Only this domain; _ is the default server"`
	Country     string `query:"country" maxLength:"512" example:"DE" doc:"Only this ISO 3166-1 alpha-2 country code"`
	StatusClass string `query:"status_class" example:"5" doc:"Only this status class: 1..5 (1xx..5xx); 0 or omitted: any"`
	Bots        string `query:"bots" example:"exclude" doc:"include (default), exclude or only"`

	Path           string `query:"path" maxLength:"2048" example:"/index.html" doc:"Only this path (exact match, without query string). Raw-only filter: needs a range inside the raw retention."`
	ReferrerDomain string `query:"referrer_domain" maxLength:"2048" example:"www.example.test" doc:"Only requests with a referrer from this domain. Raw-only filter: needs a range inside the raw retention."`
	Browser        string `query:"browser" maxLength:"512" example:"Chrome" doc:"Only this browser name. Raw-only filter: needs a range inside the raw retention."`
	OS             string `query:"os" maxLength:"512" example:"Windows" doc:"Only this operating system name. Raw-only filter: needs a range inside the raw retention."`
	Device         string `query:"device" maxLength:"512" example:"mobile" doc:"Only this device type: desktop, mobile, tablet, bot or other. Raw-only filter: needs a range inside the raw retention."`
	ASN            string `query:"asn" example:"64500" doc:"Only this autonomous system number (decimal, 1 or more). Raw-only filter: needs a range inside the raw retention."`
	IP             string `query:"ip" maxLength:"512" example:"203.0.113.5" doc:"Only this client IP, or the CIDR of a truncated IP as shown in the request list; never matches rows without a stored IP. Raw-only filter: needs a range inside the raw retention."`
	Status         string `query:"status" example:"404" doc:"Only this status code (100..599). Raw-only filter: needs a range inside the raw retention."`

	Traffic string `query:"traffic" example:"all" doc:"Traffic classes: empty (default) = every class the analytics settings do not hide (hide: own, special, checks), all, remote (requests from other addresses, also to honeypot hosts) or local (special addresses, own addresses and npme's checks). Every table holds the class, so it never needs raw rows. Answers say hidden: true when some class was left out."`

	Filter []string `query:"filter,explode" maxItems:"20" example:"path:prefix:/api" doc:"Filter conditions field:op:values, repeat the parameter for more (at most 20, each at most 4096 characters). All conditions and the single filters above must match (AND); the values of one condition are alternatives (OR), separated by commas (\\, is a comma and \\\\ a backslash inside a value; at most 20 values). Fields and operators: domain, path, referrer_domain, browser, os, method, user_agent: is, not, contains, prefix (contains and prefix ignore case); status, asn: is, not, between (two values low,high); country, device, bot (true or false), status_class (1..5), ip (an address or a CIDR; a CIDR also matches truncated IPs inside it; not keeps rows without IP), blocked (the check that refused the request: none, scanner, crowdsec, ua, rate, conn, appsec, captcha, deny, misdirected, honeypot), rule (the blocking rule a request hit: none, attack_paths, default_server, no_user_agent, user_agents, honeypot): is, not. not means none of the values. domain conditions and country, status_class, bot, blocked and rule conditions also work on daily data; every other condition is raw-only and needs a range inside the raw retention."`
}

type AnalyticsTotalsBody struct {
	Requests      int64   `json:"requests"`
	BytesOut      int64   `json:"bytes_out" doc:"Bytes sent to clients"`
	BytesIn       int64   `json:"bytes_in" doc:"Request bytes received"`
	Visitors      *int64  `json:"visitors" nullable:"true" doc:"Unique visitors without bots: the daily visitors of the whole closed UTC days in the range plus the distinct visitors of the raw rows of the rest. The visitor hash changes every UTC day, so a visitor on several days counts once per day. With the country, status_class or bots filter only raw rows count; null when the range then starts before the raw retention. With a raw-only filter: the distinct visitors of the raw rows of the range."`
	ErrorRate     float64 `json:"error_rate" doc:"5xx responses / requests (0..1)"`
	AvgResponseMS float64 `json:"avg_response_ms" doc:"Average request time in milliseconds of the requests that are not long-lived (WebSocket upgrades and server-sent events count as requests, never in response times); 0 without such requests"`
}

type analyticsSummaryBody struct {
	From   int64 `json:"from" doc:"Start of the range (unix ms)"`
	To     int64 `json:"to" doc:"End of the range (unix ms, exclusive)"`
	Hidden bool  `json:"hidden,omitempty" doc:"true when some traffic class was left out (see the traffic parameter); absent otherwise"`
	AnalyticsTotalsBody
	Previous *AnalyticsTotalsBody `json:"previous,omitempty" doc:"With compare=previous: the totals of the range of the same length that ends where the first bucket of this range starts (same step)"`
}

type analyticsSummaryInput struct {
	AnalyticsFilterParams
	Compare string `query:"compare" example:"previous" doc:"previous: also return the totals of the previous range of the same length"`
}

type analyticsSummaryOutput struct{ Body analyticsSummaryBody }

type analyticsPointBody struct {
	T             int64   `json:"t" doc:"Bucket start (unix ms)"`
	Requests      int64   `json:"requests"`
	BytesOut      int64   `json:"bytes_out"`
	Errors        int64   `json:"errors" doc:"5xx responses"`
	AvgResponseMS float64 `json:"avg_response_ms" doc:"Average request time of the timed requests (without WebSocket and server-sent events); 0 without them"`
	TimedRequests int64   `json:"timed_requests" doc:"Requests that are not long-lived: the weight of avg_response_ms when buckets or series are merged"`
}

type analyticsSeriesBody struct {
	Key    string               `json:"key" doc:"all (group_by none), host ID (_ = default server), domain (_ = default server), country code (unknown = no country), status class (1xx..5xx, other), or other (the rest after the 10 largest series)"`
	Points []analyticsPointBody `json:"points" doc:"Every bucket from the start of the bucket that contains from up to to, oldest first; buckets without requests have zeros. At most 5000 buckets (422 invalid_input for longer ranges)."`
}

type analyticsTimeseriesBody struct {
	From    int64                 `json:"from"`
	To      int64                 `json:"to"`
	Step    string                `json:"step" doc:"minute (range up to 48 h starting in the last 7 days), hour (up to 90 days starting in the last 365 days) or day"`
	GroupBy string                `json:"group_by"`
	Series  []analyticsSeriesBody `json:"series" doc:"The 10 series with the most requests, then other"`
	Hidden  bool                  `json:"hidden,omitempty" doc:"true when some traffic class was left out (see the traffic parameter); absent otherwise"`
}

type analyticsTimeseriesInput struct {
	AnalyticsFilterParams
	GroupBy string `query:"group_by" example:"status_class" doc:"none (default), host, domain, country or status_class"`
}

type analyticsTimeseriesOutput struct{ Body analyticsTimeseriesBody }

type analyticsTopItemBody struct {
	Key           string   `json:"key" doc:"Value to filter by: domain, path, referrer domain, browser, OS, device, country code, ASN, status code (source raw) or class (source daily or mixed, 2xx), IP or CIDR, bot name"`
	Label         string   `json:"label" doc:"Display name: the ASN organization for asns, else the key"`
	Requests      int64    `json:"requests"`
	Visitors      *int64   `json:"visitors" nullable:"true" doc:"Unique visitors without bots; null where not known: bots, and with source daily or mixed countries, status and domains with the country, status_class or bots filter"`
	AvgResponseMS *float64 `json:"avg_response_ms" nullable:"true" doc:"Average request time in milliseconds without long-lived requests (WebSocket, server-sent events); null for paths, referrers, browsers, os, devices and asns from the daily top lists (source daily or mixed) and for keys with only long-lived requests. slowest_paths leaves long-lived requests out completely."`
}

type analyticsTopBody struct {
	Dimension string                 `json:"dimension"`
	Source    string                 `json:"source" doc:"raw (raw rows only), daily (whole closed UTC days from the day rollups and daily top lists only) or mixed (whole closed UTC days from daily data, the rest of the range from raw rows)"`
	From      int64                  `json:"from"`
	To        int64                  `json:"to"`
	Items     []analyticsTopItemBody `json:"items"`
	Hidden    bool                   `json:"hidden,omitempty" doc:"true when some traffic class was left out (see the traffic parameter); absent otherwise"`
}

type analyticsTopInput struct {
	AnalyticsFilterParams
	Dimension string `path:"dimension" example:"paths" doc:"domains, paths, referrers, browsers, os, devices, countries, asns, status, ips, slowest_paths or bots. ips, slowest_paths and bots need raw rows."`
	Limit     string `query:"limit" example:"10" doc:"1..100, default 10"`
}

type analyticsTopOutput struct{ Body analyticsTopBody }

type analyticsValueItemBody struct {
	Key      string `json:"key" doc:"The value to put into a filter condition"`
	Label    string `json:"label" doc:"Display name: the ASN organization for asns, else the key"`
	Requests int64  `json:"requests"`
}

type analyticsValuesBody struct {
	Dimension string                   `json:"dimension"`
	Source    string                   `json:"source" doc:"raw, daily or mixed as for get-analytics-top; none when the answer needs raw rows and the range starts before the raw retention (items is then empty)"`
	Items     []analyticsValueItemBody `json:"items" doc:"Ordered by requests"`
	Hidden    bool                     `json:"hidden,omitempty" doc:"true when some traffic class was left out (see the traffic parameter); absent otherwise"`
}

type analyticsValuesInput struct {
	AnalyticsFilterParams
	Dimension string `path:"dimension" example:"paths" doc:"domains, paths, referrers, browsers, os, devices, countries, asns, status, ips, methods or user_agents. ips, methods and user_agents need raw rows."`
	Q         string `query:"q" maxLength:"512" example:"api" doc:"Only keys that contain this text (case-insensitive); empty: every key"`
	Limit     string `query:"limit" example:"20" doc:"1..50, default 20"`
}

type analyticsValuesOutput struct{ Body analyticsValuesBody }

type analyticsSplitInput struct {
	AnalyticsFilterParams
	Compare bool `query:"compare" doc:"true: also return previous, the range of the same length right before"`
}

type analyticsSplitStatusBody struct {
	S2xx int64  `json:"s2xx" doc:"2xx responses"`
	S3xx int64  `json:"s3xx" doc:"3xx responses"`
	S4xx int64  `json:"s4xx" doc:"4xx responses (403 and 404 included)"`
	S403 *int64 `json:"s403" nullable:"true" doc:"403 responses, from raw rows only: null when the range starts before the raw retention"`
	S404 *int64 `json:"s404" nullable:"true" doc:"404 responses, from raw rows only: null when the range starts before the raw retention"`
	S5xx int64  `json:"s5xx" doc:"5xx responses"`
}

type analyticsSplitPointBody struct {
	T        int64 `json:"t" doc:"Bucket start (unix ms)"`
	Requests int64 `json:"requests"`
	S2xx     int64 `json:"s2xx"`
	S3xx     int64 `json:"s3xx"`
	S4xx     int64 `json:"s4xx"`
	S5xx     int64 `json:"s5xx"`
}

type AnalyticsSplitPart struct {
	From     int64                     `json:"from" doc:"Start of the range read: from aligned down to the step (unix ms)"`
	To       int64                     `json:"to" doc:"End of the range (unix ms, exclusive)"`
	Step     string                    `json:"step" doc:"minute, hour or day (as for get-analytics-timeseries)"`
	Source   string                    `json:"source" doc:"rollup (requests, classes and points from the rollups; 403 and 404 from raw rows) or raw (every number from raw rows: a raw-only filter)"`
	Requests int64                     `json:"requests"`
	Visitors *int64                    `json:"visitors" nullable:"true" doc:"Unique visitors without bots, counted like get-analytics-summary; null where unknown"`
	Status   analyticsSplitStatusBody  `json:"status"`
	Points   []analyticsSplitPointBody `json:"points" doc:"Every bucket from from to to, oldest first; buckets without requests have zeros"`
}

type analyticsSplitBody struct {
	AnalyticsSplitPart
	Hidden   bool                `json:"hidden,omitempty" doc:"true when some traffic class was left out (see the traffic parameter); absent otherwise"`
	Previous *AnalyticsSplitPart `json:"previous,omitempty" doc:"With compare=true: the range of the same length that ends where this one starts (same step)"`
}

type analyticsSplitOutput struct{ Body analyticsSplitBody }

func splitPart(sp analytics.Split) AnalyticsSplitPart {
	st := sp.Status
	out := AnalyticsSplitPart{From: sp.From, To: sp.To, Step: sp.Step, Source: sp.Source, Requests: sp.Requests, Visitors: sp.Visitors,
		Status: analyticsSplitStatusBody{S2xx: st.S2xx, S3xx: st.S3xx, S4xx: st.S4xx, S403: st.S403, S404: st.S404, S5xx: st.S5xx},
		Points: make([]analyticsSplitPointBody, len(sp.Points))}
	for i, p := range sp.Points {
		out.Points[i] = analyticsSplitPointBody(p)
	}
	return out
}

type analyticsRequestBody struct {
	ID             int64  `json:"id"`
	TS             int64  `json:"ts" doc:"Unix ms"`
	HostID         string `json:"host_id" doc:"_ = default server"`
	Domain         string `json:"domain"`
	Method         string `json:"method"`
	Path           string `json:"path"`
	Query          string `json:"query" doc:"Query string without secret parameters"`
	Status         int    `json:"status"`
	Proto          string `json:"proto"`
	BytesOut       int64  `json:"bytes_out"`
	BytesIn        int64  `json:"bytes_in"`
	RequestMS      int64  `json:"request_ms"`
	UpstreamMS     int64  `json:"upstream_ms" doc:"-1 = no upstream"`
	UpstreamAddr   string `json:"upstream_addr"`
	UpstreamStatus int    `json:"upstream_status" doc:"0 = none"`
	UpstreamError  bool   `json:"upstream_error"`
	IP             string `json:"ip" doc:"Client IP, a CIDR (truncated) or empty (not stored)"`
	IPState        string `json:"ip_state" doc:"full, truncated or none"`
	IPAnonAt       int64  `json:"ip_anon_at" doc:"Unix ms when a full IP gets truncated; 0 = never"`
	Country        string `json:"country"`
	Region         string `json:"region"`
	City           string `json:"city"`
	ASN            int64  `json:"asn" doc:"0 = unknown"`
	ASNOrg         string `json:"asn_org"`
	UserAgent      string `json:"user_agent"`
	Browser        string `json:"browser"`
	OS             string `json:"os"`
	Device         string `json:"device" doc:"desktop, mobile, tablet, bot or other"`
	Bot            bool   `json:"bot"`
	Referrer       string `json:"referrer"`
	ReferrerDomain string `json:"referrer_domain"`
	TLS            string `json:"tls"`
	Cache          string `json:"cache"`
	RequestID      string `json:"request_id"`
	CFRay          string `json:"cf_ray"`
	LongLived      bool   `json:"long_lived" doc:"A WebSocket upgrade (status 101) or server-sent events answer: request_ms is how long the connection stayed open, not a response time"`
	Traffic        string `json:"traffic" doc:"Traffic class: remote, special (loopback, private ranges), own (an own address), check (npme's uptime or health check) or honeypot (a request to a honeypot host). Rows stored before traffic classes existed are remote."`
	Blocked        string `json:"blocked" doc:"The check that refused the request: scanner, crowdsec, ua, rate, conn, appsec, captcha, deny (403 of a host's network or access list), misdirected (421 or the default server), honeypot; empty for none"`
	Rule           string `json:"rule" doc:"The blocking rule the request hit: attack_paths, default_server, no_user_agent, user_agents or honeypot; empty for none"`
}

type analyticsRequestsBody struct {
	Items      []analyticsRequestBody `json:"items" doc:"Newest first"`
	NextCursor string                 `json:"next_cursor" doc:"Pass as cursor to get the next page; empty on the last page"`
	Hidden     bool                   `json:"hidden,omitempty" doc:"true when some traffic class was left out (see the traffic parameter); absent otherwise"`
}

type analyticsRequestsInput struct {
	AnalyticsFilterParams
	Cursor string `query:"cursor" doc:"next_cursor of the previous page"`
	Limit  string `query:"limit" example:"100" doc:"1..500, default 100"`
}

type analyticsRequestsOutput struct{ Body analyticsRequestsBody }

func invalidAnalyticsInput(field, reason string) error {
	return Err(http.StatusUnprocessableEntity, "invalid_input", field+": "+reason,
		"Fix the field named in the detail and send the request again.")
}

// checkText returns 422 invalid_input for the first value (pairs of field
// name and value) that is not valid UTF-8 or has a NUL byte: Postgres rejects
// both in text columns.
func checkText(pairs ...string) error {
	for i := 0; i+1 < len(pairs); i += 2 {
		if v := pairs[i+1]; !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
			return invalidAnalyticsInput(pairs[i], "must be valid UTF-8 without NUL characters")
		}
	}
	return nil
}

// parseAnalyticsLimit parses the limit parameter; "" is 0 (the default of the
// query). The range is checked by the query.
func parseAnalyticsLimit(v string) (int, error) {
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 0, invalidAnalyticsInput("limit", "must be a positive integer")
	}
	return n, nil
}

// parseAnalyticsTime parses unix ms or RFC 3339.
func parseAnalyticsTime(field, v string) (time.Time, error) {
	if ms, err := strconv.ParseInt(v, 10, 64); err == nil {
		if ms < 0 {
			return time.Time{}, invalidAnalyticsInput(field, "must not be negative")
		}
		return time.UnixMilli(ms).UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, invalidAnalyticsInput(field, "must be unix milliseconds or an RFC 3339 time")
	}
	return t.UTC(), nil
}

// maxFilterParam is the length limit of one filter parameter (the wire form of a condition).
const maxFilterParam = 4096

// analyticsFilter builds the filter for the principal: tokens without
// analytics:read on all hosts see only their granted hosts and the hosts of
// their granted sites (never the default server); a host filter outside the
// grants is 403 missing_scope.
func analyticsFilter(ctx context.Context, d Deps, in AnalyticsFilterParams) (analytics.Filter, error) {
	if err := checkText("host", in.Host, "domain", in.Domain, "country", in.Country, "path", in.Path,
		"referrer_domain", in.ReferrerDomain, "browser", in.Browser, "os", in.OS, "device", in.Device); err != nil {
		return analytics.Filter{}, err
	}
	to := d.Now().UTC()
	if in.To != "" {
		var err error
		if to, err = parseAnalyticsTime("to", in.To); err != nil {
			return analytics.Filter{}, err
		}
	}
	from := to.Add(-24 * time.Hour)
	if in.From != "" {
		var err error
		if from, err = parseAnalyticsTime("from", in.From); err != nil {
			return analytics.Filter{}, err
		}
	}
	f := analytics.Filter{
		From: from, To: to, Host: in.Host, Domain: strings.ToLower(in.Domain), Country: strings.ToUpper(in.Country),
		Bots: in.Bots,
	}
	if in.StatusClass != "" {
		n, err := strconv.Atoi(in.StatusClass)
		if err != nil || n < 0 || n > 5 {
			return analytics.Filter{}, invalidAnalyticsInput("status_class", "must be between 1 and 5")
		}
		f.StatusClass = n
	}
	f.Raw = analytics.RawFilter{Path: in.Path, ReferrerDomain: strings.ToLower(in.ReferrerDomain), Browser: in.Browser, OS: in.OS, Device: in.Device}
	if in.ASN != "" {
		n, err := strconv.ParseInt(in.ASN, 10, 64)
		if err != nil || n < 1 {
			return analytics.Filter{}, invalidAnalyticsInput("asn", "must be a decimal number of 1 or more")
		}
		f.Raw.ASN = n
	}
	if in.Status != "" {
		n, err := strconv.Atoi(in.Status)
		if err != nil || n < 100 || n > 599 {
			return analytics.Filter{}, invalidAnalyticsInput("status", "must be between 100 and 599")
		}
		f.Raw.Status = n
	}
	if in.IP != "" {
		if a, err := netip.ParseAddr(in.IP); err == nil {
			f.Raw.IP = a.Unmap().String()
		} else if pfx, err := netip.ParsePrefix(in.IP); err == nil {
			if pfx != pfx.Masked() {
				return analytics.Filter{}, invalidAnalyticsInput("ip", "the CIDR must not have host bits set, e.g. "+pfx.Masked().String())
			}
			// IPv4 is stored without the IPv4-mapped IPv6 form.
			if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
				pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
			}
			f.Raw.IP = pfx.String()
		} else {
			return analytics.Filter{}, invalidAnalyticsInput("ip", "must be an IP address or a CIDR")
		}
	}
	for i, c := range in.Filter {
		if utf8.RuneCountInString(c) > maxFilterParam {
			return analytics.Filter{}, invalidAnalyticsInput(fmt.Sprintf("filter[%d]", i), fmt.Sprintf("must be at most %d characters", maxFilterParam))
		}
	}
	conds, err := analytics.ParseConds(in.Filter)
	if err != nil {
		var verr *hosts.ValidationError
		if errors.As(err, &verr) {
			return analytics.Filter{}, invalidAnalyticsInput(verr.Field, verr.Reason)
		}
		return analytics.Filter{}, err
	}
	f.Conds = conds
	var set analytics.Settings
	if d.Analytics != nil {
		set = d.Analytics.Settings()
	}
	if f.Traffic, _, err = analytics.TrafficFilter(in.Traffic, set); err != nil {
		var verr *hosts.ValidationError
		if errors.As(err, &verr) {
			return analytics.Filter{}, invalidAnalyticsInput(verr.Field, verr.Reason)
		}
		return analytics.Filter{}, err
	}
	p, _ := authz.FromContext(ctx)
	if p.Can(authz.ScopeAnalyticsRead, authz.KindHost, "*") {
		return f, nil
	}
	f.HostIDs = []string{}
	if d.Proxy != nil {
		all, err := d.Proxy.ListHosts(ctx)
		if err != nil {
			return analytics.Filter{}, proxyError(ctx, d.Log, err, "host_not_found")
		}
		for _, h := range all {
			// analytics:read on a site or an app grants the analytics of the hosts that serve it.
			viaSite := h.Kind == hosts.KindSite && h.Site != nil && p.Can(authz.ScopeAnalyticsRead, authz.KindSite, h.Site.SiteID)
			viaApp := h.Kind == hosts.KindApp && h.App != nil && p.Can(authz.ScopeAnalyticsRead, authz.KindApp, h.App.AppID)
			if viaSite || viaApp || p.Can(authz.ScopeAnalyticsRead, authz.KindHost, h.ID) {
				f.HostIDs = append(f.HostIDs, h.ID)
			}
		}
	}
	if f.Host != "" && !slices.Contains(f.HostIDs, f.Host) {
		return analytics.Filter{}, missingScope(authz.ScopeAnalyticsRead)
	}
	return f, nil
}

// analyticsQuery returns the query API and the filter of a request.
func analyticsQuery(ctx context.Context, d Deps, in AnalyticsFilterParams) (*analytics.Query, analytics.Filter, error) {
	if d.Analytics == nil {
		return nil, analytics.Filter{}, analyticsUnavailable()
	}
	q := d.Analytics.Query()
	if q == nil {
		return nil, analytics.Filter{}, analyticsUnavailable()
	}
	f, err := analyticsFilter(ctx, d, in)
	return q, f, err
}

func analyticsQueryError(ctx context.Context, d Deps, f analytics.Filter, err error) error {
	var verr *hosts.ValidationError
	switch {
	case errors.As(err, &verr):
		return invalidAnalyticsInput(verr.Field, verr.Reason)
	case errors.Is(err, analytics.ErrOutsideRawRetention):
		days := d.Analytics.Settings().RawRetentionDays
		removeFilters := ""
		if f.NeedsRaw() {
			removeFilters = ", or remove the path, referrer_domain, browser, os, device, asn, ip and status filters and the filter conditions on other fields than domain, country, status_class, bot, blocked and rule"
		}
		return Err(http.StatusUnprocessableEntity, "range_outside_raw_retention", err.Error(),
			fmt.Sprintf("Raw request rows are kept %d days (raw_retention_days). Choose a range that starts within the last %d days%s; "+
				"for older ranges use domains, paths, referrers, browsers, os, devices, countries, asns or status (paths, referrers, browsers, os, devices and asns without the country, status_class and bots filters).", days, days, removeFilters))
	case errors.Is(err, analytics.ErrRangeTooLong):
		return Err(http.StatusUnprocessableEntity, "invalid_input", err.Error(),
			"A timeseries has at most 5000 buckets; ranges over 90 days use day buckets (about 13 years). Choose a later from.")
	case errors.Is(err, analytics.ErrQueryTimeout):
		return Err(http.StatusServiceUnavailable, "analytics_query_timeout", "The analytics query took longer than 15 seconds.",
			"Choose a shorter range or add filters, then try again.")
	}
	if ctx.Err() == nil {
		d.Log.Error("analytics query", "error", err)
	}
	return internalError()
}

func totalsBody(t analytics.Totals) AnalyticsTotalsBody {
	return AnalyticsTotalsBody{Requests: t.Requests, BytesOut: t.BytesOut, BytesIn: t.BytesIn, Visitors: t.Visitors,
		ErrorRate: t.ErrorRate, AvgResponseMS: t.AvgResponseMS}
}

func registerAnalyticsQueries(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "get-analytics-summary", Method: http.MethodGet, Path: "/api/v1/analytics/summary",
		Summary: "Get analytics totals", Tags: []string{"analytics"},
		Description: "Requests, traffic, visitors, error rate and average response time of a range, read from the minute, hour or day rollups (see the timeseries step). " +
			"The range starts at the start of the bucket that contains from, so that bucket is counted whole. Tokens see only the hosts they have analytics:read for. " +
			"With a raw-only filter (path, referrer_domain, browser, os, device, asn, ip, status, or a filter condition on another field than domain, country, status_class, bot, blocked and rule) the totals come from raw rows: 422 range_outside_raw_retention when from is before the raw retention; with compare=previous, previous is left out when the previous range starts before it.",
	}, OpMeta{Scope: authz.ScopeAnalyticsRead}, func(ctx context.Context, in *analyticsSummaryInput) (*analyticsSummaryOutput, error) {
		q, f, err := analyticsQuery(ctx, d, in.AnalyticsFilterParams)
		if err != nil {
			return nil, err
		}
		if in.Compare != "" && in.Compare != "previous" {
			return nil, invalidAnalyticsInput("compare", "must be previous or empty")
		}
		s, err := q.Summary(ctx, f, in.Compare == "previous")
		if err != nil {
			return nil, analyticsQueryError(ctx, d, f, err)
		}
		out := &analyticsSummaryOutput{Body: analyticsSummaryBody{From: f.From.UnixMilli(), To: f.To.UnixMilli(), Hidden: f.Hidden(),
			AnalyticsTotalsBody: totalsBody(s.Totals)}}
		if s.Previous != nil {
			prev := totalsBody(*s.Previous)
			out.Body.Previous = &prev
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-analytics-timeseries", Method: http.MethodGet, Path: "/api/v1/analytics/timeseries",
		Summary: "Get analytics over time", Tags: []string{"analytics"},
		Description: "Requests, traffic, 5xx errors and average response time per bucket, optionally one series per host, domain, country or status class. " +
			"With a raw-only filter (path, referrer_domain, browser, os, device, asn, ip, status, or a filter condition on another field than domain, country, status_class, bot, blocked and rule) the buckets are built from raw rows (422 range_outside_raw_retention when from is before the raw retention).",
	}, OpMeta{Scope: authz.ScopeAnalyticsRead}, func(ctx context.Context, in *analyticsTimeseriesInput) (*analyticsTimeseriesOutput, error) {
		q, f, err := analyticsQuery(ctx, d, in.AnalyticsFilterParams)
		if err != nil {
			return nil, err
		}
		groupBy := cmp.Or(in.GroupBy, "none")
		ts, err := q.Timeseries(ctx, f, groupBy)
		if err != nil {
			return nil, analyticsQueryError(ctx, d, f, err)
		}
		out := &analyticsTimeseriesOutput{Body: analyticsTimeseriesBody{
			From: f.From.UnixMilli(), To: f.To.UnixMilli(), Step: ts.Step, GroupBy: groupBy, Series: make([]analyticsSeriesBody, 0, len(ts.Series)),
			Hidden: f.Hidden(),
		}}
		for _, s := range ts.Series {
			sb := analyticsSeriesBody{Key: s.Key, Points: make([]analyticsPointBody, len(s.Points))}
			for i, p := range s.Points {
				sb.Points[i] = analyticsPointBody(p)
			}
			out.Body.Series = append(out.Body.Series, sb)
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-analytics-top", Method: http.MethodGet, Path: "/api/v1/analytics/top/{dimension}",
		Summary: "Get the top values of a dimension", Tags: []string{"analytics"},
		Description: "Ordered by requests (slowest_paths: by average response time). Whole closed UTC days in the range come from daily data, the rest from raw rows " +
			"(source raw, daily or mixed): domains, countries and status classes from the day rollups; paths, referrers, browsers, os, devices and asns " +
			"from the daily top lists, which keep the 100 largest keys per day, host and domain, so their sums are approximate. " +
			"ips, slowest_paths and bots, paths, referrers, browsers, os, devices and asns with the country, status_class or bots filter, and every dimension with a raw-only filter, read raw rows for the whole range " +
			"(422 range_outside_raw_retention when it starts before the raw retention). Keys are cut to 512 characters.",
	}, OpMeta{Scope: authz.ScopeAnalyticsRead}, func(ctx context.Context, in *analyticsTopInput) (*analyticsTopOutput, error) {
		q, f, err := analyticsQuery(ctx, d, in.AnalyticsFilterParams)
		if err != nil {
			return nil, err
		}
		limit, err := parseAnalyticsLimit(in.Limit)
		if err != nil {
			return nil, err
		}
		top, err := q.Top(ctx, f, in.Dimension, limit)
		if err != nil {
			return nil, analyticsQueryError(ctx, d, f, err)
		}
		out := &analyticsTopOutput{Body: analyticsTopBody{
			Dimension: top.Dimension, Source: top.Source, From: f.From.UnixMilli(), To: f.To.UnixMilli(),
			Items: make([]analyticsTopItemBody, len(top.Items)), Hidden: f.Hidden(),
		}}
		for i, it := range top.Items {
			out.Body.Items[i] = analyticsTopItemBody(it)
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-analytics-values", Method: http.MethodGet, Path: "/api/v1/analytics/values/{dimension}",
		Summary: "Suggest values for a filter condition", Tags: []string{"analytics"},
		Description: "The keys of a dimension that contain q, ordered by requests within the range and filters: the top list of the dimension " +
			"(see get-analytics-top) with the keys filtered, also in the daily part. When the answer needs raw rows and the range starts before the raw retention, " +
			"source is none and items is empty (no error). Tokens see only the hosts they have analytics:read for.",
	}, OpMeta{Scope: authz.ScopeAnalyticsRead}, func(ctx context.Context, in *analyticsValuesInput) (*analyticsValuesOutput, error) {
		q, f, err := analyticsQuery(ctx, d, in.AnalyticsFilterParams)
		if err != nil {
			return nil, err
		}
		if err := checkText("q", in.Q); err != nil {
			return nil, err
		}
		limit, err := parseAnalyticsLimit(in.Limit)
		if err != nil {
			return nil, err
		}
		top, err := q.Values(ctx, f, in.Dimension, in.Q, limit)
		if err != nil {
			return nil, analyticsQueryError(ctx, d, f, err)
		}
		out := &analyticsValuesOutput{Body: analyticsValuesBody{Dimension: top.Dimension, Source: top.Source,
			Items: make([]analyticsValueItemBody, len(top.Items)), Hidden: f.Hidden()}}
		for i, it := range top.Items {
			out.Body.Items[i] = analyticsValueItemBody{Key: it.Key, Label: it.Label, Requests: it.Requests}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-analytics-split", Method: http.MethodGet, Path: "/api/v1/analytics/split",
		Summary: "Get the status split of a range", Tags: []string{"analytics"},
		Description: "Requests, visitors and requests per status class (2xx, 3xx, 4xx with 403 and 404, 5xx) of a range, with one point per bucket " +
			"(the step of get-analytics-timeseries). The status classes come from the rollups; 403 and 404 only from raw rows, so they are null when " +
			"the range starts before the raw retention. With a raw-only filter every number comes from raw rows (source raw; 422 range_outside_raw_retention " +
			"when from is before the raw retention). With compare=true, previous holds the range of the same length that ends where this one starts " +
			"(same step; left out when a raw-only filter cannot read it). The saved filters (segments) use it for their dashboard cards; on a fleet " +
			"controller it is a live operation, so under All a card is the sum over the instances.",
	}, OpMeta{Scope: authz.ScopeAnalyticsRead}, func(ctx context.Context, in *analyticsSplitInput) (*analyticsSplitOutput, error) {
		q, f, err := analyticsQuery(ctx, d, in.AnalyticsFilterParams)
		if err != nil {
			return nil, err
		}
		sp, err := q.Split(ctx, f, "")
		if err != nil {
			return nil, analyticsQueryError(ctx, d, f, err)
		}
		out := &analyticsSplitOutput{Body: analyticsSplitBody{AnalyticsSplitPart: splitPart(sp), Hidden: f.Hidden()}}
		if in.Compare {
			prev := f
			prev.To = time.UnixMilli(sp.From).UTC()
			prev.From = prev.To.Add(-time.Duration(sp.To-sp.From) * time.Millisecond)
			if !f.NeedsRaw() || q.InRaw(prev.From) {
				ps, err := q.Split(ctx, prev, sp.Step)
				if err != nil {
					return nil, analyticsQueryError(ctx, d, prev, err)
				}
				part := splitPart(ps)
				out.Body.Previous = &part
			}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-analytics-requests", Method: http.MethodGet, Path: "/api/v1/analytics/requests",
		Summary: "List raw requests", Tags: []string{"analytics"},
		Description: "Raw request rows, newest first, paged with cursor. Only rows inside the raw retention exist. IPs are returned only where the privacy level keeps one (full or truncated).",
	}, OpMeta{Scope: authz.ScopeAnalyticsRead}, func(ctx context.Context, in *analyticsRequestsInput) (*analyticsRequestsOutput, error) {
		q, f, err := analyticsQuery(ctx, d, in.AnalyticsFilterParams)
		if err != nil {
			return nil, err
		}
		limit, err := parseAnalyticsLimit(in.Limit)
		if err != nil {
			return nil, err
		}
		page, err := q.Requests(ctx, f, in.Cursor, limit)
		if err != nil {
			return nil, analyticsQueryError(ctx, d, f, err)
		}
		out := &analyticsRequestsOutput{Body: analyticsRequestsBody{Items: make([]analyticsRequestBody, len(page.Items)), NextCursor: page.NextCursor,
			Hidden: f.Hidden()}}
		for i, r := range page.Items {
			out.Body.Items[i] = analyticsRequestBody(r)
		}
		return out, nil
	})
}
