package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/errorlog"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// ErrorFilterParams are the filter query parameters of the error queries. Text filters are valid UTF-8 without
// NUL bytes (Postgres rejects both in text).
type ErrorFilterParams struct {
	From   string `query:"from" example:"2026-12-15T00:00:00Z" doc:"Start of the range (inclusive): unix ms or RFC 3339. Default: to minus 24 h. The range must start within the raw retention (raw_retention_days of the analytics settings)."`
	To     string `query:"to" example:"1765929600000" doc:"End of the range (exclusive): unix ms or RFC 3339. Default: now."`
	Host   string `query:"host" maxLength:"512" doc:"Only this host ID; _ is the default server and system errors without a host. Tokens need logs:read on the host."`
	Domain string `query:"domain" maxLength:"512" example:"example.com" doc:"Only this domain"`
	Path   string `query:"path" maxLength:"2048" example:"/api" doc:"Only this path (exact match, without query string)"`
	Status string `query:"status" example:"502" doc:"Only this status code (100..599)"`
	Cause  string `query:"cause" maxLength:"512" example:"upstream_refused" doc:"Only this cause: a code from causes of GET /api/v1/settings/errors"`
	Source string `query:"source" example:"request" doc:"Only this source: request (5xx responses), stream (stream errors) or system (config test, reload and certificate failures)"`
}

type errorGroupBody struct {
	HostID    string    `json:"host_id" doc:"_ = default server or no host; empty when host is not in group_by"`
	Domain    string    `json:"domain" doc:"Empty when domain is not in group_by"`
	Path      string    `json:"path" doc:"Empty when path is not in group_by"`
	Status    int       `json:"status" doc:"0 when status is not in group_by"`
	Cause     string    `json:"cause" doc:"Empty when cause is not in group_by"`
	CauseName string    `json:"cause_name" doc:"Display name of the cause"`
	Count     int64     `json:"count"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Message   string    `json:"message" doc:"One sample message of the group"`
}

type listErrorGroupsInput struct {
	ErrorFilterParams
	GroupBy string `query:"group_by" maxLength:"100" example:"host,cause" doc:"Comma-separated group keys: host, domain, path, status, cause. Default: all of them."`
	Limit   int    `query:"limit" default:"50" minimum:"1" maximum:"500" doc:"Maximum number of groups"`
}

type listErrorGroupsOutput struct {
	Body struct {
		From   int64            `json:"from" doc:"Start of the range (unix ms)"`
		To     int64            `json:"to" doc:"End of the range (unix ms, exclusive)"`
		Total  int64            `json:"total" doc:"Number of errors in the range with the filters"`
		Groups []errorGroupBody `json:"groups" doc:"Largest first, then the most recent"`
	}
}

type errorRowBody struct {
	ID             int64     `json:"id"`
	Time           time.Time `json:"time"`
	HostID         string    `json:"host_id" doc:"_ = default server or no host"`
	Source         string    `json:"source" doc:"request, stream or system"`
	Domain         string    `json:"domain"`
	Method         string    `json:"method"`
	Path           string    `json:"path" doc:"Without query string"`
	Status         int       `json:"status"`
	UpstreamStatus int       `json:"upstream_status" doc:"0 = none"`
	UpstreamAddr   string    `json:"upstream_addr"`
	Cause          string    `json:"cause"`
	CauseName      string    `json:"cause_name"`
	Message        string    `json:"message" doc:"The nginx error message or the system error, at most 300 bytes"`
	RequestID      string    `json:"request_id"`
	RequestMS      int64     `json:"request_ms"`
}

type listErrorsInput struct {
	ErrorFilterParams
	Cursor string `query:"cursor" maxLength:"100" doc:"next_cursor of the previous page"`
	Limit  int    `query:"limit" default:"100" minimum:"1" maximum:"500" doc:"Maximum number of errors"`
}

type listErrorsOutput struct {
	Body struct {
		Errors     []errorRowBody `json:"errors" doc:"Newest first"`
		NextCursor string         `json:"next_cursor" doc:"Pass as cursor to get the next page; empty on the last page"`
	}
}

type errorPointBody struct {
	T     int64 `json:"t" doc:"Bucket start (unix ms)"`
	Count int64 `json:"count"`
}

type errorSeriesBody struct {
	Cause     string           `json:"cause"`
	CauseName string           `json:"cause_name"`
	Points    []errorPointBody `json:"points" doc:"Oldest first; buckets without errors are left out"`
}

type getErrorTimeseriesOutput struct {
	Body struct {
		Step   string            `json:"step" doc:"minute (range up to 6 h), hour (up to 14 days) or day"`
		Series []errorSeriesBody `json:"series" doc:"One series per cause, the most errors first"`
	}
}

type errorIncidentBody struct {
	ID                  string    `json:"id"`
	HostID              string    `json:"host_id"`
	HostName            string    `json:"host_name" doc:"Empty for a deleted host"`
	StartedAt           time.Time `json:"started_at"`
	EndedAt             time.Time `json:"ended_at,omitzero" doc:"Absent while the incident is open"`
	DurationSeconds     int64     `json:"duration_seconds" doc:"Until ended_at, or until now while open"`
	PeakRatePercent     float64   `json:"peak_rate_percent" doc:"Highest error rate of a window during the incident, updated while it is open"`
	PeakAt              time.Time `json:"peak_at,omitzero" doc:"End of the window with the peak rate; absent for incidents from before npme 1.1"`
	BaselineRatePercent float64   `json:"baseline_rate_percent" doc:"The host's usual error rate when the incident opened"`
	Errors              int64     `json:"errors" doc:"5xx responses during the incident"`
	Requests            int64     `json:"requests" doc:"Requests during the incident"`
	TopCause            string    `json:"top_cause" doc:"Most common cause; empty when none is known"`
	TopCauseName        string    `json:"top_cause_name"`
}

type listErrorIncidentsInput struct {
	Host   string `query:"host" maxLength:"512" doc:"Only incidents of this host ID. Tokens need logs:read on the host."`
	Open   bool   `query:"open" doc:"Only open incidents"`
	Limit  int    `query:"limit" default:"50" minimum:"1" maximum:"200" doc:"Maximum number of incidents"`
	Cursor string `query:"cursor" maxLength:"100" doc:"next_cursor of the previous page"`
}

type listErrorIncidentsOutput struct {
	Body struct {
		Incidents  []errorIncidentBody `json:"incidents" doc:"Newest first"`
		NextCursor string              `json:"next_cursor" doc:"Pass as cursor to get the next page; empty when this page has fewer incidents than limit"`
	}
}

// ErrorSettingsBody are the spike detection and broken endpoint settings.
type ErrorSettingsBody struct {
	SpikeDetection bool    `json:"spike_detection" doc:"Open an incident and send errors.spike when the error rate of a host jumps"`
	MinErrors      int     `json:"min_errors" example:"10" doc:"Minimum 5xx responses in the window (1..100000)"`
	MinRatePercent int     `json:"min_rate_percent" example:"5" doc:"Minimum error rate of the window in percent (1..100)"`
	Factor         float64 `json:"factor" example:"3" doc:"The error rate of the window must be at least factor times the host's usual rate of the last 24 h (1.5..100)"`
	WindowMinutes  int     `json:"window_minutes" example:"5" doc:"Length of the window in minutes (1..60)"`
	// Broken is optional on input: absent keeps the stored broken endpoint settings.
	Broken *BrokenSettingsBody `json:"broken,omitempty" required:"false" doc:"Broken endpoint detection; absent in a PUT keeps the stored settings"`
}

// BrokenSettingsBody are the broken endpoint settings.
type BrokenSettingsBody struct {
	Enabled     bool `json:"enabled" doc:"Detect broken endpoints and send host.endpoint_broken (needs analytics storage)"`
	MinSuccess  int  `json:"min_success" example:"20" doc:"A path is known good with at least this many successful (2xx/3xx) answers to real visitors in window_days (5..10000)"`
	WindowDays  int  `json:"window_days" example:"7" doc:"Days of the known-good range, ending one hour ago (1..30)"`
	MinFailures int  `json:"min_failures" example:"5" doc:"Minimum failed answers (404, 410, 5xx when include_5xx) in the last hour (2..1000)"`
	MinVisitors int  `json:"min_visitors" example:"3" doc:"Minimum distinct visitors with a failed answer in the last hour (1..100)"`
	Include5xx  bool `json:"include_5xx" doc:"Count 5xx answers as failures, not only 404 and 410"`
}

type errorCauseBody struct {
	Code        string `json:"code" example:"upstream_refused"`
	Name        string `json:"name" example:"Connection refused"`
	Description string `json:"description"`
	Source      string `json:"source" doc:"error_log (from the nginx error log), access (from the status of the request) or system"`
}

// ErrorSettingsOutputBody are the error settings with the read state and the cause table.
type ErrorSettingsOutputBody struct {
	ErrorSettingsBody
	BrokenUnavailable string           `json:"broken_unavailable" doc:"Why broken endpoint detection cannot run (needs analytics storage); empty when it can"`
	StoredInvalid     bool             `json:"stored_invalid" doc:"true when the stored settings could not be read: the defaults are used until valid settings are saved"`
	Causes            []errorCauseBody `json:"causes" doc:"Every error cause"`
}

type errorSettingsOutput struct{ Body ErrorSettingsOutputBody }

type updateErrorSettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the settings without saving them"`
	Body   ErrorSettingsBody
}

type updateErrorSettingsOutput struct {
	Body struct {
		ErrorSettingsOutputBody
		DryRun bool `json:"dry_run" doc:"true when the settings were only validated and not saved"`
	}
}

type brokenEndpointBody struct {
	HostID     string           `json:"host_id"`
	Domain     string           `json:"domain" doc:"The request domain of the failures (the first domain of the host when unknown)"`
	Path       string           `json:"path" doc:"Without query string"`
	Since      time.Time        `json:"since" doc:"The first failed answer"`
	Failures   int64            `json:"failures" doc:"Failed answers in the last hour in which the path failed"`
	Visitors   int64            `json:"visitors" doc:"Distinct visitors of those failures"`
	Statuses   map[string]int64 `json:"statuses" doc:"Failed answers per status code of that hour"`
	LastGoodAt time.Time        `json:"last_good_at" doc:"The last successful answer to a real visitor"`
}

type listBrokenEndpointsInput struct {
	Host string `query:"host" maxLength:"512" doc:"Only this host ID. Tokens need logs:read on the host."`
}

type listBrokenEndpointsOutput struct {
	Body struct {
		Enabled           bool                 `json:"enabled" doc:"broken.enabled of the error settings"`
		UnavailableReason string               `json:"unavailable_reason" doc:"Why detection cannot run (needs analytics storage); empty when it can"`
		Items             []brokenEndpointBody `json:"items" doc:"The open broken endpoints, the oldest first"`
	}
}

// logsHostIDs returns the IDs of the hosts the principal has logs:read on, or nil when it has it on all hosts.
func logsHostIDs(ctx context.Context, d Deps) ([]string, error) {
	p, _ := authz.FromContext(ctx)
	if p.Can(authz.ScopeLogsRead, authz.KindHost, "*") {
		return nil, nil
	}
	ids := []string{}
	if d.Proxy != nil {
		all, err := d.Proxy.ListHosts(ctx)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "host_not_found")
		}
		for _, h := range all {
			if p.Can(authz.ScopeLogsRead, authz.KindHost, h.ID) {
				ids = append(ids, h.ID)
			}
		}
	}
	return ids, nil
}

// errorFilter builds the error filter for the principal: tokens without logs:read on all hosts see only their
// granted hosts (never the default server or system errors); a host filter outside the grants is 403 missing_scope.
func errorFilter(ctx context.Context, d Deps, in ErrorFilterParams) (analytics.ErrorFilter, error) {
	if err := checkText("host", in.Host, "domain", in.Domain, "path", in.Path, "cause", in.Cause, "source", in.Source); err != nil {
		return analytics.ErrorFilter{}, err
	}
	to := d.Now().UTC()
	if in.To != "" {
		var err error
		if to, err = parseAnalyticsTime("to", in.To); err != nil {
			return analytics.ErrorFilter{}, err
		}
	}
	from := to.Add(-24 * time.Hour)
	if in.From != "" {
		var err error
		if from, err = parseAnalyticsTime("from", in.From); err != nil {
			return analytics.ErrorFilter{}, err
		}
	}
	f := analytics.ErrorFilter{From: from, To: to, Host: in.Host, Domain: strings.ToLower(in.Domain), Path: in.Path, Cause: in.Cause, Source: in.Source}
	if in.Status != "" {
		n, err := strconv.Atoi(in.Status)
		if err != nil || n < 100 || n > 599 {
			return analytics.ErrorFilter{}, invalidAnalyticsInput("status", "must be between 100 and 599")
		}
		f.Status = n
	}
	if in.Cause != "" && errorlog.CauseName(in.Cause) == "" {
		return analytics.ErrorFilter{}, invalidAnalyticsInput("cause", "must be a code from causes of GET /api/v1/settings/errors")
	}
	switch in.Source {
	case "", "request", "stream", "system":
	default:
		return analytics.ErrorFilter{}, invalidAnalyticsInput("source", "must be request, stream or system")
	}
	ids, err := logsHostIDs(ctx, d)
	if err != nil {
		return analytics.ErrorFilter{}, err
	}
	if ids != nil && f.Host != "" && !slices.Contains(ids, f.Host) {
		return analytics.ErrorFilter{}, missingScope(authz.ScopeLogsRead)
	}
	f.HostIDs = ids
	return f, nil
}

// errorQuery returns the query API and the filter of a request; 503 analytics_unavailable without analytics storage.
func errorQuery(ctx context.Context, d Deps, in ErrorFilterParams) (*analytics.Query, analytics.ErrorFilter, error) {
	if d.Analytics == nil {
		return nil, analytics.ErrorFilter{}, analyticsUnavailable()
	}
	q := d.Analytics.Query()
	if q == nil {
		return nil, analytics.ErrorFilter{}, analyticsUnavailable()
	}
	f, err := errorFilter(ctx, d, in)
	return q, f, err
}

// errorQueryError maps an error of the error queries to an API problem. Unknown errors are logged and become a 500.
func errorQueryError(ctx context.Context, d Deps, err error) error {
	var verr *hosts.ValidationError
	switch {
	case errors.As(err, &verr):
		return invalidAnalyticsInput(verr.Field, verr.Reason)
	case errors.Is(err, analytics.ErrOutsideRawRetention):
		days := d.Analytics.Settings().RawRetentionDays
		return Err(http.StatusUnprocessableEntity, "range_outside_raw_retention", err.Error(),
			fmt.Sprintf("Error rows are kept %d days (raw_retention_days). Choose a range that starts within the last %d days.", days, days))
	case errors.Is(err, analytics.ErrQueryTimeout):
		return Err(http.StatusServiceUnavailable, "analytics_query_timeout", "The analytics query took longer than 15 seconds.",
			"Choose a shorter range or add filters, then try again.")
	}
	if ctx.Err() == nil {
		d.Log.Error("error query", "error", err)
	}
	return internalError()
}

// errorSettingsError maps an error of a settings update to an API problem. Unknown errors are logged and become a 500.
func errorSettingsError(ctx context.Context, d Deps, what string, err error) error {
	var verr *hosts.ValidationError
	if errors.As(err, &verr) {
		return invalidAnalyticsInput(verr.Field, verr.Reason)
	}
	if ctx.Err() == nil {
		d.Log.Error(what, "error", err)
	}
	return internalError()
}

// errorSettingsBody converts stored settings to the API body.
func errorSettingsBody(s errorlog.Settings) ErrorSettingsBody {
	br := BrokenSettingsBody(s.Broken)
	return ErrorSettingsBody{SpikeDetection: s.SpikeDetection, MinErrors: s.MinErrors, MinRatePercent: s.MinRatePercent,
		Factor: s.Factor, WindowMinutes: s.WindowMinutes, Broken: &br}
}

// errorSettingsInput converts a PUT body to settings; an absent broken keeps cur.Broken.
func errorSettingsInput(b ErrorSettingsBody, cur errorlog.Settings) errorlog.Settings {
	s := errorlog.Settings{SpikeDetection: b.SpikeDetection, MinErrors: b.MinErrors, MinRatePercent: b.MinRatePercent,
		Factor: b.Factor, WindowMinutes: b.WindowMinutes, Broken: cur.Broken}
	if b.Broken != nil {
		s.Broken = errorlog.BrokenSettings(*b.Broken)
	}
	return s
}

func errorSettingsResponse(d Deps, s errorlog.Settings, invalid bool) ErrorSettingsOutputBody {
	b := ErrorSettingsOutputBody{ErrorSettingsBody: errorSettingsBody(s), BrokenUnavailable: d.Errors.BrokenAvailable(), StoredInvalid: invalid}
	for _, c := range errorlog.Causes() {
		b.Causes = append(b.Causes, errorCauseBody(c))
	}
	return b
}

func registerErrors(h huma.API, d Deps) {
	const tag = "errors"
	read := authz.ScopeLogsRead

	Register(h, huma.Operation{
		OperationID: "list-error-groups", Method: http.MethodGet, Path: "/api/v1/errors/groups",
		Summary: "List grouped errors", Tags: []string{tag},
		Description: "Errors (5xx responses, stream errors and system failures) of a range grouped by host, domain, path, status and cause " +
			"(or the keys of group_by), with count, first and last time and one sample message. Error rows are kept raw_retention_days " +
			"(422 range_outside_raw_retention for an older from); without analytics storage this answers 503 analytics_unavailable. " +
			"Tokens see only the hosts they have logs:read for.",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *listErrorGroupsInput) (*listErrorGroupsOutput, error) {
		q, f, err := errorQuery(ctx, d, in.ErrorFilterParams)
		if err != nil {
			return nil, err
		}
		var groupBy []string
		if in.GroupBy != "" {
			for k := range strings.SplitSeq(in.GroupBy, ",") {
				groupBy = append(groupBy, strings.TrimSpace(k))
			}
		}
		groups, total, err := q.ErrorGroups(ctx, f, groupBy, in.Limit)
		if err != nil {
			return nil, errorQueryError(ctx, d, err)
		}
		out := &listErrorGroupsOutput{}
		out.Body.From, out.Body.To, out.Body.Total = f.From.UnixMilli(), f.To.UnixMilli(), total
		out.Body.Groups = make([]errorGroupBody, len(groups))
		for i, g := range groups {
			out.Body.Groups[i] = errorGroupBody{
				HostID: g.HostID, Domain: g.Domain, Path: g.Path, Status: g.Status, Cause: g.Cause, CauseName: errorlog.CauseName(g.Cause),
				Count: g.Count, FirstSeen: time.UnixMilli(g.FirstSeen).UTC(), LastSeen: time.UnixMilli(g.LastSeen).UTC(), Message: g.Message,
			}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-errors", Method: http.MethodGet, Path: "/api/v1/errors",
		Summary: "List errors", Tags: []string{tag},
		Description: "Single error rows, newest first, paged with cursor. Rows never contain a client IP or a query string. " +
			"Without analytics storage this answers 503 analytics_unavailable. Tokens see only the hosts they have logs:read for.",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *listErrorsInput) (*listErrorsOutput, error) {
		q, f, err := errorQuery(ctx, d, in.ErrorFilterParams)
		if err != nil {
			return nil, err
		}
		rows, next, err := q.Errors(ctx, f, in.Cursor, in.Limit)
		if err != nil {
			return nil, errorQueryError(ctx, d, err)
		}
		out := &listErrorsOutput{}
		out.Body.NextCursor = next
		out.Body.Errors = make([]errorRowBody, len(rows))
		for i, r := range rows {
			out.Body.Errors[i] = errorRowBody{
				ID: r.ID, Time: time.UnixMilli(r.TS).UTC(), HostID: r.HostID, Source: r.Source, Domain: r.Domain, Method: r.Method, Path: r.Path,
				Status: r.Status, UpstreamStatus: r.UpstreamStatus, UpstreamAddr: r.UpstreamAddr, Cause: r.Cause, CauseName: errorlog.CauseName(r.Cause),
				Message: r.Message, RequestID: r.RequestID, RequestMS: r.RequestMS,
			}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-error-timeseries", Method: http.MethodGet, Path: "/api/v1/errors/timeseries",
		Summary: "Get errors over time", Tags: []string{tag},
		Description: "Errors per cause and bucket. Without analytics storage this answers 503 analytics_unavailable. " +
			"Tokens see only the hosts they have logs:read for.",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *ErrorFilterParams) (*getErrorTimeseriesOutput, error) {
		q, f, err := errorQuery(ctx, d, *in)
		if err != nil {
			return nil, err
		}
		step, series, err := q.ErrorTimeseries(ctx, f)
		if err != nil {
			return nil, errorQueryError(ctx, d, err)
		}
		out := &getErrorTimeseriesOutput{}
		out.Body.Step = step
		out.Body.Series = make([]errorSeriesBody, len(series))
		for i, s := range series {
			sb := errorSeriesBody{Cause: s.Cause, CauseName: errorlog.CauseName(s.Cause), Points: make([]errorPointBody, len(s.Points))}
			for j, p := range s.Points {
				sb.Points[j] = errorPointBody(p)
			}
			out.Body.Series[i] = sb
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-error-incidents", Method: http.MethodGet, Path: "/api/v1/errors/incidents",
		Summary: "List error spike incidents, newest first",
		Description: "An incident opens when the error rate of a host jumps (see the error settings) and closes after 10 minutes without a spike. " +
			"Incidents work without analytics storage. Tokens see only incidents of the hosts they have logs:read for.",
		Tags: []string{tag},
	}, OpMeta{Scope: read}, func(ctx context.Context, in *listErrorIncidentsInput) (*listErrorIncidentsOutput, error) {
		if err := checkText("host", in.Host); err != nil {
			return nil, err
		}
		ids, err := logsHostIDs(ctx, d)
		if err != nil {
			return nil, err
		}
		if ids != nil && in.Host != "" && !slices.Contains(ids, in.Host) {
			return nil, missingScope(read)
		}
		f := errorlog.IncidentFilter{HostIDs: ids, HostID: in.Host, OpenOnly: in.Open, Limit: in.Limit}
		if in.Cursor != "" {
			c, err := audit.ParseCursor(in.Cursor)
			if err != nil {
				return nil, invalidAnalyticsInput("cursor", "must be next_cursor of the previous page")
			}
			f.Cursor = &c
		}
		list, err := d.Errors.Incidents(ctx, f)
		if err != nil {
			if ctx.Err() == nil {
				d.Log.Error("list error incidents", "error", err)
			}
			return nil, internalError()
		}
		now := d.Now()
		out := &listErrorIncidentsOutput{}
		out.Body.Incidents = make([]errorIncidentBody, 0, len(list))
		for _, i := range list {
			end := i.EndedAt
			if end.IsZero() {
				end = now
			}
			out.Body.Incidents = append(out.Body.Incidents, errorIncidentBody{
				ID: i.ID, HostID: i.HostID, HostName: i.HostName, StartedAt: i.StartedAt, EndedAt: i.EndedAt,
				DurationSeconds: max(int64(end.Sub(i.StartedAt)/time.Second), 0),
				PeakRatePercent: float64(i.PeakBP) / 100, PeakAt: i.PeakAt, BaselineRatePercent: float64(i.BaselineBP) / 100,
				Errors: i.Errors, Requests: i.Requests, TopCause: i.TopCause, TopCauseName: errorlog.CauseName(i.TopCause),
			})
		}
		if len(list) > 0 && len(list) >= in.Limit {
			out.Body.NextCursor = list[len(list)-1].Cursor().String()
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-broken-endpoints", Method: http.MethodGet, Path: "/api/v1/errors/broken",
		Summary: "List broken endpoints", Tags: []string{tag},
		Description: "Paths that answered 2xx/3xx for real visitors over the last window_days and now fail (404, 410, 5xx when " +
			"include_5xx) for at least min_visitors visitors without a success in the last hour (see broken in the error settings). " +
			"Only requests that are not from bots, not own traffic or checks, not refused and without a scanner rule hit count. " +
			"An entry closes when the path answers again or gets no request for 24 hours. Needs analytics storage (else empty with " +
			"unavailable_reason). Tokens see only the hosts they have logs:read for.",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *listBrokenEndpointsInput) (*listBrokenEndpointsOutput, error) {
		if err := checkText("host", in.Host); err != nil {
			return nil, err
		}
		ids, err := logsHostIDs(ctx, d)
		if err != nil {
			return nil, err
		}
		if ids != nil && in.Host != "" && !slices.Contains(ids, in.Host) {
			return nil, missingScope(read)
		}
		set, _ := d.Errors.Settings()
		out := &listBrokenEndpointsOutput{}
		out.Body.UnavailableReason = d.Errors.BrokenAvailable()
		out.Body.Enabled = set.Broken.Enabled
		list := d.Errors.BrokenEndpoints(ids, in.Host)
		out.Body.Items = make([]brokenEndpointBody, len(list))
		for i, e := range list {
			out.Body.Items[i] = brokenEndpointBody{
				HostID: e.HostID, Domain: e.Domain, Path: e.Path, Since: time.UnixMilli(e.Since).UTC(), Failures: e.Failures,
				Visitors: e.Visitors, Statuses: e.Statuses, LastGoodAt: time.UnixMilli(e.LastGoodAt).UTC(),
			}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-error-settings", Method: http.MethodGet, Path: "/api/v1/settings/errors",
		Summary: "Get the error settings", Tags: []string{tag},
		Description: "The spike detection and broken endpoint settings and the table of error causes. broken_unavailable says why " +
			"broken endpoint detection cannot run (needs analytics storage). Needs logs:read on all resources.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*errorSettingsOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		s, invalid := d.Errors.Settings()
		return &errorSettingsOutput{Body: errorSettingsResponse(d, s, invalid)}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-error-settings", Method: http.MethodPut, Path: "/api/v1/settings/errors",
		Summary: "Change the error settings", Tags: []string{tag},
		Description: "Replaces all settings and returns the saved settings; with dry_run=true it only validates them and saves nothing. " +
			"An absent broken keeps the stored broken endpoint settings. Recorded in the audit log as settings.errors_updated.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateErrorSettingsInput) (*updateErrorSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
		cur, _ := d.Errors.Settings()
		saved, err := d.Errors.UpdateSettings(ctx, p, in.ip, errorSettingsInput(in.Body, cur), in.DryRun)
		if err != nil {
			return nil, errorSettingsError(ctx, d, "update error settings", err)
		}
		out := &updateErrorSettingsOutput{}
		out.Body.ErrorSettingsOutputBody, out.Body.DryRun = errorSettingsResponse(d, saved, false), in.DryRun
		return out, nil
	})
}
