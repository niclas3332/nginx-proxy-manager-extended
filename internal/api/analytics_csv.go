package api

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// Variables, so tests can lower them.
var (
	csvMaxRows  = 100000 // rows per export
	csvPageSize = 500    // rows per query
)

const csvTimeFormat = "2006-01-02T15:04:05.000Z07:00"

var csvHeader = []string{"time", "host_id", "domain", "method", "path", "query", "status", "proto", "bytes_out", "bytes_in",
	"request_ms", "upstream_ms", "upstream_addr", "upstream_status", "upstream_error", "ip", "ip_state", "country", "region",
	"city", "asn", "asn_org", "user_agent", "browser", "os", "device", "bot", "referrer", "referrer_domain", "tls", "cache",
	"request_id", "cf_ray", "long_lived", "blocked", "rule"}

type analyticsCSVInput struct {
	AnalyticsFilterParams
}

// csvCell protects a text cell against formula injection: spreadsheet apps
// run a cell that starts with =, +, -, @, TAB or CR as a formula, so such a
// cell gets a leading '.
func csvCell(s string) string {
	if s != "" {
		switch s[0] {
		case '=', '+', '-', '@', '\t', '\r':
			return "'" + s
		}
	}
	return s
}

// csvText returns a text cell after the formula rule, always in double
// quotes: in locales with ';' as separator (German Excel) an unquoted
// "/a;=cmd" would split into two cells and the second one would run.
func csvText(s string) string {
	return `"` + strings.ReplaceAll(csvCell(s), `"`, `""`) + `"`
}

// csvLine returns the CSV line of r (CRLF line end, RFC 4180).
func csvLine(r analytics.RequestRow) string {
	i := strconv.FormatInt
	return strings.Join([]string{
		time.UnixMilli(r.TS).UTC().Format(csvTimeFormat), csvText(r.HostID), csvText(r.Domain), csvText(r.Method), csvText(r.Path),
		csvText(r.Query), strconv.Itoa(r.Status), csvText(r.Proto), i(r.BytesOut, 10), i(r.BytesIn, 10),
		i(r.RequestMS, 10), i(r.UpstreamMS, 10), csvText(r.UpstreamAddr), strconv.Itoa(r.UpstreamStatus), strconv.FormatBool(r.UpstreamError),
		csvText(r.IP), csvText(r.IPState), csvText(r.Country), csvText(r.Region),
		csvText(r.City), i(r.ASN, 10), csvText(r.ASNOrg), csvText(r.UserAgent), csvText(r.Browser), csvText(r.OS), csvText(r.Device),
		strconv.FormatBool(r.Bot), csvText(r.Referrer), csvText(r.ReferrerDomain), csvText(r.TLS), csvText(r.Cache),
		csvText(r.RequestID), csvText(r.CFRay), strconv.FormatBool(r.LongLived), csvText(r.Blocked), csvText(r.Rule),
	}, ",") + "\r\n"
}

func registerAnalyticsCSV(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "export-analytics-requests", Method: http.MethodGet, Path: "/api/v1/analytics/requests.csv",
		Summary: "Export raw requests as CSV", Tags: []string{"analytics"},
		Description: "The raw request rows of the range and filters as a CSV file, newest first, at most 100 000 rows (choose a shorter range for more). " +
			"The range must start inside the raw retention (422 range_outside_raw_retention). Times are UTC (RFC 3339 with milliseconds). " +
			"Text cells are always in double quotes, and those that start with =, +, -, @, TAB or CR get a leading ' so spreadsheet apps do not run them as formulas. " +
			"Tokens see only the hosts they have analytics:read for.",
		Responses: map[string]*huma.Response{"200": {
			Description: "CSV file",
			Content:     map[string]*huma.MediaType{"text/csv": {Schema: &huma.Schema{Type: "string"}}},
		}},
	}, OpMeta{Scope: authz.ScopeAnalyticsRead}, func(ctx context.Context, in *analyticsCSVInput) (*huma.StreamResponse, error) {
		if d.Analytics == nil {
			return nil, analyticsUnavailable()
		}
		q, f, err := analyticsQuery(ctx, d, in.AnalyticsFilterParams)
		if err != nil {
			return nil, err
		}
		// Without from and to the range is the last 24 h, always inside the raw retention (at least 1 day);
		// checking it would fail by the milliseconds between the two clock reads at 1 day.
		if (in.From != "" || in.To != "") && !q.InRaw(f.From) {
			days := d.Analytics.Settings().RawRetentionDays
			return nil, Err(http.StatusUnprocessableEntity, "range_outside_raw_retention", "The range starts before the raw retention.",
				fmt.Sprintf("Raw request rows are kept %d days (raw_retention_days). The CSV export contains raw rows only: choose a range that starts within the last %d days.", days, days))
		}
		// The first page is read before any byte is written, so its errors are problem responses.
		page, err := q.Requests(ctx, f, "", min(csvPageSize, csvMaxRows))
		if err != nil {
			return nil, analyticsQueryError(ctx, d, f, err)
		}
		name := fmt.Sprintf("npme-requests-%d-%d.csv", f.From.UnixMilli(), f.To.UnixMilli())
		return &huma.StreamResponse{Body: func(hctx huma.Context) {
			_, w := humago.Unwrap(hctx)
			writeRequestsCSV(hctx.Context(), d, w, q, f, page, name)
		}}, nil
	})
}

// setCSVHeaders sets the headers of a CSV download with the file name name.
func setCSVHeaders(h http.Header, name string) {
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no") // the admin host's nginx must not spool the export
}

// writeRequestsCSV writes the header, first and the following pages up to
// csvMaxRows. A later page that fails aborts the response, so the client sees
// an incomplete download instead of a short file.
func writeRequestsCSV(ctx context.Context, d Deps, w http.ResponseWriter, q *analytics.Query, f analytics.Filter, page analytics.Page, name string) {
	rc := http.NewResponseController(w)
	setCSVHeaders(w.Header(), name)
	w.WriteHeader(http.StatusOK)

	bw := bufio.NewWriterSize(w, 64<<10)
	_ = rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout)) // not supported by every writer (tests)
	if _, err := bw.WriteString(strings.Join(csvHeader, ",") + "\r\n"); err != nil {
		return
	}
	written := 0
	for {
		_ = rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
		for _, r := range page.Items {
			if _, err := bw.WriteString(csvLine(r)); err != nil {
				return
			}
		}
		if bw.Flush() != nil || rc.Flush() != nil {
			return
		}
		written += len(page.Items)
		if page.NextCursor == "" || written >= csvMaxRows {
			return
		}
		var err error
		if page, err = q.Requests(ctx, f, page.NextCursor, min(csvPageSize, csvMaxRows-written)); err != nil {
			if ctx.Err() == nil {
				d.Log.Error("analytics CSV export", "error", err)
			}
			panic(http.ErrAbortHandler)
		}
	}
}
