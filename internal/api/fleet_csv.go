package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
)

// fleetSkippedHeader names the instances a fleet CSV export left out (comma-separated, each URL-escaped).
const fleetSkippedHeader = "X-NPME-Fleet-Skipped"

// Variables, so tests can lower them.
var (
	fleetCSVPageTimeout = 15 * time.Second // per page (and per settings read) of another instance
	fleetCSVMaxBody     = int64(16 << 20)  // one page answer of another instance
)

var problemCodePattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

type fleetCSVInput struct {
	AnalyticsFilterParams
	Instance string `query:"instance" maxLength:"100" doc:"all (default), local, or the ID or name of an instance"`
}

// csvSource is one instance of a fleet CSV export: its buffered rows (newest first) and the cursor of its next page
// ("" = no more pages).
type csvSource struct {
	name   string
	rows   []analytics.RequestRow
	cursor string
	fetch  func(ctx context.Context, cursor string, limit int) (analytics.Page, error)
	err    error // the error of the first page: the source is left out
}

// remoteProblem is the problem answer of another instance.
type remoteProblem struct {
	status             int
	code, detail, hint string
}

func (p *remoteProblem) Error() string {
	return "instance answered " + strconv.Itoa(p.status) + " " + p.code
}

// errPageTimeout: another instance did not answer a page in time.
var errPageTimeout = errors.New("fleet CSV: the instance did not answer in time")

func registerFleetCSV(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "export-fleet-analytics-requests", Method: http.MethodGet, Path: "/api/v1/fleet/analytics/requests.csv",
		Summary: "Export raw requests of every instance as CSV", Tags: []string{"fleet", "analytics"},
		Description: "The raw request rows of the range and filters of this instance and the selected instances of the fleet as one CSV file, " +
			"merged newest first (same time: this instance first, then by priority), at most 100 000 rows over all instances together. " +
			"The columns are those of export-analytics-requests plus a last column instance (the instance name). " +
			"Every instance's first page is read before the answer starts: an instance that fails (offline, timeout, a range that starts before its raw retention, …) " +
			"is left out and named in the header " + fleetSkippedHeader + " (names URL-escaped, comma-separated); when every instance fails the answer is the first problem. " +
			"With filter conditions (filter) or a traffic class (traffic) an instance of another npme version is left out the same way (instance_outdated). " +
			"A failure after the answer started aborts the download, so a file is never silently short. " +
			"Text cells are always in double quotes, and those that start with =, +, -, @, TAB or CR get a leading '. " +
			"Controller only (409 fleet_wrong_role); needs analytics:read on all resources. A host filter names a host of one instance: it needs instance.",
		Responses: map[string]*huma.Response{"200": {
			Description: "CSV file",
			Headers: map[string]*huma.Param{fleetSkippedHeader: {
				Description: "The instances left out, URL-escaped and comma-separated; absent when none",
				Schema:      &huma.Schema{Type: "string"},
			}},
			Content: map[string]*huma.MediaType{"text/csv": {Schema: &huma.Schema{Type: "string"}}},
		}},
	}, OpMeta{Scope: authz.ScopeAnalyticsRead}, func(ctx context.Context, in *fleetCSVInput) (*huma.StreamResponse, error) {
		p, err := fleetCaller(ctx)
		if err != nil {
			return nil, err
		}
		if d.Fleet == nil {
			return nil, fleetUnavailable()
		}
		if err := d.Fleet.RequireController(ctx); err != nil {
			return nil, fleetError(ctx, d, err)
		}
		if err := requireGlobal(ctx, authz.ScopeAnalyticsRead); err != nil {
			return nil, err
		}
		sel := in.Instance
		if sel == "" {
			sel = "all"
		}
		if sel == "all" && in.Host != "" && in.Host != "_" {
			return nil, Err(http.StatusUnprocessableEntity, "invalid_input", "host_id names a host of one instance: set instance.",
				"Add instance=<instance ID> (or local) for the instance of this host, or remove the host filter.")
		}
		if sel != "all" && sel != localInstance {
			id, ok := fleetInstanceID(d, sel)
			if !ok {
				return nil, fleetError(ctx, d, fleet.ErrNotFound)
			}
			sel = id
		}
		f, err := analyticsFilter(ctx, d, in.AnalyticsFilterParams)
		if err != nil {
			return nil, err
		}
		explicit := in.From != "" || in.To != ""

		var sources []*csvSource
		if sel == "all" || sel == localInstance {
			sources = append(sources, localCSVSource(ctx, d, f, explicit))
		}
		if sel != localInstance {
			caller := fleet.Caller{Actor: p.Label, Scopes: authz.GlobalScopes(p)}
			for _, i := range d.Fleet.Instances() {
				if sel == "all" || sel == i.ID {
					s := remoteCSVSource(d, i.ID, i.Name, caller, in.AnalyticsFilterParams, f, explicit)
					if (len(in.Filter) > 0 || in.Traffic != "") && !i.Compatible {
						s.err = outdatedProblem(i.Name)
					}
					sources = append(sources, s)
				}
			}
		}

		// every first page before the first byte, in parallel: errors leave the source out
		first := min(csvPageSize, csvMaxRows)
		var wg sync.WaitGroup
		for _, s := range sources {
			if s.err != nil {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				page, err := s.fetch(ctx, "", first)
				s.rows, s.cursor, s.err = page.Items, page.NextCursor, err
			}()
		}
		wg.Wait()
		var live []*csvSource
		var skipped []string
		var firstErr error
		for _, s := range sources {
			if s.err != nil {
				skipped = append(skipped, url.PathEscape(s.name))
				if firstErr == nil {
					firstErr = csvSourceProblem(ctx, d, s)
				}
				continue
			}
			live = append(live, s)
		}
		if len(live) == 0 {
			if firstErr == nil {
				firstErr = Err(http.StatusBadGateway, "fleet_unreachable", "No instance answered.", "Check that the instances are online.")
			}
			return nil, firstErr
		}
		name := fmt.Sprintf("npme-requests-fleet-%d-%d.csv", f.From.UnixMilli(), f.To.UnixMilli())
		return &huma.StreamResponse{Body: func(hctx huma.Context) {
			_, w := humago.Unwrap(hctx)
			if len(skipped) > 0 {
				w.Header().Set(fleetSkippedHeader, strings.Join(skipped, ","))
			}
			writeFleetCSV(hctx.Context(), d, w, live, name)
		}}, nil
	})
}

// localCSVSource is this instance as a source: in-process queries with the caller's filter.
func localCSVSource(ctx context.Context, d Deps, f analytics.Filter, explicit bool) *csvSource {
	s := &csvSource{name: localName(ctx, d)}
	if d.Analytics == nil || d.Analytics.Query() == nil {
		s.err = analyticsUnavailable()
		return s
	}
	q := d.Analytics.Query()
	// the rule of the local export: without from and to the range is the last 24 h, always inside the raw retention
	if explicit && !q.InRaw(f.From) {
		days := d.Analytics.Settings().RawRetentionDays
		s.err = Err(http.StatusUnprocessableEntity, "range_outside_raw_retention", "The range starts before the raw retention.",
			fmt.Sprintf("Raw request rows are kept %d days (raw_retention_days) on %s. The CSV export contains raw rows only: choose a range that starts within the last %d days.", days, s.name, days))
		return s
	}
	s.fetch = func(ctx context.Context, cursor string, limit int) (analytics.Page, error) {
		page, err := q.Requests(ctx, f, cursor, limit)
		if err != nil {
			return page, analyticsQueryError(ctx, d, f, err)
		}
		return page, nil
	}
	return s
}

// remoteCSVSource is another instance as a source: pages of its list-analytics-requests through the fleet
// connection, with the caller's scopes on all resources. The range is sent as resolved here, so every instance
// exports the same range. With an explicit range the instance's raw retention is checked first (its request list
// does not check it): a range that starts before it leaves the instance out, as the local export refuses it.
func remoteCSVSource(d Deps, id, name string, caller fleet.Caller, in AnalyticsFilterParams, f analytics.Filter, explicit bool) *csvSource {
	q := filterQuery(in)
	q.Set("from", strconv.FormatInt(f.From.UnixMilli(), 10))
	q.Set("to", strconv.FormatInt(f.To.UnixMilli(), 10))
	checked := !explicit
	s := &csvSource{name: name}
	s.fetch = func(ctx context.Context, cursor string, limit int) (analytics.Page, error) {
		if !checked {
			var st struct {
				RawRetentionDays int `json:"raw_retention_days"`
			}
			if err := fleetGetJSON(ctx, d, id, caller, "/api/v1/settings/analytics", &st); err != nil {
				return analytics.Page{}, err
			}
			if f.From.UnixMilli() < d.Now().UnixMilli()-int64(st.RawRetentionDays)*24*int64(time.Hour/time.Millisecond) {
				hint := fmt.Sprintf("Raw request rows are kept %d days (raw_retention_days) on %s. The CSV export contains raw rows only: choose a range that starts within the last %d days.",
					st.RawRetentionDays, name, st.RawRetentionDays)
				if st.RawRetentionDays <= 0 {
					// 0 is no valid setting: the instance's stored analytics settings are unreadable
					hint = name + " stores no raw rows: its analytics settings are unreadable. Open its Settings → Analytics and save them again."
				}
				return analytics.Page{}, &remoteProblem{status: http.StatusUnprocessableEntity, code: "range_outside_raw_retention",
					detail: "The range starts before the raw retention.", hint: hint}
			}
			checked = true
		}
		pq := url.Values{}
		for k, v := range q {
			pq[k] = v
		}
		pq.Set("limit", strconv.Itoa(limit))
		if cursor != "" {
			pq.Set("cursor", cursor)
		}
		var body analyticsRequestsBody
		if err := fleetGetJSON(ctx, d, id, caller, "/api/v1/analytics/requests?"+pq.Encode(), &body); err != nil {
			return analytics.Page{}, err
		}
		page := analytics.Page{Items: make([]analytics.RequestRow, len(body.Items)), NextCursor: body.NextCursor}
		for i, r := range body.Items {
			page.Items[i] = analytics.RequestRow(r)
		}
		if len(page.Items) == 0 {
			page.NextCursor = "" // a page without rows ends the source (never asks again for nothing)
		}
		return page, nil
	}
	return s
}

// filterQuery returns the filter parameters of in that are set, under their query names (the query tags of
// AnalyticsFilterParams, so a new filter is forwarded without a change here). A slice field (filter) is forwarded as
// the repeated parameter.
func filterQuery(in AnalyticsFilterParams) url.Values {
	q := url.Values{}
	v := reflect.ValueOf(in)
	for i := range v.NumField() {
		name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("query"), ",")
		if name == "" {
			continue
		}
		switch fv := v.Field(i); fv.Kind() {
		case reflect.Slice:
			if fv.Len() > 0 {
				q[name] = append([]string(nil), fv.Interface().([]string)...)
			}
		default:
			if s := fv.String(); s != "" {
				q.Set(name, s)
			}
		}
	}
	return q
}

// outdatedProblem: an instance of another npme version gets no query with filter conditions (it may not know them
// and would ignore the parameter: a wrong answer instead of an error).
func outdatedProblem(name string) *remoteProblem {
	return &remoteProblem{status: http.StatusConflict, code: "instance_outdated",
		detail: "It runs another npme version and gets no filter conditions.",
		hint:   "Update " + name + " to the version of this controller, or remove the filter conditions."}
}

// fleetGetJSON runs a GET of target (path and query below /api/v1/) on the instance id and decodes its JSON answer
// into out, within fleetCSVPageTimeout. An error answer is a *remoteProblem.
func fleetGetJSON(ctx context.Context, d Deps, id string, caller fleet.Caller, target string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, fleetCSVPageTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://fleet"+target, http.NoBody)
	if err != nil {
		return err
	}
	resp, err := d.Fleet.Forward(ctx, id, caller, req)
	if err != nil {
		if ctx.Err() != nil {
			return errPageTimeout
		}
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, fleetCSVMaxBody+1))
	switch {
	case err != nil && ctx.Err() != nil:
		return errPageTimeout
	case err != nil:
		return fleet.ErrInstanceOffline
	case int64(len(raw)) > fleetCSVMaxBody:
		return &remoteProblem{status: http.StatusBadGateway, code: "response_too_large", detail: "The answer is larger than 16 MiB."}
	case resp.StatusCode/100 != 2:
		var pr Problem
		_ = json.Unmarshal(raw, &pr)
		if !problemCodePattern.MatchString(pr.Code) {
			pr.Code = "http_" + strconv.Itoa(resp.StatusCode)
		}
		return &remoteProblem{status: resp.StatusCode, code: pr.Code, detail: pr.Detail, hint: pr.Hint}
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return &remoteProblem{status: http.StatusBadGateway, code: "invalid_answer", detail: "The answer is not the expected JSON."}
	}
	return nil
}

// csvSourceProblem is the problem of a source that failed on its first page: this instance's own problem, or that
// of another instance with its name in front of the detail. An answer of another instance never passes as 401 (the
// web UI would end the session) or 5xx: those are 502 fleet_unreachable.
func csvSourceProblem(ctx context.Context, d Deps, s *csvSource) error {
	var rp *remoteProblem
	switch {
	case errors.As(s.err, &rp):
		status := rp.status
		if status != http.StatusForbidden && status != http.StatusNotFound && status != http.StatusConflict &&
			status != http.StatusUnprocessableEntity && status != http.StatusTooManyRequests {
			status = http.StatusBadGateway
		}
		return Err(status, rp.code, clip(s.name+": "+rp.detail, 500), clip(rp.hint, 500))
	case errors.Is(s.err, errPageTimeout):
		return Err(http.StatusBadGateway, "fleet_unreachable", fmt.Sprintf("%s did not answer within %s.", s.name, fleetCSVPageTimeout),
			"Choose a shorter range or add filters, then try again.")
	case errors.Is(s.err, fleet.ErrInstanceOffline):
		return Err(http.StatusBadGateway, "fleet_unreachable", s.name+" is offline.", "Wait until it is online again.")
	}
	var pr *Problem
	if errors.As(s.err, &pr) {
		return pr
	}
	return fleetError(ctx, d, s.err)
}

// clip cuts s to at most n bytes at a rune boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// writeFleetCSV writes the header and the rows of every source, merged newest first (same ts: the earlier source),
// up to csvMaxRows over all sources. A source whose buffer runs empty gets its next page before the next row is
// chosen; a page that fails aborts the response, so the client sees an incomplete download instead of a short file.
func writeFleetCSV(ctx context.Context, d Deps, w http.ResponseWriter, sources []*csvSource, name string) {
	rc := http.NewResponseController(w)
	setCSVHeaders(w.Header(), name)
	w.WriteHeader(http.StatusOK)

	bw := bufio.NewWriterSize(w, 64<<10)
	_ = rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout)) // not supported by every writer (tests)
	if _, err := bw.WriteString(strings.Join(csvHeader, ",") + ",instance\r\n"); err != nil {
		return
	}
	flush := func() bool {
		_ = rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
		return bw.Flush() == nil && rc.Flush() == nil
	}
	written, sinceFlush := 0, 0
	for written < csvMaxRows {
		for _, s := range sources {
			if len(s.rows) > 0 || s.cursor == "" {
				continue
			}
			// the rows so far reach the client before the wait for the next page
			if !flush() {
				return
			}
			sinceFlush = 0
			page, err := s.fetch(ctx, s.cursor, min(csvPageSize, csvMaxRows-written))
			if err != nil {
				if ctx.Err() == nil {
					d.Log.Error("fleet analytics CSV export", "instance", s.name, "error", err)
				}
				panic(http.ErrAbortHandler)
			}
			s.rows, s.cursor = page.Items, page.NextCursor
		}
		var best *csvSource
		for _, s := range sources {
			if len(s.rows) > 0 && (best == nil || s.rows[0].TS > best.rows[0].TS) {
				best = s
			}
		}
		if best == nil {
			break
		}
		r := best.rows[0]
		best.rows = best.rows[1:]
		line := strings.TrimSuffix(csvLine(r), "\r\n") + "," + csvText(best.name) + "\r\n"
		if sinceFlush == 0 {
			_ = rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
		}
		if _, err := bw.WriteString(line); err != nil {
			return
		}
		written++
		if sinceFlush++; sinceFlush >= csvPageSize {
			if !flush() {
				return
			}
			sinceFlush = 0
		}
	}
	flush()
}
