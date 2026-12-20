package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// csvStub is the analytics API of another instance: its request rows (newest first, cursor = index) and raw retention.
type csvStub struct {
	mu        sync.Mutex
	rows      []analyticsRequestBody
	failPages bool // every page after the first answers 500
	days      int
}

func (s *csvStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/api/v1/settings/analytics":
		_ = json.NewEncoder(w).Encode(map[string]any{"raw_retention_days": s.days})
	case "/api/v1/analytics/requests":
		q := r.URL.Query()
		start, _ := strconv.Atoi(q.Get("cursor"))
		if start > 0 && s.failPages {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"status":500,"code":"internal_error"}`)
			return
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		end := min(start+limit, len(s.rows))
		body := analyticsRequestsBody{Items: s.rows[start:end]}
		if end < len(s.rows) {
			body.NextCursor = strconv.Itoa(end)
		}
		_ = json.NewEncoder(w).Encode(body)
	default:
		http.NotFound(w, r)
	}
}

// fleetCSVFixture is a controller with three local rows (now-1h, -2 s, -4 s) and one instance served by stub.
func fleetCSVFixture(t *testing.T, ctx context.Context, stub *csvStub, stoppable bool) (*fixture, int64, string, func()) {
	t.Helper()
	f := newFixture(t)
	base := time.Now().Add(-time.Hour).UnixMilli()
	analyticsHosts(t, f, func(ids []string) []analytics.Row {
		var rows []analytics.Row
		for _, i := range []int{0, 2, 4} {
			rows = append(rows, analytics.Row{Request: analytics.Request{TS: base - int64(i)*1000, HostID: ids[0], Domain: "a.example.com",
				Method: "GET", Path: "/local" + strconv.Itoa(i), Status: 200}})
		}
		return rows
	})
	stub.mu.Lock()
	stub.days = 30
	for _, i := range []int{1, 3, 5} {
		path := "/remote" + strconv.Itoa(i)
		if i == 1 {
			path = "=cmd"
		}
		stub.rows = append(stub.rows, analyticsRequestBody{ID: int64(i), TS: base - int64(i)*1000, HostID: "h1", Domain: "b.example.com",
			Method: "GET", Path: path, Status: 200})
	}
	stub.mu.Unlock()
	var id string
	stop := func() {}
	if stoppable {
		id, stop = startStoppableInstance(ctx, t, f, stub)
	} else {
		id = startProxiedInstance(ctx, t, f, stub)
	}
	return f, base, id, stop
}

func fleetCSVQuery(base int64, extra string) string {
	return "/api/v1/fleet/analytics/requests.csv?from=" + strconv.FormatInt(base-2*3600_000, 10) +
		"&to=" + strconv.FormatInt(base+3600_000, 10) + extra
}

func parseCSV(t *testing.T, body string) [][]string {
	t.Helper()
	records, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v\n%s", err, body)
	}
	return records
}

func TestFleetRequestsCSV(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	oldMax, oldPage := csvMaxRows, csvPageSize
	csvPageSize = 2 // several pages per source
	t.Cleanup(func() { csvMaxRows, csvPageSize = oldMax, oldPage })

	stub := &csvStub{}
	f, base, instID, _ := fleetCSVFixture(t, ctx, stub, false)
	cookie := f.sessionCookie(t)
	local, remote := localName(ctx, f.deps), f.deps.Fleet.Instances()[0].Name
	if local == remote {
		t.Fatalf("both instances are named %q", local)
	}

	// two sources merged newest first, instance last, formula cell quoted with its '
	rec := f.do("GET", fleetCSVQuery(base, ""), "", nil, cookie)
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/csv") || rec.Header().Get(fleetSkippedHeader) != "" {
		t.Fatalf("export: %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, `attachment; filename="npme-requests-fleet-`) {
		t.Fatalf("Content-Disposition %q", cd)
	}
	body := rec.Body.String()
	records := parseCSV(t, body)
	if got, want := strings.Join(records[0], ","), strings.Join(csvHeader, ",")+",instance"; got != want {
		t.Fatalf("header %q", got)
	}
	col := map[string]int{}
	for i, name := range records[0] {
		col[name] = i
	}
	var paths, names []string
	for _, r := range records[1:] {
		paths, names = append(paths, r[col["path"]]), append(names, r[col["instance"]])
	}
	if strings.Join(paths, " ") != "/local0 '=cmd /local2 /remote3 /local4 /remote5" {
		t.Fatalf("order %v", paths)
	}
	if strings.Join(names, ",") != strings.Join([]string{local, remote, local, remote, local, remote}, ",") {
		t.Fatalf("instances %v", names)
	}
	if !strings.Contains(body, `,"'=cmd",`) {
		t.Fatalf("formula cell not quoted:\n%s", body)
	}

	// the row cap counts over all instances together
	csvMaxRows = 3
	rec = f.do("GET", fleetCSVQuery(base, ""), "", nil, cookie)
	if records := parseCSV(t, rec.Body.String()); rec.Code != 200 || len(records) != 4 {
		t.Fatalf("cap 3: %d, %d records", rec.Code, len(records))
	}
	csvMaxRows = 100

	// one instance only, by ID: its rows, named
	rec = f.do("GET", fleetCSVQuery(base, "&instance="+instID), "", nil, cookie)
	if records := parseCSV(t, rec.Body.String()); rec.Code != 200 || len(records) != 4 || records[1][col["instance"]] != remote {
		t.Fatalf("instance only: %d %v", rec.Code, records)
	}

	// a range before an instance's raw retention leaves it out; before every retention it is the problem
	stub.mu.Lock()
	stub.days = 1
	stub.mu.Unlock()
	old := "/api/v1/fleet/analytics/requests.csv?from=" + strconv.FormatInt(base-3*24*3600_000, 10)
	rec = f.do("GET", old+"&instance="+instID, "", nil, cookie)
	wantProblem(t, "old range on the instance", rec, 422, "range_outside_raw_retention")
	rec = f.do("GET", old, "", nil, cookie)
	if rec.Code != 200 || rec.Header().Get(fleetSkippedHeader) != url.PathEscape(remote) {
		t.Fatalf("old range: %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	stub.mu.Lock()
	stub.days = 30
	stub.mu.Unlock()

	// rights and input
	wantProblem(t, "host with all", f.do("GET", fleetCSVQuery(base, "&host=h1"), "", nil, cookie), 422, "invalid_input")
	limited := tokenWith(t, f, authz.Grant{Scope: authz.ScopeAnalyticsRead, Kind: authz.KindHost, ID: "h1"})
	wantProblem(t, "host-limited token", f.do("GET", fleetCSVQuery(base, ""), "", limited, ""), 403, "missing_scope")

	// a later page of one instance fails after rows were sent: the download is aborted, never a short clean file
	stub.mu.Lock()
	stub.failPages = true
	stub.mu.Unlock()
	srv := httptest.NewServer(f.handler)
	t.Cleanup(srv.Close)
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+fleetCSVQuery(base, ""), nil)
	for k, v := range tokenWith(t, f, authz.Grant{Scope: authz.ScopeAnalyticsRead, Kind: authz.KindAll, ID: "*"}) {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	partial, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || err == nil {
		t.Fatalf("failed page: status %d, read error %v, body:\n%s", resp.StatusCode, err, partial)
	}
	if !strings.Contains(string(partial), "/local0") {
		t.Fatalf("rows before the failure did not arrive:\n%s", partial)
	}
}

func TestFleetRequestsCSVOffline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, base, instID, stop := fleetCSVFixture(t, ctx, &csvStub{}, true)
	cookie := f.sessionCookie(t)
	remote := f.deps.Fleet.Instances()[0].Name
	stop()
	waitFor(t, "instance offline", func() bool { return f.deps.Fleet.Instances()[0].State != "online" })

	rec := f.do("GET", fleetCSVQuery(base, ""), "", nil, cookie)
	if rec.Code != 200 || rec.Header().Get(fleetSkippedHeader) != url.PathEscape(remote) {
		t.Fatalf("offline instance: %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	if records := parseCSV(t, rec.Body.String()); len(records) != 4 || records[1][4] != "/local0" {
		t.Fatalf("rows of this instance: %v", records)
	}
	wantProblem(t, "only the offline instance", f.do("GET", fleetCSVQuery(base, "&instance="+instID), "", nil, cookie), 502, "fleet_unreachable")
}

func TestFleetRequestsCSVRole(t *testing.T) {
	f := newFixture(t)
	wantProblem(t, "not a controller", f.do("GET", "/api/v1/fleet/analytics/requests.csv", "", nil, f.sessionCookie(t)), 409, "fleet_wrong_role")
}

// TestFilterQueryForwardsEveryFilter: every field of AnalyticsFilterParams reaches the other instances.
func TestFilterQueryForwardsEveryFilter(t *testing.T) {
	var in AnalyticsFilterParams
	v := reflect.ValueOf(&in).Elem()
	for i := range v.NumField() {
		if v.Field(i).Kind() != reflect.String || v.Type().Field(i).Tag.Get("query") == "" {
			t.Fatalf("field %s: filterQuery handles string query parameters only", v.Type().Field(i).Name)
		}
		v.Field(i).SetString("v" + strconv.Itoa(i))
	}
	q := filterQuery(in)
	for i := range v.NumField() {
		if name := v.Type().Field(i).Tag.Get("query"); q.Get(name) != "v"+strconv.Itoa(i) {
			t.Fatalf("filter %s is not forwarded: %v", name, q)
		}
	}
	if len(q) != v.NumField() {
		t.Fatalf("forwarded %d parameters, want %d", len(q), v.NumField())
	}
}
