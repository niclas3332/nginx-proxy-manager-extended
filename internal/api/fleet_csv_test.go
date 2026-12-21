package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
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

// TestFilterQueryForwardsEveryFilter: every field of AnalyticsFilterParams reaches the other instances; a slice field
// (filter) as the repeated parameter.
func TestFilterQueryForwardsEveryFilter(t *testing.T) {
	var in AnalyticsFilterParams
	v := reflect.ValueOf(&in).Elem()
	for i := range v.NumField() {
		if v.Type().Field(i).Tag.Get("query") == "" {
			t.Fatalf("field %s: filterQuery handles query parameters only", v.Type().Field(i).Name)
		}
		switch v.Field(i).Kind() {
		case reflect.String:
			v.Field(i).SetString("v" + strconv.Itoa(i))
		case reflect.Slice:
			v.Field(i).Set(reflect.ValueOf([]string{"v" + strconv.Itoa(i), "w" + strconv.Itoa(i)}))
		default:
			t.Fatalf("field %s: filterQuery handles string and []string query parameters only", v.Type().Field(i).Name)
		}
	}
	q := filterQuery(in)
	for i := range v.NumField() {
		name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("query"), ",")
		want := []string{"v" + strconv.Itoa(i)}
		if v.Field(i).Kind() == reflect.Slice {
			want = append(want, "w"+strconv.Itoa(i))
		}
		if strings.Join(q[name], "|") != strings.Join(want, "|") {
			t.Fatalf("filter %s is not forwarded: %v", name, q)
		}
	}
	if len(q) != v.NumField() {
		t.Fatalf("forwarded %d parameters, want %d", len(q), v.NumField())
	}
}

// startVersionedInstance is startStoppableInstance with the npme versions of the controller and the instance.
func startVersionedInstance(ctx context.Context, t *testing.T, f *fixture, api http.Handler, ctrlVersion, memberVersion string) string {
	t.Helper()
	tmp := httptest.NewTLSServer(http.NotFoundHandler())
	client := tmp.Client()
	tmp.Close()
	ms, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "member.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ms.Close() })
	if err := fleetstore.Migrate(ctx, ms.DB, ms.Dialect); err != nil {
		t.Fatal(err)
	}
	mrepo, mkey := fleetstore.NewRepo(ms, nil), fixtureKey(t)
	m := fleet.NewMember(fleet.MemberOptions{Repo: mrepo, Identity: mkey, Tokens: authz.NewTokens(ms, time.Now),
		API: api, WithPrincipal: authz.WithPrincipal, HTTPClient: client, Version: memberVersion})
	srv := httptest.NewTLSServer(fleet.NewSocket(fleet.SocketOptions{Repo: mrepo, Identity: mkey,
		Limiter: auth.NewLoginLimiter(time.Now), Pair: m.Pair, Member: m}).Handler())
	t.Cleanup(srv.Close)
	mctx, mstop := context.WithCancel(ctx)
	mran := make(chan struct{})
	go func() { m.Run(mctx); close(mran) }()
	t.Cleanup(func() { mstop(); <-mran })

	crepo := fleetstore.NewRepo(f.deps.Store, nil)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	ckey := fixtureKey(t)
	ctrl := fleet.NewController(fleet.ControllerOptions{Repo: crepo, Identity: ckey, HTTPClient: client, TouchEvery: time.Hour, Version: ctrlVersion})
	cctx, cstop := context.WithCancel(ctx)
	cran := make(chan struct{})
	go func() { ctrl.Run(cctx); close(cran) }()
	t.Cleanup(func() { cstop(); <-cran })
	secret, _, err := fleet.NewPairing(ctx, mrepo, time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := ctrl.Add(ctx, authz.SessionPrincipal(f.userID, "admin"),
		fleet.ConnText{URL: srv.URL + "/api/fleet/connect", HostKeyFP: fleet.Fingerprint(mkey.PublicKey()), Secret: secret}.Encode(), "")
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "instance connected", func() bool { _, _, ok, _ := ctrl.Lookup(inst.ID); return ok })
	f.deps.Fleet = fleet.NewService(fleet.ServiceOptions{Repo: crepo, Identity: ckey, Controller: ctrl})
	f.handler, _ = New(f.deps)
	return inst.ID
}

// TestFleetCSVFilterConditions: filter conditions reach the other instances as repeated parameters; an instance of
// another version gets no query with conditions (CSV: left out and named; live: instance_outdated), but still the
// queries without them.
func TestFleetCSVFilterConditions(t *testing.T) {
	for _, mismatch := range []bool{false, true} {
		t.Run(map[bool]string{false: "same version", true: "other version"}[mismatch], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			f := newFixture(t)
			base := time.Now().Add(-time.Hour).UnixMilli()
			analyticsHosts(t, f, func(ids []string) []analytics.Row {
				var rows []analytics.Row
				for i, path := range []string{"/local0", "/x,y", "/other"} {
					rows = append(rows, analytics.Row{Request: analytics.Request{TS: base - int64(i)*1000, HostID: ids[0], Domain: "a.example.com",
						Method: "GET", Path: path, Status: 200}})
				}
				return rows
			})
			stub := &csvStub{days: 30, rows: []analyticsRequestBody{{ID: 1, TS: base - 500, HostID: "h1", Domain: "b.example.com", Method: "GET", Path: "/remote", Status: 200}}}
			var mu sync.Mutex
			var asked int
			var got []string
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/analytics/requests" || r.URL.Path == "/api/v1/analytics/summary" {
					mu.Lock()
					asked++
					got = r.URL.Query()["filter"]
					mu.Unlock()
				}
				stub.ServeHTTP(w, r)
			})
			ctrlV, memberV := "", ""
			if mismatch {
				ctrlV, memberV = "1.2.0", "1.1.0"
			}
			startVersionedInstance(ctx, t, f, h, ctrlV, memberV)
			if mismatch {
				waitFor(t, "version mismatch", func() bool { return !f.deps.Fleet.Instances()[0].Compatible })
			}
			cookie := f.sessionCookie(t)
			remote := f.deps.Fleet.Instances()[0].Name

			filters := []string{`path:is:/local0,/x\,y`, "status:is:200"}
			extra := "&filter=" + url.QueryEscape(filters[0]) + "&filter=" + url.QueryEscape(filters[1])
			rec := f.do("GET", fleetCSVQuery(base, extra), "", nil, cookie)
			if rec.Code != 200 {
				t.Fatalf("export: %d %s", rec.Code, rec.Body)
			}
			col := map[string]int{}
			records := parseCSV(t, rec.Body.String())
			for i, name := range records[0] {
				col[name] = i
			}
			var paths []string
			for _, r := range records[1:] {
				paths = append(paths, r[col["path"]])
			}
			mu.Lock()
			gotFilters, gotAsked := got, asked
			mu.Unlock()
			if !mismatch {
				if rec.Header().Get(fleetSkippedHeader) != "" || strings.Join(paths, " ") != "/local0 /remote /x,y" ||
					strings.Join(gotFilters, "|") != strings.Join(filters, "|") {
					t.Fatalf("same version: skipped %q, paths %v, remote filter %q", rec.Header().Get(fleetSkippedHeader), paths, gotFilters)
				}
				return
			}
			if rec.Header().Get(fleetSkippedHeader) != url.PathEscape(remote) || strings.Join(paths, " ") != "/local0 /x,y" || gotAsked != 0 {
				t.Fatalf("other version: skipped %q, paths %v, asked %d", rec.Header().Get(fleetSkippedHeader), paths, gotAsked)
			}
			// without conditions the instance is still read
			if rec := f.do("GET", fleetCSVQuery(base, ""), "", nil, cookie); rec.Code != 200 || rec.Header().Get(fleetSkippedHeader) != "" {
				t.Fatalf("other version without conditions: %d %v", rec.Code, rec.Header())
			}
			// live: the instance is not asked with conditions
			mu.Lock()
			asked = 0
			mu.Unlock()
			rec = f.do("GET", "/api/v1/fleet/live/get-analytics-summary?filter="+url.QueryEscape(filters[1]), "", nil, cookie)
			var out struct {
				Instances []struct{ ID, State, Error string }
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 || len(out.Instances) != 2 ||
				out.Instances[1].State != "version_mismatch" || out.Instances[1].Error != "instance_outdated" || out.Instances[0].Error != "" {
				t.Fatalf("live: %d %s", rec.Code, rec.Body)
			}
			mu.Lock()
			defer mu.Unlock()
			if asked != 0 {
				t.Fatalf("live: the instance was asked %d times", asked)
			}
		})
	}
}
