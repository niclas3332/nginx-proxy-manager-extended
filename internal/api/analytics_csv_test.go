package api

import (
	"encoding/csv"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

func TestRequestsCSV(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	base := now.Add(-time.Hour).UnixMilli()
	const formula = "=cmd|' /C calc'!A0"
	ids, _ := analyticsHosts(t, f, func(ids []string) []analytics.Row {
		row := func(i int, host, domain string) analytics.Row {
			return analytics.Row{Request: analytics.Request{TS: base - int64(i)*1000, HostID: host, Domain: domain, Method: "GET",
				Path: "/" + strconv.Itoa(i), Status: 200, UA: "Mozilla/5.0"}}
		}
		evil := row(0, ids[0], "a.example.com")
		evil.Path, evil.Query, evil.UA = "/a;"+formula, formula, "@SUM(1)"
		return []analytics.Row{evil, row(1, ids[1], "b.example.com"), row(2, ids[0], "a.example.com"),
			row(3, ids[0], "a.example.com"), row(4, ids[0], "a.example.com")}
	})
	oldMax, oldPage := csvMaxRows, csvPageSize
	csvMaxRows, csvPageSize = 3, 2 // two pages
	t.Cleanup(func() { csvMaxRows, csvPageSize = oldMax, oldPage })

	from, to := now.Add(-2*time.Hour).UnixMilli(), now.UnixMilli()
	query := "/api/v1/analytics/requests.csv?from=" + strconv.FormatInt(from, 10) + "&to=" + strconv.FormatInt(to, 10)
	read := func(hdr map[string]string, cookie string) ([][]string, string) {
		t.Helper()
		rec := f.do("GET", query, "", hdr, cookie)
		if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/csv") {
			t.Fatalf("export: %d %s", rec.Code, rec.Body)
		}
		want := `attachment; filename="npme-requests-` + strconv.FormatInt(from, 10) + "-" + strconv.FormatInt(to, 10) + `.csv"`
		if got := rec.Header().Get("Content-Disposition"); got != want {
			t.Fatalf("Content-Disposition %q, want %q", got, want)
		}
		body := rec.Body.String()
		records, err := csv.NewReader(strings.NewReader(body)).ReadAll()
		if err != nil {
			t.Fatalf("parse CSV: %v\n%s", err, body)
		}
		return records, body
	}
	col := map[string]int{}
	for i, name := range csvHeader {
		col[name] = i
	}

	records, body := read(nil, f.sessionCookie(t))
	if len(records) != 4 || strings.Join(records[0], ",") != strings.Join(csvHeader, ",") {
		t.Fatalf("want header + 3 rows, got %d records: %v", len(records), records)
	}
	evil := records[1]
	if evil[col["time"]] != time.UnixMilli(base).UTC().Format("2006-01-02T15:04:05.000Z07:00") {
		t.Fatalf("time %q", evil[col["time"]])
	}
	if evil[col["user_agent"]] != "'@SUM(1)" || evil[col["query"]] != "'"+formula || evil[col["path"]] != "/a;"+formula {
		t.Fatalf("formula cells: ua %q, query %q, path %q", evil[col["user_agent"]], evil[col["query"]], evil[col["path"]])
	}
	// Quoted, so a ';' separator (German Excel) cannot split the path into a formula cell.
	if !strings.Contains(body, `,"/a;=cmd|' /C calc'!A0",`) {
		t.Fatalf("path cell not quoted:\n%s", body)
	}
	if records[2][col["host_id"]] != ids[1] {
		t.Fatalf("second row host %q, want host B for the session", records[2][col["host_id"]])
	}

	csvMaxRows = 100
	records, _ = read(tokenWith(t, f, authz.Grant{Scope: authz.ScopeAnalyticsRead, Kind: authz.KindHost, ID: ids[0]}), "")
	if len(records) != 5 {
		t.Fatalf("token for host A: %d records, want header + 4 rows", len(records))
	}
	for _, r := range records[1:] {
		if r[col["host_id"]] != ids[0] {
			t.Fatalf("token for host A sees host %q", r[col["host_id"]])
		}
	}

	old := strconv.FormatInt(now.Add(-60*24*time.Hour).UnixMilli(), 10)
	rec := f.do("GET", "/api/v1/analytics/requests.csv?from="+old, "", nil, f.sessionCookie(t))
	if rec.Code != 422 || rec.Header().Get("Content-Type") != "application/problem+json" || decode(t, rec)["code"] != "range_outside_raw_retention" {
		t.Fatalf("old range: %d %s %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body)
	}
}
