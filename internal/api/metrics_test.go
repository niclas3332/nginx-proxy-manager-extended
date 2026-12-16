package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
)

func TestMetricsAuth(t *testing.T) {
	f := newFixture(t)
	m := metrics.New()
	guarded := MetricsAuth(f.deps, false, m.Handler())
	get := func(h http.Handler, hdr map[string]string, cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/metrics", nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	bearer := func(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }
	wantMetrics := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "npme_ingest_lines_total") {
			t.Fatalf("%s: %d %.200s", name, rec.Code, rec.Body)
		}
	}

	rec := get(guarded, nil, "")
	if rec.Code != 401 || decode(t, rec)["code"] != "unauthenticated" {
		t.Fatalf("no credentials: %d %s", rec.Code, rec.Body)
	}
	rec = get(guarded, bearer(f.token(t, authz.ScopeHostsRead)), "")
	if rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("hosts:read token: %d %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("content type %q", ct)
	}
	oneHost, _, err := f.deps.Tokens.Create(context.Background(), authz.SessionPrincipal(f.userID, "admin"), "h",
		[]authz.Grant{{Scope: authz.ScopeMetricsRead, Kind: authz.KindHost, ID: "h1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec = get(guarded, bearer(oneHost), "")
	if rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("metrics:read on one host: %d %s", rec.Code, rec.Body)
	}
	wantMetrics("metrics:read token", get(guarded, bearer(f.token(t, authz.ScopeMetricsRead)), ""))

	cookie, _, err := f.deps.Sessions.Create(context.Background(), f.userID, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	wantMetrics("session", get(guarded, nil, cookie))
	wantMetrics("public", get(MetricsAuth(f.deps, true, m.Handler()), nil, ""))

	for _, p := range authz.Presets {
		if p.ID == "analytics-readonly" && !(authz.Principal{Grants: p.Grants}).CanAny(authz.ScopeMetricsRead) {
			t.Fatal("analytics-readonly preset lacks metrics:read")
		}
	}
}
