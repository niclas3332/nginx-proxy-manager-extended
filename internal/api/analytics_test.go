package api

import (
	"context"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/metrics"
)

func TestAnalyticsSettingsAPI(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	svc, err := analytics.NewService(ctx, analytics.Options{Config: f.deps.Store, Audit: f.deps.Audit, Metrics: metrics.New()})
	if err != nil {
		t.Fatal(err)
	}
	f.deps.Analytics = svc
	f.handler, _ = New(f.deps)

	const path = "/api/v1/settings/analytics"
	bearer := map[string]string{"Authorization": "Bearer " + f.token(t, authz.ScopeAnalyticsRead)}
	rec := f.do("GET", path, "", bearer, "")
	if rec.Code != 200 {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec); got["privacy"] != "anonymize_after" || got["anonymize_days"] != 7.0 ||
		got["raw_retention_days"] != 30.0 || got["bots"] != "store" {
		t.Fatalf("defaults: %s", rec.Body)
	}

	const valid = `{"privacy":"anonymous","anonymize_days":7,"raw_retention_days":90,"bots":"drop"}`
	if rec := f.do("PUT", path, valid, bearer, ""); rec.Code != 403 {
		t.Fatalf("put with analytics:read: %d %s", rec.Code, rec.Body)
	}

	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	rec = f.do("PUT", path, `{"privacy":"anonymous","anonymize_days":7,"raw_retention_days":0,"bots":"drop"}`, csrf, cookie)
	if rec.Code != 422 || decode(t, rec)["code"] != "invalid_input" {
		t.Fatalf("raw_retention_days 0: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("PUT", path, valid, csrf, cookie); rec.Code != 200 {
		t.Fatalf("valid put: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("GET", path, "", bearer, "")
	if got := decode(t, rec); rec.Code != 200 || got["privacy"] != "anonymous" || got["anonymize_days"] != 7.0 ||
		got["raw_retention_days"] != 90.0 || got["bots"] != "drop" {
		t.Fatalf("get after put: %d %s", rec.Code, rec.Body)
	}

	entries, err := f.deps.Audit.List(ctx, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		found = found || e.Action == "analytics_settings.updated"
	}
	if !found {
		t.Fatal("no analytics_settings.updated audit entry")
	}
}
