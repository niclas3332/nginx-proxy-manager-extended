package api

import (
	"archive/zip"
	"bytes"
	"context"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// filesZip is a zip of the given files (name → content).
func filesZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestSecurityEndpoints(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cookie := f.sessionCookie(t)
	csrf := map[string]string{"X-NPME-Request": "1"}
	lock := `{"name":"shop","lockfileVersion":3,"requires":true,"packages":{"":{"name":"shop"},"node_modules/lodash":{"version":"4.17.15"}}}`
	ids := map[string]string{}
	for name, files := range map[string]map[string]string{
		"shop": {"index.html": "<h1>shop</h1>", ".npme/package-lock.json": lock},
		"blog": {"index.html": "<h1>blog</h1>"},
	} {
		rec := f.do("POST", "/api/v1/sites", `{"name":"`+name+`"}`, csrf, cookie)
		if rec.Code != 201 {
			t.Fatalf("create %s: %d %s", name, rec.Code, rec.Body)
		}
		ids[name] = decode(t, rec)["site"].(map[string]any)["id"].(string)
		if rec := sendRaw(f.handler, "POST", "/api/v1/sites/"+name+"/versions", filesZip(t, files), csrf, cookie); rec.Code != 201 {
			t.Fatalf("upload %s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if err := f.deps.Security.ScanOnce(ctx); err != nil {
		t.Fatal(err)
	}

	// Session: both targets, the lodash finding of shop.
	rec := f.do("GET", "/api/v1/security", "", nil, cookie)
	targets, _ := decode(t, rec)["targets"].([]any)
	if rec.Code != 200 || len(targets) != 2 {
		t.Fatalf("overview: %d %s", rec.Code, rec.Body)
	}
	for _, x := range targets {
		tg := x.(map[string]any)
		if tg["name"] == "shop" && tg["counts"].(map[string]any)["high"] != 1.0 {
			t.Fatalf("shop counts: %s", rec.Body)
		}
	}

	// A token with sites:read on blog only sees nothing of shop.
	plain, _, err := f.deps.Tokens.Create(ctx, authz.SessionPrincipal(f.userID, "admin"), "blog",
		[]authz.Grant{{Scope: authz.ScopeSitesRead, Kind: authz.KindSite, ID: ids["blog"]}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	blog := map[string]string{"Authorization": "Bearer " + plain}
	rec = f.do("GET", "/api/v1/security", "", blog, "")
	m := decode(t, rec)
	targets, _ = m["targets"].([]any)
	if rec.Code != 200 || len(targets) != 1 || targets[0].(map[string]any)["name"] != "blog" || m["counts"].(map[string]any)["high"] != 0.0 {
		t.Fatalf("blog token overview: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("GET", "/api/v1/security/findings", "", blog, "")
	if findings, _ := decode(t, rec)["findings"].([]any); rec.Code != 200 || len(findings) != 0 {
		t.Fatalf("blog token findings: %d %s", rec.Code, rec.Body)
	}

	// Session: the shop finding with its fix and OSV link.
	rec = f.do("GET", "/api/v1/security/findings?target=site:shop&min_severity=high", "", nil, cookie)
	findings, _ := decode(t, rec)["findings"].([]any)
	if rec.Code != 200 || len(findings) != 1 || findings[0].(map[string]any)["fixed_version"] != "4.17.21" {
		t.Fatalf("shop findings: %d %s", rec.Code, rec.Body)
	}
	findingID := findings[0].(map[string]any)["id"].(string)
	rec = f.do("GET", "/api/v1/security/findings/"+findingID, "", nil, cookie)
	if rec.Code != 200 || decode(t, rec)["osv_url"] != "https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm" {
		t.Fatalf("finding: %d %s", rec.Code, rec.Body)
	}
	wantProblem(t, "blog token shop finding", f.do("GET", "/api/v1/security/findings/"+findingID, "", blog, ""), 404, "finding_not_found")
	wantProblem(t, "blog token shop packages", f.do("GET", "/api/v1/security/targets/site/shop/packages", "", blog, ""), 404, "site_not_found")

	// Scan now: a dry run writes no audit entry; sites:read is not enough.
	rec = f.do("POST", "/api/v1/security/scan?dry_run=true", `{"targets":["site:shop"]}`, csrf, cookie)
	if rec.Code != 202 || decode(t, rec)["dry_run"] != true {
		t.Fatalf("dry run scan: %d %s", rec.Code, rec.Body)
	}
	entries, err := f.deps.Audit.List(ctx, 200, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Action == "security.scan_requested" {
			t.Fatal("a dry run scan was audited")
		}
	}
	reader := map[string]string{"Authorization": "Bearer " + f.token(t, authz.ScopeSitesRead)}
	wantProblem(t, "sites:read scan", f.do("POST", "/api/v1/security/scan", `{}`, reader, ""), 403, "missing_scope")

	// Settings: an unknown severity is refused; scanning off refuses scan-now.
	if rec := f.do("PUT", "/api/v1/settings/security", `{"event_min_severity":"urgent"}`, csrf, cookie); rec.Code != 422 {
		t.Fatalf("invalid settings: %d %s", rec.Code, rec.Body)
	}
	writer := map[string]string{"Authorization": "Bearer " + f.token(t, authz.ScopeSettingsWrite)}
	rec = f.do("PUT", "/api/v1/settings/security", `{"enabled":false,"event_min_severity":"high","event_dev":false,"exclude_packages":[]}`, writer, "")
	if rec.Code != 200 {
		t.Fatalf("settings off: %d %s", rec.Code, rec.Body)
	}
	wantProblem(t, "scan while off", f.do("POST", "/api/v1/security/scan", `{"targets":["site:shop"]}`, csrf, cookie), 409, "security_scan_disabled")
}
