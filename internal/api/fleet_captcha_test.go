package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/crowdsec"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// TestCopyCaptchaSecret: the controller copies the captcha secret of a managed instance to itself (read over the fleet
// transport, stored sealed, recorded on the instance as fleet.captcha_secret_read) and its own secret to the instance
// (sent only in the instance's update-crowdsec-captcha PATCH); a dry run never reads or sends the secret; no answer and
// no audit entry carries a secret; a source without a secret is 409; a target other than local needs
// config:export-secrets; a caller without settings:write is refused.
func TestCopyCaptchaSecret(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newFixture(t)
	const remoteSecret, localSecret = "remote-captcha-secret-1234", "local-captcha-secret-5678"

	var mu sync.Mutex
	var patches []map[string]any
	instAPI := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/settings/crowdsec":
			// the public state of the source (dry runs read only this)
			_, _ = w.Write([]byte(`{"enabled":false,"captcha_provider":"turnstile","captcha_site_id":"0xREMOTESITE","captcha_secret_set":true}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/settings/crowdsec/captcha":
			var m map[string]any
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &m)
			mu.Lock()
			patches = append(patches, map[string]any{"body": m, "query": r.URL.RawQuery})
			mu.Unlock()
			_, _ = w.Write([]byte(`{"enabled":false,"dry_run":false}`))
		default:
			http.NotFound(w, r)
		}
	})
	ms, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), "member-audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ms.Close() })
	memberAudit := audit.NewLogger(ms, time.Now)
	var reads atomic.Int32
	source := fleet.CaptchaCredentials{Provider: "turnstile", SiteID: "0xREMOTESITE", Secret: remoteSecret}
	instID, _ := startInstanceWith(ctx, t, f, instAPI, func(o *fleet.MemberOptions) {
		o.Audit = memberAudit
		o.CaptchaSecret = func(context.Context) (fleet.CaptchaCredentials, error) { reads.Add(1); return source, nil }
	})
	cookie := f.sessionCookie(t)
	noSecret := func(rec interface{ String() string }) {
		t.Helper()
		if s := rec.String(); strings.Contains(s, remoteSecret) || strings.Contains(s, localSecret) {
			t.Fatalf("a secret in the answer: %s", s)
		}
	}
	ok0 := func(m map[string]any) bool { return m["results"].([]any)[0].(map[string]any)["ok"] == true }

	// instance → this controller: the dry run does not read the secret and writes nothing
	body := `{"from":"` + instID + `","to":["local"]}`
	rec := f.do("POST", "/api/v1/fleet/captcha-secret/copy?dry_run=true", body, csrfHdr, cookie)
	noSecret(rec.Body)
	if m := decode(t, rec); rec.Code != 200 || m["dry_run"] != true || m["provider"] != "turnstile" || !ok0(m) {
		t.Fatalf("dry run: %d %s", rec.Code, rec.Body)
	}
	if reads.Load() != 0 {
		t.Fatal("the dry run read the source's secret")
	}
	if _, _, s, _ := f.deps.CrowdSec.CaptchaCredentials(ctx); s != "" {
		t.Fatal("the dry run stored a secret")
	}
	rec = f.do("POST", "/api/v1/fleet/captcha-secret/copy", body, csrfHdr, cookie)
	noSecret(rec.Body)
	if m := decode(t, rec); rec.Code != 200 || m["provider"] != "turnstile" || m["site_id"] != "0xREMOTESITE" || !ok0(m) {
		t.Fatalf("copy to local: %d %s", rec.Code, rec.Body)
	}
	if reads.Load() != 1 {
		t.Fatalf("source reads = %d, want 1", reads.Load())
	}
	if p, site, s, _ := f.deps.CrowdSec.CaptchaCredentials(ctx); p != "turnstile" || site != "0xREMOTESITE" || s != remoteSecret {
		t.Fatalf("stored %q %q (secret matches: %v)", p, site, s == remoteSecret)
	}
	sealed, _, err := f.deps.Store.KVGet(ctx, "crowdsec.captcha_secret")
	if err != nil || sealed == "" || strings.Contains(sealed, remoteSecret) {
		t.Fatalf("the secret is not stored sealed (%v)", err)
	}
	rec = f.do("GET", "/api/v1/settings/crowdsec", "", nil, cookie)
	if m := decode(t, rec); m["captcha_secret_set"] != true || m["captcha_site_id"] != "0xREMOTESITE" {
		t.Fatalf("settings: %s", rec.Body)
	}
	noSecret(rec.Body)
	// the source recorded the read: actor the controller with the acting user, no secret
	entries, err := memberAudit.List(ctx, 50, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), remoteSecret) {
			t.Fatalf("a secret in the instance's audit log: %s", raw)
		}
		if e.Action == "fleet.captcha_secret_read" {
			found = e.ActorKind == string(authz.PrincipalFleet) && strings.Contains(e.ActorLabel, "(admin)") && e.Details["provider"] == "turnstile"
		}
	}
	if !found {
		t.Fatalf("no fleet.captcha_secret_read with the controller user: %+v", entries)
	}

	// this controller → instance: the dry run sends a placeholder, the real copy the secret, both only the three fields
	set, _, err := f.deps.CrowdSec.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	set.CaptchaSiteID = "0xLOCALSITE"
	ls := localSecret
	if _, _, _, err := f.deps.CrowdSec.Save(ctx, set, crowdsec.Secrets{CaptchaSecret: &ls}, false, false); err != nil {
		t.Fatal(err)
	}
	toInst := `{"from":"local","to":["` + instID + `"]}`
	rec = f.do("POST", "/api/v1/fleet/captcha-secret/copy?dry_run=true", toInst, csrfHdr, cookie)
	noSecret(rec.Body)
	if m := decode(t, rec); rec.Code != 200 || !ok0(m) {
		t.Fatalf("dry run to the instance: %d %s", rec.Code, rec.Body)
	}
	mu.Lock()
	last := patches[len(patches)-1]
	mu.Unlock()
	if b := last["body"].(map[string]any); b["secret"] != dryRunSecret || last["query"] != "dry_run=true" {
		t.Fatalf("dry run PATCH: %v", last)
	}
	rec = f.do("POST", "/api/v1/fleet/captcha-secret/copy", toInst, csrfHdr, cookie)
	noSecret(rec.Body)
	if m := decode(t, rec); rec.Code != 200 || !ok0(m) {
		t.Fatalf("copy to the instance: %d %s", rec.Code, rec.Body)
	}
	mu.Lock()
	last = patches[len(patches)-1]
	mu.Unlock()
	b := last["body"].(map[string]any)
	if b["secret"] != localSecret || b["provider"] != "turnstile" || b["site_id"] != "0xLOCALSITE" || len(b) != 3 || last["query"] != "" {
		t.Fatalf("instance PATCH: %v", last)
	}

	// no audit entry of the controller carries a secret
	rec = f.do("GET", "/api/v1/audit?limit=100", "", nil, cookie)
	noSecret(rec.Body)
	if !strings.Contains(rec.Body.String(), "fleet.captcha_secret_copied") || !strings.Contains(rec.Body.String(), "captcha_secret_changed") {
		t.Fatalf("audit: %s", rec.Body)
	}

	// settings:write without config:export-secrets: only to this controller
	tok := f.token(t, authz.ScopeSettingsWrite)
	bearer := map[string]string{"Authorization": "Bearer " + tok}
	if rec := f.do("POST", "/api/v1/fleet/captcha-secret/copy", toInst, bearer, ""); rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("to an instance without config:export-secrets: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("POST", "/api/v1/fleet/captcha-secret/copy", body, bearer, ""); rec.Code != 200 {
		t.Fatalf("to local with settings:write: %d %s", rec.Code, rec.Body)
	}

	// a source without a secret, an unknown target, a target equal to the source
	source = fleet.CaptchaCredentials{Provider: "turnstile", SiteID: "0xREMOTESITE"}
	if rec := f.do("POST", "/api/v1/fleet/captcha-secret/copy", body, csrfHdr, cookie); rec.Code != 409 || decode(t, rec)["code"] != "captcha_secret_missing" {
		t.Fatalf("source without secret: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("POST", "/api/v1/fleet/captcha-secret/copy", `{"from":"local","to":["nope"]}`, csrfHdr, cookie); rec.Code != 404 {
		t.Fatalf("unknown target: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("POST", "/api/v1/fleet/captcha-secret/copy", `{"from":"local","to":["local"]}`, csrfHdr, cookie); rec.Code != 422 {
		t.Fatalf("target = source: %d %s", rec.Code, rec.Body)
	}

	// without settings:write
	tok = f.token(t, authz.ScopeLogsRead)
	rec = f.do("POST", "/api/v1/fleet/captcha-secret/copy", toInst, map[string]string{"Authorization": "Bearer " + tok}, "")
	if rec.Code != 403 {
		t.Fatalf("without settings:write: %d %s", rec.Code, rec.Body)
	}
	noSecret(rec.Body)
}

// TestUpdateCrowdSecCaptcha: the PATCH changes only provider, site key and secret and keeps every other setting; an
// absent secret keeps the stored one; a dry run changes nothing; a provider without a secret is 422; the audit entry
// names the secret change only; settings:write is required.
func TestUpdateCrowdSecCaptcha(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	const secret = "captcha-secret-abcdef"
	if _, _, _, err := f.deps.CrowdSec.Save(ctx, crowdsec.Settings{PollSeconds: 42, Origins: []string{"CAPI"}, AccessLogFile: true,
		MachineID: "", RemoveProtected: false, CaptchaGraceMinutes: 60}, crowdsec.Secrets{}, false, false); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/settings/crowdsec/captcha"
	if rec := f.do("PATCH", path, `{"provider":"turnstile","site_id":"0xSITE"}`, csrfHdr, cookie); rec.Code != 422 {
		t.Fatalf("provider without secret: %d %s", rec.Code, rec.Body)
	}
	rec := f.do("PATCH", path+"?dry_run=true", `{"provider":"turnstile","site_id":"0xSITE","secret":"`+secret+`"}`, csrfHdr, cookie)
	if m := decode(t, rec); rec.Code != 200 || m["dry_run"] != true || m["captcha_secret_set"] != true || strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("dry run: %d %s", rec.Code, rec.Body)
	}
	if p, _, s, _ := f.deps.CrowdSec.CaptchaCredentials(ctx); p != "" || s != "" {
		t.Fatal("the dry run saved")
	}
	rec = f.do("PATCH", path, `{"provider":"turnstile","site_id":"0xSITE","secret":"`+secret+`"}`, csrfHdr, cookie)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("patch: %d %s", rec.Code, rec.Body)
	}
	set, _, err := f.deps.CrowdSec.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if set.PollSeconds != 42 || !set.AccessLogFile || set.RemoveProtected || set.CaptchaGraceMinutes != 60 || len(set.Origins) != 1 ||
		set.CaptchaProvider != "turnstile" || set.CaptchaSiteID != "0xSITE" {
		t.Fatalf("settings after the patch: %+v", set)
	}
	// absent secret keeps it; a new site key alone
	if rec := f.do("PATCH", path, `{"provider":"turnstile","site_id":"0xOTHER"}`, csrfHdr, cookie); rec.Code != 200 {
		t.Fatalf("site key only: %d %s", rec.Code, rec.Body)
	}
	if _, site, s, _ := f.deps.CrowdSec.CaptchaCredentials(ctx); site != "0xOTHER" || s != secret {
		t.Fatalf("site %q, secret kept %v", site, s == secret)
	}
	rec = f.do("GET", "/api/v1/audit?limit=20", "", nil, cookie)
	if strings.Contains(rec.Body.String(), secret) || !strings.Contains(rec.Body.String(), "captcha_secret_changed") {
		t.Fatalf("audit: %s", rec.Body)
	}
	tok := f.token(t, authz.ScopeLogsRead)
	if rec := f.do("PATCH", path, `{"provider":"none"}`, map[string]string{"Authorization": "Bearer " + tok}, ""); rec.Code != 403 {
		t.Fatalf("without settings:write: %d %s", rec.Code, rec.Body)
	}
}
