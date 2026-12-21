package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/crowdsec"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
)

// TestCopyCaptchaSecret: the controller copies the captcha secret of a managed instance to itself (read over the fleet
// transport, stored sealed) and its own secret to the instance (sent only in the instance's settings PUT); no answer
// and no audit entry carries a secret, a dry run writes nothing, a source without a secret is 409 and a caller without
// settings:write is refused.
func TestCopyCaptchaSecret(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := newFixture(t)
	const remoteSecret, localSecret = "remote-captcha-secret-1234", "local-captcha-secret-5678"

	var mu sync.Mutex
	var puts []map[string]any
	instAPI := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/settings/crowdsec" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPut {
			var m map[string]any
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &m)
			mu.Lock()
			puts = append(puts, map[string]any{"body": m, "query": r.URL.RawQuery})
			mu.Unlock()
		}
		_, _ = w.Write([]byte(`{"enabled":false,"lapi_url":"","poll_seconds":30,"origins":["CAPI"],"captcha_provider":"none","captcha_site_id":"",` +
			`"captcha_grace_minutes":240,"remove_protected":false,"captcha_secret_set":false}`))
	})
	source := fleet.CaptchaCredentials{Provider: "turnstile", SiteID: "0xREMOTESITE", Secret: remoteSecret}
	instID, _ := startInstanceWith(ctx, t, f, instAPI, func(o *fleet.MemberOptions) {
		o.CaptchaSecret = func(context.Context) (fleet.CaptchaCredentials, error) { return source, nil }
	})
	cookie := f.sessionCookie(t)
	noSecret := func(rec interface{ String() string }) {
		t.Helper()
		if s := rec.String(); strings.Contains(s, remoteSecret) || strings.Contains(s, localSecret) {
			t.Fatalf("a secret in the answer: %s", s)
		}
	}

	// instance → this controller: dry run writes nothing
	body := `{"from":"` + instID + `","to":["local"]}`
	rec := f.do("POST", "/api/v1/fleet/captcha-secret/copy?dry_run=true", body, csrfHdr, cookie)
	noSecret(rec.Body)
	if m := decode(t, rec); rec.Code != 200 || m["dry_run"] != true || m["results"].([]any)[0].(map[string]any)["ok"] != true {
		t.Fatalf("dry run: %d %s", rec.Code, rec.Body)
	}
	if _, _, s, _ := f.deps.CrowdSec.CaptchaCredentials(ctx); s != "" {
		t.Fatal("the dry run stored the secret")
	}
	rec = f.do("POST", "/api/v1/fleet/captcha-secret/copy", body, csrfHdr, cookie)
	noSecret(rec.Body)
	if m := decode(t, rec); rec.Code != 200 || m["provider"] != "turnstile" || m["site_id"] != "0xREMOTESITE" ||
		m["results"].([]any)[0].(map[string]any)["ok"] != true {
		t.Fatalf("copy to local: %d %s", rec.Code, rec.Body)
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

	// this controller → instance: the secret goes only into the instance's PUT
	set, _, err := f.deps.CrowdSec.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	set.CaptchaSiteID = "0xLOCALSITE"
	ls := localSecret
	if _, _, _, err := f.deps.CrowdSec.Save(ctx, set, crowdsec.Secrets{CaptchaSecret: &ls}, false, false); err != nil {
		t.Fatal(err)
	}
	rec = f.do("POST", "/api/v1/fleet/captcha-secret/copy", `{"from":"local","to":["`+instID+`"]}`, csrfHdr, cookie)
	noSecret(rec.Body)
	if m := decode(t, rec); rec.Code != 200 || m["results"].([]any)[0].(map[string]any)["ok"] != true {
		t.Fatalf("copy to the instance: %d %s", rec.Code, rec.Body)
	}
	mu.Lock()
	last := puts[len(puts)-1]
	mu.Unlock()
	b := last["body"].(map[string]any)
	if b["captcha_secret"] != localSecret || b["captcha_provider"] != "turnstile" || b["captcha_site_id"] != "0xLOCALSITE" || b["poll_seconds"] != float64(30) ||
		b["remove_protected"] != false || last["query"] != "" {
		t.Fatalf("instance PUT: %v", last)
	}
	if _, ok := b["key"]; ok {
		t.Fatalf("the PUT changes the bouncer key: %v", b)
	}

	// no audit entry carries a secret
	rec = f.do("GET", "/api/v1/audit?limit=100", "", nil, cookie)
	noSecret(rec.Body)
	if !strings.Contains(rec.Body.String(), "fleet.captcha_secret_copied") || !strings.Contains(rec.Body.String(), "captcha_secret_changed") {
		t.Fatalf("audit: %s", rec.Body)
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
	tok := f.token(t, authz.ScopeLogsRead)
	rec = f.do("POST", "/api/v1/fleet/captcha-secret/copy", `{"from":"local","to":["`+instID+`"]}`, map[string]string{"Authorization": "Bearer " + tok}, "")
	if rec.Code != 403 {
		t.Fatalf("without settings:write: %d %s", rec.Code, rec.Body)
	}
	noSecret(rec.Body)
}
