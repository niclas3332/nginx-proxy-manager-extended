package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// TestDeployToInstance covers POST /api/deploy?instance= on the deploy socket: role, empty instance, rights,
// unknown instance, and the forward to a real managed instance (by ID and by name) with the instance's answer.
func TestDeployToInstance(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f := newFixture(t)
	token := func(grants ...authz.Grant) map[string]string {
		t.Helper()
		plain, _, err := f.deps.Tokens.Create(ctx, authz.SessionPrincipal(f.userID, "admin"), "ci", grants, nil)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]string{"Authorization": "Bearer " + plain}
	}
	all := func(s authz.Scope) authz.Grant { return authz.Grant{Scope: s, Kind: authz.KindAll, ID: "*"} }
	siteDeploy := token(all(authz.ScopeSitesDeploy))
	appDeploy := token(all(authz.ScopeAppsDeploy))
	oneSite := token(authz.Grant{Scope: authz.ScopeSitesDeploy, Kind: authz.KindSite, ID: "s1"})
	archive := siteTarGz(t, "<h1>remote</h1>")
	sum := sha256.Sum256(archive)

	send := func(h http.Handler, query string, hdr map[string]string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, "POST", "/api/deploy?"+query, bytes.NewReader(body))
		req.RemoteAddr = "192.0.2.5:0"
		req.Header.Set("Content-Type", "application/octet-stream")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// the fixture is no controller
	h := DeployHandler(f.deps, auth.NewLoginLimiter(f.deps.Now))
	wantProblem(t, "role off", send(h, "instance=x&site=blog", siteDeploy, archive), 409, "fleet_wrong_role")
	wantProblem(t, "empty instance", send(h, "instance=&site=blog", siteDeploy, archive), 422, "invalid_input")

	type seen struct {
		path, query, sha string
		scopes           []authz.Scope
	}
	var mu sync.Mutex
	var got []seen
	answer := `{"version":{"number":7,"source":"push"},"activated":true,"dry_run":false,"urls":[]}`
	ctype := "application/json"
	stub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hs := sha256.New()
		_, _ = io.Copy(hs, r.Body)
		p, _ := authz.FromContext(r.Context())
		var scopes []authz.Scope
		for _, g := range p.Grants {
			scopes = append(scopes, g.Scope)
		}
		mu.Lock()
		got = append(got, seen{r.URL.Path, r.URL.RawQuery, hex.EncodeToString(hs.Sum(nil)), scopes})
		ct := ctype
		mu.Unlock()
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Set-Cookie", "x=1")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, answer)
	})
	last := func() seen { mu.Lock(); defer mu.Unlock(); return got[len(got)-1] }
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(got) }
	instID := startProxiedInstance(ctx, t, f, stub)
	name := f.deps.Fleet.Instances()[0].Name
	h = DeployHandler(f.deps, auth.NewLoginLimiter(f.deps.Now))

	// rights: a resource-limited token and a token without the scope of the target kind reach nothing
	wantProblem(t, "one site", send(h, "instance="+instID+"&site=s1", oneSite, archive), 403, "missing_scope")
	wantProblem(t, "app token for a site", send(h, "instance="+instID+"&site=blog", appDeploy, archive), 403, "missing_scope")
	wantProblem(t, "unknown instance", send(h, "instance=nope&site=blog", siteDeploy, archive), 404, "not_found")
	if count() != 0 {
		t.Fatalf("refused deploys reached the instance: %d", count())
	}

	for _, ref := range []string{instID, name} {
		rec := send(h, "instance="+ref+"&site=blog&label=abc&activate=false", siteDeploy, archive)
		if rec.Code != 201 || strings.TrimSpace(rec.Body.String()) != answer || rec.Header().Get(fleetForwardedHeader) != "1" ||
			rec.Header().Get("Set-Cookie") != "" || rec.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("deploy via %s: %d %v %s", ref, rec.Code, rec.Header(), rec.Body)
		}
		s := last()
		if s.path != "/api/v1/sites/blog/versions" || s.query != "activate=false&dry_run=false&label=abc&source=push" ||
			s.sha != hex.EncodeToString(sum[:]) {
			t.Fatalf("instance saw %+v", s)
		}
		if !slices.Equal(s.scopes, []authz.Scope{authz.ScopeSitesDeploy}) {
			t.Fatalf("instance principal scopes %v", s.scopes)
		}
	}

	rec := send(h, "instance="+name+"&app=shop&wait=true", appDeploy, archive)
	if rec.Code != 201 || last().path != "/api/v1/apps/shop/versions" || last().query != "activate=true&dry_run=false&source=push&wait=true" {
		t.Fatalf("app deploy: %d %s %+v", rec.Code, rec.Body, last())
	}

	// only JSON answers pass
	mu.Lock()
	ctype = "text/html"
	mu.Unlock()
	wantProblem(t, "html answer", send(h, "instance="+name+"&site=blog", siteDeploy, archive), 502, "fleet_unreachable")
}

// TestUploadSourcePush: the REST upload stores source push when asked, so a deploy through a controller is shown
// like a direct deploy on the instance.
func TestUploadSourcePush(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	if rec := f.do("POST", "/api/v1/sites", `{"name":"blog"}`, csrfHdr, cookie); rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	archive := string(siteTarGz(t, "<h1>x</h1>"))
	for q, want := range map[string]string{"": "upload", "?source=push": "push"} {
		rec := f.do("POST", "/api/v1/sites/blog/versions"+q, archive, csrfHdr, cookie)
		if rec.Code != 201 || decode(t, rec)["version"].(map[string]any)["source"] != want {
			t.Fatalf("source %q: %d %s", q, rec.Code, rec.Body)
		}
	}
	wantProblem(t, "bad source", f.do("POST", "/api/v1/sites/blog/versions?source=release", archive, csrfHdr, cookie), 422, "validation_failed")
}
