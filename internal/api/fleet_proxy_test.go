package api

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const proxyHosts = "/api/v1/fleet/instances/i1/api/v1/hosts"

func TestFleetProxyCSRF(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	for _, m := range []string{"POST", "PATCH", "DELETE", "OPTIONS"} {
		if rec := f.do(m, proxyHosts, `{}`, nil, cookie); rec.Code != 403 || decode(t, rec)["code"] != "csrf_header_missing" {
			t.Fatalf("cookie %s without header: %d %s", m, rec.Code, rec.Body)
		}
	}
	if rec := f.do("GET", proxyHosts, "", nil, ""); rec.Code != 401 || decode(t, rec)["code"] != "unauthenticated" {
		t.Fatalf("without credentials: %d %s", rec.Code, rec.Body)
	}
	for _, p := range []string{"/api/v1/fleet/instances/i1/api/v1/fleet", "/api/v1/fleet/instances/i1/api/v1/fleet/settings"} {
		if rec := f.do("PUT", p, `{}`, csrfHdr, cookie); rec.Code != 403 || decode(t, rec)["code"] != "fleet_chain_refused" {
			t.Fatalf("%s: %d %s", p, rec.Code, rec.Body)
		}
	}
	// a token limited to resources gets no rights on other instances
	limited := appToken(t, f, "a1", authz.ScopeAppsRead)
	if rec := f.do("GET", proxyHosts, "", limited, ""); rec.Code != 403 || decode(t, rec)["code"] != "missing_scope" {
		t.Fatalf("resource-limited token: %d %s", rec.Code, rec.Body)
	}
	// the fixture's instance is not a controller
	if rec := f.do("GET", proxyHosts, "", nil, cookie); rec.Code != 409 || decode(t, rec)["code"] != "fleet_wrong_role" {
		t.Fatalf("role off: %d %s", rec.Code, rec.Body)
	}
}

// Path tricks must not reach the fleet settings of an instance: case, escaped slash and escaped letters.
func TestFleetProxyPathTricks(t *testing.T) {
	f := newFixture(t)
	cookie := f.sessionCookie(t)
	for _, rest := range []string{"FLEET", "Fleet/settings", "fleet%2Fsettings", "fl%65et", "fl%65et/settings", "./fleet", "x/../fleet"} {
		p := "/api/v1/fleet/instances/i1/api/v1/" + rest
		rec := f.do("PUT", p, `{}`, csrfHdr, cookie)
		if rec.Code == 403 && decode(t, rec)["code"] == "fleet_chain_refused" {
			continue
		}
		if rec.Code < 400 {
			t.Fatalf("%s reached the instance: %d %s", rest, rec.Code, rec.Body)
		}
		t.Logf("%s: refused otherwise with %d", rest, rec.Code)
	}
}

func TestFleetProxyRefusesFleetPrincipal(t *testing.T) {
	f := newFixture(t)
	p := authz.Principal{Kind: authz.PrincipalFleet, UserID: "u1", TokenID: "t1", Label: "ctl (alice)",
		Grants: []authz.Grant{{Scope: authz.ScopeHostsRead, Kind: authz.KindAll, ID: "*"}}}
	req := httptest.NewRequest("GET", proxyHosts, nil)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req.WithContext(WithInProcessPrincipal(req.Context(), p)))
	if rec.Code != http.StatusForbidden || decode(t, rec)["code"] != "session_required" {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
}

// TestFleetProxyForwards runs the proxy against a real controller and managed instance: a token's request passes
// with the answer unchanged except Set-Cookie, and an event stream ends once the token is revoked.
func TestFleetProxyForwards(t *testing.T) {
	old := liveHeartbeat
	liveHeartbeat = 100 * time.Millisecond
	t.Cleanup(func() { liveHeartbeat = old })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	f := newFixture(t)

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
	stub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: 1\n\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "/api/v1/evil":
			for k, v := range map[string]string{"Content-Type": "text/html", "Set-Cookie": "x=1", "Content-Security-Policy": "*",
				"X-Accel-Redirect": "/internal", "Location": "https://other.example/", "Access-Control-Allow-Origin": "*",
				"X-Content-Type-Options": "x", "Cache-Control": "public", "Content-Disposition": "inline",
				"Strict-Transport-Security": "max-age=1", "X-NPME-Fleet-Actor": "x", "ETag": `"e"`, "X-NPME-Fleet-Forwarded": "0"} {
				w.Header().Set(k, v)
			}
			w.WriteHeader(http.StatusFound)
			_, _ = io.WriteString(w, "<script>alert(1)</script>")
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Set-Cookie", "x=1")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"path":"`+r.URL.EscapedPath()+`"}`)
		}
	})
	mrepo, mkey := fleetstore.NewRepo(ms, nil), fixtureKey(t)
	m := fleet.NewMember(fleet.MemberOptions{Repo: mrepo, Identity: mkey, Tokens: authz.NewTokens(ms, time.Now),
		API: stub, WithPrincipal: authz.WithPrincipal, HTTPClient: client})
	srv := httptest.NewTLSServer(fleet.NewSocket(fleet.SocketOptions{Repo: mrepo, Identity: mkey,
		Limiter: auth.NewLoginLimiter(time.Now), Pair: m.Pair, Member: m}).Handler())
	defer srv.Close()
	mctx, mstop := context.WithCancel(ctx)
	mran := make(chan struct{})
	go func() { m.Run(mctx); close(mran) }()
	defer func() { mstop(); <-mran }()

	crepo := fleetstore.NewRepo(f.deps.Store, nil)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	ckey := fixtureKey(t)
	ctrl := fleet.NewController(fleet.ControllerOptions{Repo: crepo, Identity: ckey, HTTPClient: client, TouchEvery: time.Hour})
	cctx, cstop := context.WithCancel(ctx)
	cran := make(chan struct{})
	go func() { ctrl.Run(cctx); close(cran) }()
	defer func() { cstop(); <-cran }()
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

	tok, tk, err := f.deps.Tokens.Create(ctx, authz.SessionPrincipal(f.userID, "admin"), "t",
		[]authz.Grant{{Scope: authz.ScopeHostsWrite, Kind: authz.KindAll, ID: "*"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	bearer := map[string]string{"Authorization": "Bearer " + tok}
	base := "/api/v1/fleet/instances/" + inst.ID + "/api/v1/"
	rec := f.do("POST", base+"hosts/a%2Fb?x=1", `{}`, bearer, "")
	if rec.Code != 201 || rec.Body.String() != `{"path":"/api/v1/hosts/a%2Fb"}` || rec.Header().Get("Content-Type") != "application/json" ||
		rec.Header().Get("Set-Cookie") != "" || rec.Header().Get("X-NPME-Fleet-Forwarded") != "1" {
		t.Fatalf("write: %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	// the proxy's own 401 (no credentials) carries no forwarded marker: the web UI ends the session on it
	if rec := f.do("GET", base+"hosts", "", nil, ""); rec.Code != http.StatusUnauthorized || len(rec.Header().Values("X-NPME-Fleet-Forwarded")) != 0 {
		t.Fatalf("own 401: %d %v", rec.Code, rec.Header())
	}

	// the fleet list operations show the instance next to the local entry
	if body := decode(t, f.do("GET", "/api/v1/fleet/instances", "", bearer, "")); body["role"] != "controller" ||
		len(body["instances"].([]any)) != 1 || body["instances"].([]any)[0].(map[string]any)["ui_url"] != "https://"+srv.Listener.Addr().String()+"/" {
		t.Fatalf("instances: %v", body)
	}
	insts := decode(t, f.do("GET", "/api/v1/fleet/lists/list-hosts", "", bearer, ""))["instances"].([]any)
	if len(insts) != 2 || insts[1].(map[string]any)["error"] != "missing_scope" || insts[1].(map[string]any)["body"] != nil {
		t.Fatalf("list without hosts:read: %v", insts)
	}
	insts = decode(t, f.do("GET", "/api/v1/fleet/live/list-audit?instance="+inst.ID+"&limit=3&cursors=%7B%22"+inst.ID+"%22%3A%22c%22%7D", "", bearer, ""))["instances"].([]any)
	if len(insts) != 1 || insts[0].(map[string]any)["body"].(map[string]any)["path"] != "/api/v1/audit" {
		t.Fatalf("live: %v", insts)
	}

	// a compromised instance cannot serve a page, set cookies or steer nginx on the controller's origin
	rec = f.do("GET", base+"evil", "", bearer, "")
	got := rec.Header()
	if rec.Code != http.StatusFound || got.Get("Content-Type") != "application/octet-stream" || got.Get("Content-Disposition") != "attachment" ||
		got.Get("Content-Security-Policy") != "default-src 'none'; sandbox" || got.Get("X-Content-Type-Options") != "nosniff" ||
		got.Get("Cache-Control") != "no-store" || got.Get("ETag") != `"e"` ||
		strings.Join(got.Values("X-NPME-Fleet-Forwarded"), ",") != "1" {
		t.Fatalf("evil answer: %d %v", rec.Code, got)
	}
	for _, k := range []string{"Set-Cookie", "X-Accel-Redirect", "Location", "Access-Control-Allow-Origin", "Strict-Transport-Security", "X-Npme-Fleet-Actor"} {
		if v := got.Values(k); len(v) > 0 {
			t.Errorf("instance header %s reached the browser: %v", k, v)
		}
	}

	// an event stream ends at the next check after the token is revoked
	srvAPI := httptest.NewServer(f.handler)
	defer srvAPI.Close()
	req, _ := http.NewRequestWithContext(ctx, "GET", srvAPI.URL+base+"stream", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil || line != "data: 1\n" || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("stream start %q %v", line, err)
	}
	if err := f.deps.Tokens.Revoke(ctx, tk.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, resp.Body); done <- err }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stream still open after the token was revoked")
	}
}

func fixtureKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestCopyAnswerHeadersDownload: a backup download keeps its attachment file name, inline never passes, and no
// proxied answer is buffered by the controller's nginx.
func TestCopyAnswerHeadersDownload(t *testing.T) {
	for _, tc := range []struct{ cd, want string }{
		{`attachment; filename="npme-20261220T010101Z-manual.npmebak"`, `attachment; filename="npme-20261220T010101Z-manual.npmebak"`},
		{`inline; filename="x.npmebak"`, "attachment"},
		{"", "attachment"},
	} {
		src := http.Header{"Content-Type": {"application/octet-stream"}}
		if tc.cd != "" {
			src.Set("Content-Disposition", tc.cd)
		}
		dst := http.Header{}
		copyAnswerHeaders(dst, src)
		if dst.Get("Content-Type") != "application/octet-stream" || dst.Get("Content-Disposition") != tc.want || dst.Get("X-Accel-Buffering") != "no" {
			t.Fatalf("cd %q: %v", tc.cd, dst)
		}
	}
	dst := http.Header{}
	copyAnswerHeaders(dst, http.Header{"Content-Type": {"application/json"}})
	if dst.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("json: %v", dst)
	}
}
