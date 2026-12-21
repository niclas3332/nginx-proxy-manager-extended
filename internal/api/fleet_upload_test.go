package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

func TestIsUploadPathProxied(t *testing.T) {
	const pre = "/api/v1/fleet/instances/0190ab12-0000-7000-8000-00000000000a"
	for p, want := range map[string]bool{
		pre + "/api/v1/sites/blog/versions":                 true,
		pre + "/api/v1/apps/a1/versions":                    true,
		pre + "/api/v1/site-uploads":                        true,
		pre + "/api/v1/app-uploads":                         true,
		pre + "/api/v1/backups/upload":                      true,
		pre + "/api/v1/config/import":                       true,
		pre + "/api/v1/import/npm/upload":                   true,
		pre + "/api/v1/setup/restore":                       false, // never through a controller
		pre + "/api/v1/hosts":                               false,
		pre + "/api/v1/sites/blog":                          false,
		pre + "/api/v1/sites/a/b/versions":                  false,
		pre + "/api/v1/sites/../versions":                   false,
		pre + "/api/v1/fleet%2F../sites/blog/versions":      false,
		"/api/v1/fleet/instances/a%2Fb/api/v1/site-uploads": false,
		"/api/v1/fleet%2Finstances/x/api/v1/site-uploads":   false,
		pre + "/api/v1/sites%2Fblog%2Fversions":             false,
		pre + "/x/api/v1/site-uploads":                      false,
		"/api/v1/fleet/instances/api/v1/site-uploads":       false,
		"/api/v1/fleet/instances/x/y/api/v1/backups/upload": false,
		"/api/v1/sites/blog/versions":                       true, // local paths unchanged
		"/api/v1/setup/restore":                             true,
	} {
		if got := IsUploadPath(http.MethodPost, p); got != want {
			t.Errorf("IsUploadPath(POST, %s) = %v, want %v", p, got, want)
		}
	}
	if IsUploadPath(http.MethodPut, pre+"/api/v1/site-uploads") {
		t.Error("PUT counts as upload")
	}
	if n, dl, ok := UploadLimitOf(pre + "/api/v1/backups/upload"); !ok || n != 8<<30 || dl != time.Hour {
		t.Errorf("backup limit %d %v %v", n, dl, ok)
	}
	if n, dl, ok := UploadLimitOf("/api/v1/sites/blog/versions"); !ok || n != 256<<20 || dl != 10*time.Minute {
		t.Errorf("site limit %d %v %v", n, dl, ok)
	}
}

// TestFleetProxyUploadStreams sends uploads through the proxy to a real managed instance: a 5 MiB archive arrives
// byte-identical (also without Content-Length), a non-upload body over 1 MiB is refused with 413 like locally.
func TestFleetProxyUploadStreams(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f := newFixture(t)
	stub := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		n, err := io.Copy(h, r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"path":"`+r.URL.Path+`","n":`+strconv.FormatInt(n, 10)+`,"sha":"`+hex.EncodeToString(h.Sum(nil))+`"}`)
	})
	instID := startProxiedInstance(ctx, t, f, stub)
	tok, _, err := f.deps.Tokens.Create(ctx, authz.SessionPrincipal(f.userID, "admin"), "t", []authz.Grant{
		{Scope: authz.ScopeSitesDeploy, Kind: authz.KindAll, ID: "*"}, {Scope: authz.ScopeHostsWrite, Kind: authz.KindAll, ID: "*"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(f.handler)
	defer srv.Close()
	base := srv.URL + "/api/v1/fleet/instances/" + instID + "/api/v1/"
	send := func(p string, body io.Reader, size int64) (*http.Response, map[string]any) {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, "POST", base+p, body)
		req.ContentLength = size
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out := map[string]any{}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp, out
	}

	archive := make([]byte, 5<<20)
	_, _ = rand.Read(archive)
	sum := sha256.Sum256(archive)
	for _, size := range []int64{int64(len(archive)), -1} {
		// -1: chunked, the reader hides its length
		resp, out := send("sites/blog/versions", io.MultiReader(bytes.NewReader(archive)), size)
		if resp.StatusCode != http.StatusCreated || out["path"] != "/api/v1/sites/blog/versions" ||
			out["n"] != float64(len(archive)) || out["sha"] != hex.EncodeToString(sum[:]) {
			t.Fatalf("upload (size %d): %d %v", size, resp.StatusCode, out)
		}
	}

	big := bytes.Repeat([]byte("x"), 2<<20)
	for _, size := range []int64{int64(len(big)), -1} {
		resp, out := send("hosts", io.MultiReader(bytes.NewReader(big)), size)
		if resp.StatusCode != http.StatusRequestEntityTooLarge || out["code"] != "body_too_large" ||
			out["detail"] != "The request body is larger than 1 MiB." || resp.Header.Get(fleetForwardedHeader) != "" {
			t.Fatalf("2 MiB non-upload (size %d): %d %v", size, resp.StatusCode, out)
		}
	}
	// an upload over its limit with a declared length is refused before anything is sent
	resp, out := send("config/import", bytes.NewReader(make([]byte, 6<<20)), 6<<20)
	if resp.StatusCode != http.StatusRequestEntityTooLarge || out["detail"] != "The YAML document is larger than 4 MiB." {
		t.Fatalf("config import over the limit: %d %v", resp.StatusCode, out)
	}
}

// startProxiedInstance pairs a managed instance serving api with f's store as controller, sets f.deps.Fleet and
// rebuilds f.handler; it returns the instance ID. Everything stops at the end of the test.
func startProxiedInstance(ctx context.Context, t *testing.T, f *fixture, api http.Handler) string {
	t.Helper()
	id, _ := startStoppableInstance(ctx, t, f, api)
	return id
}

// startStoppableInstance is startProxiedInstance that also returns stop: it stops the managed instance (its fleet
// connections close) and its fleet socket (the controller's reconnects are refused), as when the instance goes away.
func startStoppableInstance(ctx context.Context, t *testing.T, f *fixture, api http.Handler) (string, func()) {
	t.Helper()
	return startInstanceWith(ctx, t, f, api, nil)
}

// startInstanceWith is startStoppableInstance with a change of the managed instance's options (nil = none).
func startInstanceWith(ctx context.Context, t *testing.T, f *fixture, api http.Handler, opt func(*fleet.MemberOptions)) (string, func()) {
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
	mo := fleet.MemberOptions{Repo: mrepo, Identity: mkey, Tokens: authz.NewTokens(ms, time.Now),
		API: api, WithPrincipal: authz.WithPrincipal, HTTPClient: client}
	if opt != nil {
		opt(&mo)
	}
	m := fleet.NewMember(mo)
	srv := httptest.NewTLSServer(fleet.NewSocket(fleet.SocketOptions{Repo: mrepo, Identity: mkey,
		Limiter: auth.NewLoginLimiter(time.Now), Pair: m.Pair, Member: m}).Handler())
	t.Cleanup(srv.Close)
	mctx, mstop := context.WithCancel(ctx)
	mran := make(chan struct{})
	go func() { m.Run(mctx); close(mran) }()
	t.Cleanup(func() { mstop(); <-mran })
	stop := func() { mstop(); <-mran; srv.Close() }

	crepo := fleetstore.NewRepo(f.deps.Store, nil)
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	ckey := fixtureKey(t)
	ctrl := fleet.NewController(fleet.ControllerOptions{Repo: crepo, Identity: ckey, HTTPClient: client, TouchEvery: time.Hour})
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
	return inst.ID, stop
}
