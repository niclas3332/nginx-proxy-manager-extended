package mcpserver

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/time/rate"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/secretbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// TestMCPInstanceArgument runs MCP tools of a real controller against a real managed instance (its REST API with
// sites): a write and a read with instance change and return the instance's data through the fleet proxy, an upload
// URL created with instance deploys to the instance through the controller, a token limited to resources is
// refused, an unknown instance is not_found, and on an instance that is no controller the argument does not exist.
func TestMCPInstanceArgument(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	now := time.Now
	log := slog.New(slog.DiscardHandler)
	openStore := func(name string) *store.Store {
		s, err := store.Open(ctx, config.DriverSQLite, "file:"+filepath.Join(t.TempDir(), name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		if err := fleetstore.Migrate(ctx, s.DB, s.Dialect); err != nil {
			t.Fatal(err)
		}
		return s
	}
	key := func() ssh.Signer {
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
	tmp := httptest.NewTLSServer(http.NotFoundHandler())
	client := tmp.Client()
	tmp.Close()

	// the managed instance: its own REST API with sites
	ms := openStore("member.db")
	box, err := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	msites := sites.New(sites.Options{Store: ms, Box: box, Audit: audit.NewLogger(ms, now), Hosts: noHosts{}, Dir: t.TempDir(), Now: now, Log: log})
	if err := msites.Load(ctx); err != nil {
		t.Fatal(err)
	}
	mtokens := authz.NewTokens(ms, now)
	memberAPI, _ := api.New(api.Deps{Store: ms, Tokens: mtokens, Audit: audit.NewLogger(ms, now), Sites: msites, Now: now, Log: log})
	mrepo, mkey := fleetstore.NewRepo(ms, nil), key()
	m := fleet.NewMember(fleet.MemberOptions{Repo: mrepo, Identity: mkey, Tokens: mtokens, API: memberAPI,
		WithPrincipal: api.WithInProcessPrincipal, HTTPClient: client})
	msrv := httptest.NewTLSServer(fleet.NewSocket(fleet.SocketOptions{Repo: mrepo, Identity: mkey,
		Limiter: auth.NewLoginLimiter(now), Pair: m.Pair, Member: m}).Handler())
	defer msrv.Close()
	mctx, mstop := context.WithCancel(ctx)
	mran := make(chan struct{})
	go func() { m.Run(mctx); close(mran) }()
	defer func() { mstop(); <-mran }()

	// the controller with its REST API and the MCP handler on one server
	cs := openStore("controller.db")
	user, err := auth.NewUsers(cs).Create(ctx, "admin", "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	admin := authz.SessionPrincipal(user.ID, "admin")
	ctokens := authz.NewTokens(cs, now)
	crepo, ckey := fleetstore.NewRepo(cs, nil), key()
	ctrl := fleet.NewController(fleet.ControllerOptions{Repo: crepo, Identity: ckey, HTTPClient: client, TouchEvery: time.Hour})
	csvc := fleet.NewService(fleet.ServiceOptions{Repo: crepo, Identity: ckey, Controller: ctrl})
	ctlAPI, humaAPI := api.New(api.Deps{Store: cs, Tokens: ctokens, Fleet: csvc, Now: now, Log: log})
	tools, err := BuildCatalog(humaAPI)
	if err != nil {
		t.Fatal(err)
	}
	mcpHandler := NewHandler(Options{API: ctlAPI, Tools: tools, Tokens: ctokens, Log: log, Rate: rate.Inf,
		FleetController: func(ctx context.Context) bool {
			r, err := csvc.Role(ctx)
			return err == nil && r == fleet.RoleController
		}})
	var base string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp" {
			mcpHandler.ServeHTTP(w, r.WithContext(api.WithBaseURL(r.Context(), base)))
			return
		}
		ctlAPI.ServeHTTP(w, r)
	}))
	defer srv.Close()
	base = srv.URL

	token := func(grants ...authz.Grant) string {
		tok, _, err := ctokens.Create(ctx, admin, "agent", grants, nil)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	all := func(s authz.Scope) authz.Grant { return authz.Grant{Scope: s, Kind: authz.KindAll, ID: "*"} }
	agent := token(all(authz.ScopeSitesRead), all(authz.ScopeSitesWrite), all(authz.ScopeSitesDeploy))
	rpc := func(tok, body string) []byte {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != 200 {
			t.Fatalf("mcp %d: %s", res.StatusCode, b)
		}
		return b
	}
	// call runs a tool and returns its JSON result (or problem) and whether it is a tool error
	call := func(tok, name, args string) (map[string]any, bool) {
		t.Helper()
		b := rpc(tok, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`)
		var r struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal(b, &r); err != nil || len(r.Result.Content) != 1 {
			t.Fatalf("%s: %s", name, b)
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(r.Result.Content[0].Text), &out); err != nil {
			t.Fatalf("%s: %s", name, r.Result.Content[0].Text)
		}
		return out, r.Result.IsError
	}
	hasInstanceArg := func(tok, name string) bool {
		t.Helper()
		var r struct {
			Result struct {
				Tools []struct {
					Name        string `json:"name"`
					InputSchema struct {
						Properties map[string]any `json:"properties"`
					} `json:"inputSchema"`
				} `json:"tools"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rpc(tok, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), &r); err != nil {
			t.Fatal(err)
		}
		for _, tl := range r.Result.Tools {
			if tl.Name == name {
				_, ok := tl.InputSchema.Properties["instance"]
				return ok
			}
		}
		t.Fatalf("tool %s not listed", name)
		return false
	}

	// no controller: the argument does not exist and is refused as unknown
	if hasInstanceArg(agent, "list_sites") {
		t.Fatal("list_sites has instance on an instance that is no controller")
	}
	if out, isErr := call(agent, "list_sites", `{"instance":"x"}`); !isErr || out["code"] != "invalid_input" {
		t.Fatalf("instance off a controller: %v", out)
	}

	// pair the instance
	if err := crepo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	cctx, cstop := context.WithCancel(ctx)
	cran := make(chan struct{})
	go func() { ctrl.Run(cctx); close(cran) }()
	defer func() { cstop(); <-cran }()
	secret, _, err := fleet.NewPairing(ctx, mrepo, time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := ctrl.Add(ctx, admin, fleet.ConnText{URL: msrv.URL + "/api/fleet/connect",
		HostKeyFP: fleet.Fingerprint(mkey.PublicKey()), Secret: secret}.Encode(), "")
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, _, ok, _ := ctrl.Lookup(inst.ID); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("instance not connected")
		}
	}
	if !hasInstanceArg(agent, "list_sites") || hasInstanceArg(agent, "list_fleet_instances") {
		t.Fatal("on a controller list_sites must have instance and the fleet tools must not")
	}

	// a write with instance (by name) changes the instance, not the controller
	if out, isErr := call(agent, "create_site", `{"instance":"`+inst.Name+`","name":"blog"}`); isErr {
		t.Fatalf("create_site on the instance: %v", out)
	}
	if _, err := msites.Resolve(ctx, "blog"); err != nil {
		t.Fatalf("the site is not on the instance: %v", err)
	}
	// a read with instance (by ID) returns the instance's data
	out, isErr := call(agent, "list_sites", `{"instance":"`+inst.ID+`"}`)
	if list, _ := out["sites"].([]any); isErr || len(list) != 1 || list[0].(map[string]any)["name"] != "blog" {
		t.Fatalf("list_sites on the instance: %v", out)
	}

	// an upload URL created with instance deploys to the instance through this controller, without a token
	out, isErr = call(agent, "create_site_upload_url", `{"instance":"`+inst.Name+`","id":"blog"}`)
	u, _ := out["url"].(string)
	if isErr || !strings.HasPrefix(u, srv.URL+"/api/v1/fleet/instances/"+inst.ID+"/api/v1/site-uploads?token=") ||
		!strings.Contains(out["curl"].(string), "'"+u+"'") {
		t.Fatalf("upload URL: %v", out)
	}
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	fw, _ := zw.Create("index.html")
	_, _ = fw.Write([]byte("<h1>hi</h1>"))
	_ = zw.Close()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(zb.Bytes()))
	req.Header.Set("X-NPME-Request", "1")
	req.Header.Set("Content-Type", "application/octet-stream")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("upload through the controller: %d %s", res.StatusCode, b)
	}
	site, err := msites.Resolve(ctx, "blog")
	if err != nil {
		t.Fatal(err)
	}
	if vs, err := msites.Versions(ctx, site.ID); err != nil || len(vs) != 1 {
		t.Fatalf("versions on the instance: %v %v", vs, err)
	}

	// a token limited to resources gets no rights on other instances
	limited := token(authz.Grant{Scope: authz.ScopeSitesRead, Kind: authz.KindSite, ID: site.ID})
	if out, isErr := call(limited, "list_sites", `{"instance":"`+inst.ID+`"}`); !isErr || out["code"] != "missing_scope" {
		t.Fatalf("resource-limited token: %v", out)
	}
	// a scope the token holds only on one site here is not sent: the instance refuses the write (the controller cuts
	// the fleet token down to the scopes on all resources)
	reader := token(all(authz.ScopeSitesRead), authz.Grant{Scope: authz.ScopeSitesWrite, Kind: authz.KindSite, ID: site.ID})
	if out, isErr := call(reader, "list_sites", `{"instance":"`+inst.ID+`"}`); isErr {
		t.Fatalf("reader list_sites: %v", out)
	}
	if out, isErr := call(reader, "create_site", `{"instance":"`+inst.ID+`","name":"other"}`); !isErr || out["code"] != "missing_scope" {
		t.Fatalf("create_site without sites:write on all resources: %v", out)
	}
	if _, err := msites.Resolve(ctx, "other"); err == nil {
		t.Fatal("a token without sites:write created a site on the instance")
	}
	// unknown instance and path tricks
	if out, isErr := call(agent, "list_sites", `{"instance":"nope"}`); !isErr || out["code"] != "not_found" {
		t.Fatalf("unknown instance: %v", out)
	}
	for _, args := range []string{`{"instance":"..","id":"blog"}`, `{"instance":"` + inst.ID + `","id":".."}`} {
		if out, isErr := call(agent, "get_site", args); !isErr || out["code"] != "invalid_input" {
			t.Fatalf("%s: %v", args, out)
		}
	}
}

// noHosts is a sites.HostSource without hosts.
type noHosts struct{}

func (noHosts) ListHosts(context.Context) ([]hosts.Host, error) { return nil, nil }

func (noHosts) GuardSites(ctx context.Context, fn func(context.Context, *sql.Tx, hosts.State) error) error {
	return fn(ctx, nil, hosts.State{})
}
