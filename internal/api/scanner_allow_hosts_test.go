package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/config"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hostwatch"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// Hostname allow entries through the allow-list operations: an add answers and lists the resolved addresses, cidr and
// hostname together are refused, and an automatic fleet address cannot be removed (409 fleet_managed).
func TestAllowListHostnames(t *testing.T) {
	f := newFixture(t)
	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	do := func(method, path, body string, want int) map[string]any {
		t.Helper()
		rec := f.do(method, path, body, csrf, cookie)
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
		return decode(t, rec)
	}
	f.deps.Scanner.SetWatcher(hostwatch.New(f.deps.Store, func(_ context.Context, name string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
	}, nil, nil))

	m := do("POST", "/api/v1/scanner/allow-list", `{"hostname":"Home.Example.org"}`, 200)
	if m["added"] != true || m["entry"].(map[string]any)["hostname"] != "home.example.org" ||
		len(m["resolved"].([]any)) != 1 || m["resolved"].([]any)[0] != "198.51.100.7" {
		t.Fatalf("add hostname: %v", m)
	}
	do("POST", "/api/v1/scanner/allow-list", `{"hostname":"a.example.org","cidr":"203.0.113.9"}`, 422)
	do("POST", "/api/v1/scanner/allow-list", `{}`, 422)

	f.deps.Scanner.SetFleetAuto([]string{"198.51.100.30"})
	list := do("GET", "/api/v1/scanner/allow-list", "", 200)
	if list["max_hostnames"] != float64(20) {
		t.Fatalf("max_hostnames: %v", list["max_hostnames"])
	}
	var host, auto map[string]any
	for _, e := range list["entries"].([]any) {
		e := e.(map[string]any)
		switch {
		case e["hostname"] == "home.example.org":
			host = e
		case e["source"] == "auto":
			auto = e
		}
	}
	if host == nil || host["source"] != "local" || !slices.Equal(anyStrings(host["resolved"]), []string{"198.51.100.7"}) || host["resolved_at"] == nil {
		t.Fatalf("hostname row: %v", list)
	}
	if auto == nil || auto["cidr"] != "198.51.100.30/32" {
		t.Fatalf("automatic row: %v", list)
	}
	if m := do("DELETE", "/api/v1/scanner/allow-list?cidr=198.51.100.30", "", 409); m["code"] != "fleet_managed" || m["detail"] != "Added by the fleet automatically." {
		t.Fatalf("remove an automatic entry: %v", m)
	}
	do("DELETE", "/api/v1/scanner/allow-list?hostname=home.example.org", "", 200)
	do("DELETE", "/api/v1/scanner/allow-list?hostname=home.example.org", "", 404)
}

func anyStrings(v any) []string {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// Goal 11: list-fleet-instances shows the address the controller's connection reached, and get-fleet lists the
// controller address the managed instance saw (reported in its health).
func TestFleetInstanceAddresses(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	f := newFixture(t)
	cookie := f.sessionCookie(t)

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
	m := fleet.NewMember(fleet.MemberOptions{Repo: mrepo, Identity: mkey, Tokens: authz.NewTokens(ms, time.Now),
		API: http.NotFoundHandler(), WithPrincipal: authz.WithPrincipal, HTTPClient: client})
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
	waitFor(t, "the instance's health report", func() bool {
		st, _, ok, _ := ctrl.Lookup(inst.ID)
		return ok && st.Health != nil && st.Health.ControllerAddr != ""
	})
	f.deps.Fleet = fleet.NewService(fleet.ServiceOptions{Repo: crepo, Identity: ckey, Controller: ctrl})
	f.handler, _ = New(f.deps)

	body := decode(t, f.do("GET", "/api/v1/fleet/instances", "", nil, cookie))
	insts := body["instances"].([]any)
	if len(insts) != 1 {
		t.Fatalf("instances: %v", body)
	}
	addrs := insts[0].(map[string]any)["addresses"].(map[string]any)
	if addrs["peer"] != "127.0.0.1" || !slices.Equal(anyStrings(addrs["url"]), []string{"127.0.0.1"}) || addrs["at"] == nil {
		t.Fatalf("addresses: %v", addrs)
	}
	fl := decode(t, f.do("GET", "/api/v1/fleet", "", nil, cookie))
	ca := fl["controller"].(map[string]any)["controller_addresses"].([]any)
	if len(ca) != 1 || ca[0].(map[string]any)["addr"] != "127.0.0.1" || ca[0].(map[string]any)["instances"] != float64(1) {
		t.Fatalf("controller_addresses: %v", fl)
	}
}
