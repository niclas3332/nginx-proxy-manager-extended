package api

import (
	"context"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
)

// The fleet allow list through the allow-list operations: fleet=true only on a controller, and an entry shared by the
// controller cannot be removed on the instance (409 fleet_managed).
func TestAllowListFleet(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	cookie, csrf := f.sessionCookie(t), map[string]string{"X-NPME-Request": "1"}
	do := func(method, path, body string, want int) map[string]any {
		t.Helper()
		rec := f.do(method, path, body, csrf, cookie)
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
		return decode(t, rec)
	}
	if m := do("POST", "/api/v1/scanner/allow-list", `{"cidr":"203.0.113.0/24","fleet":true}`, 409); m["code"] != "fleet_wrong_role" {
		t.Fatalf("fleet add with role off: %v", m)
	}

	if err := fleetstore.NewRepo(f.deps.Store, nil).SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	f.deps.AllowSources = f.deps.Fleet.AllowSources
	f.handler, _ = New(f.deps)
	if m := do("POST", "/api/v1/scanner/allow-list", `{"cidr":"203.0.113.0/24","fleet":true}`, 200); m["added"] != true ||
		m["entry"].(map[string]any)["source"] != "fleet" {
		t.Fatalf("fleet add: %v", m)
	}
	entries := do("GET", "/api/v1/scanner/allow-list", "", 200)["entries"].([]any)
	if len(entries) != 1 || entries[0].(map[string]any)["source"] != "fleet" {
		t.Fatalf("list: %v", entries)
	}
	do("DELETE", "/api/v1/scanner/allow-list?cidr=203.0.113.0/24", "", 404) // not a local entry
	do("DELETE", "/api/v1/scanner/allow-list?cidr=203.0.113.0/24&fleet=true", "", 200)

	// a managed instance with a copy of the controller's list
	f.deps.AllowSources = func(context.Context) ([]string, []string, string) { return nil, []string{"198.51.100.0/24"}, "home" }
	f.handler, _ = New(f.deps)
	if m := do("DELETE", "/api/v1/scanner/allow-list?cidr=198.51.100.0/24", "", 409); m["code"] != "fleet_managed" {
		t.Fatalf("remove a shared entry: %v", m)
	}
}
