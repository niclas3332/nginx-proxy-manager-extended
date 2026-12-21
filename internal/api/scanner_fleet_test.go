package api

import (
	"context"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/scanner"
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

// Fleet blocks through block-ip and unblock-ip: fleet=true only on a controller; the block row is marked fleet with
// reason fleet:manual; unblocking its ID ends the fleet block; on a managed instance a copy can be neither unblocked
// nor replaced by a local block (409 fleet_managed).
func TestBlockIPFleet(t *testing.T) {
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
	if m := do("POST", "/api/v1/scanner/blocks", `{"ip":"203.0.113.9","fleet":true}`, 409); m["code"] != "fleet_wrong_role" {
		t.Fatalf("fleet block with role off: %v", m)
	}

	repo := fleetstore.NewRepo(f.deps.Store, nil)
	if err := repo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	f.deps.Fleet = fleet.NewService(fleet.ServiceOptions{Repo: repo, Scanner: f.deps.Scanner, Audit: f.deps.Audit,
		Controller: fleet.NewController(fleet.ControllerOptions{Repo: repo})})
	f.handler, _ = New(f.deps)
	if m := do("POST", "/api/v1/scanner/blocks?dry_run=true", `{"ip":"203.0.113.9","fleet":true}`, 201); m["dry_run"] != true {
		t.Fatalf("dry run: %v", m)
	}
	if list, _ := f.deps.Fleet.FleetBlocks(ctx); len(list) != 0 {
		t.Fatalf("the dry run stored a fleet block: %v", list)
	}
	do("POST", "/api/v1/scanner/blocks", `{"ip":"10.0.0.1","fleet":true}`, 422)
	m := do("POST", "/api/v1/scanner/blocks", `{"ip":"203.0.113.9","fleet":true,"duration_minutes":60}`, 201)
	blk := m["block"].(map[string]any)
	if blk["fleet"] != true || blk["reason"] != "fleet:manual" || m["replaced"] != false || blk["expires_at"] == nil {
		t.Fatalf("fleet block: %v", m)
	}
	id := blk["id"].(string)
	if m := do("POST", "/api/v1/scanner/blocks", `{"ip":"203.0.113.9","fleet":true}`, 201); m["replaced"] != true {
		t.Fatalf("second fleet block of the address: %v", m)
	}
	rows := do("GET", "/api/v1/scanner/blocks", "", 200)["blocks"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["id"] != id || rows[0].(map[string]any)["fleet"] != true {
		t.Fatalf("list: %v", rows)
	}
	do("DELETE", "/api/v1/scanner/blocks/"+id+"?dry_run=true", "", 200)
	if m := do("DELETE", "/api/v1/scanner/blocks/"+id, "", 200); m["block"].(map[string]any)["fleet"] != true {
		t.Fatalf("unblock: %v", m)
	}
	if list, _ := f.deps.Fleet.FleetBlocks(ctx); len(list) != 0 {
		t.Fatalf("fleet blocks after the unblock: %v", list)
	}
	if rows := do("GET", "/api/v1/scanner/blocks", "", 200)["blocks"].([]any); len(rows) != 0 {
		t.Fatalf("active blocks after the unblock: %v", rows)
	}

	// a managed instance with a copy
	if err := repo.SetRole(ctx, fleet.RoleOff); err != nil {
		t.Fatal(err)
	}
	const cid = "019b0000-0000-7000-8000-0000000000aa"
	if _, err := f.deps.Scanner.ApplyFleetBlocks(ctx, []scanner.FleetBlockCopy{{ID: cid, Target: "203.0.113.10", Rule: "host_sweep"}}, nil, "home"); err != nil {
		t.Fatal(err)
	}
	f.deps.Scanner.SetFleetManaged(func() bool { return true })
	rows = do("GET", "/api/v1/scanner/blocks", "", 200)["blocks"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["fleet"] != true || rows[0].(map[string]any)["reason"] != "fleet:host_sweep" {
		t.Fatalf("copy row: %v", rows)
	}
	if m := do("DELETE", "/api/v1/scanner/blocks/"+cid, "", 409); m["code"] != "fleet_managed" ||
		m["hint"] != "End it on the fleet controller: Blocked IPs → Unblock (all instances)." {
		t.Fatalf("unblock a copy: %v", m)
	}
	if m := do("POST", "/api/v1/scanner/blocks", `{"ip":"203.0.113.10"}`, 409); m["code"] != "fleet_managed" {
		t.Fatalf("local block of a copied address: %v", m)
	}
}

// Fix round 1 (review Important 1): on the controller a local block of an address with a fleet block, then
// "Unblock (all instances)" of the fleet block: the controller does not block the address afterwards.
func TestBlockIPFleetLocalOverride(t *testing.T) {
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
	repo := fleetstore.NewRepo(f.deps.Store, nil)
	if err := repo.SetRole(ctx, fleet.RoleController); err != nil {
		t.Fatal(err)
	}
	f.deps.Fleet = fleet.NewService(fleet.ServiceOptions{Repo: repo, Scanner: f.deps.Scanner, Audit: f.deps.Audit,
		Controller: fleet.NewController(fleet.ControllerOptions{Repo: repo})})
	f.handler, _ = New(f.deps)
	id := do("POST", "/api/v1/scanner/blocks", `{"ip":"203.0.113.9","fleet":true}`, 201)["block"].(map[string]any)["id"].(string)
	if m := do("POST", "/api/v1/scanner/blocks", `{"ip":"203.0.113.9","note":"local"}`, 201); m["replaced"] != true {
		t.Fatalf("local block: %v", m)
	}
	do("DELETE", "/api/v1/scanner/blocks/"+id, "", 200)
	if rows := do("GET", "/api/v1/scanner/blocks", "", 200)["blocks"].([]any); len(rows) != 0 {
		t.Fatalf("the controller still blocks after the fleet unblock: %v", rows)
	}
}
