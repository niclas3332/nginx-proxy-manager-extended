package mcpserver

import (
	"slices"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
)

// fleetTools are the tools of the fleet operations: they always run on this instance (the fleet proxy refuses
// /api/v1/fleet), so they are the only ones without the argument instance on a controller.
var fleetTools = []string{"get_fleet", "list_fleet_instances", "get_fleet_list", "get_fleet_live", "post_fleet_live",
	"list_fleet_shares", "get_fleet_share", "use_dns_credential_on_instance", "copy_captcha_secret"}

// TestCatalogFleetInstance: on a controller every tool except the fleet tools takes instance (its FleetDef), and
// get_fleet_live and post_fleet_live name every live operation, get_fleet_list every cached list.
func TestCatalogFleetInstance(t *testing.T) {
	_, h := api.New(api.Deps{})
	tools, err := BuildCatalog(h)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Tool{}
	var noInstance []string
	for _, tl := range tools {
		byName[tl.Def.Name] = tl
		if tl.FleetDef == nil {
			noInstance = append(noInstance, tl.Def.Name)
			continue
		}
		props, _ := tl.FleetDef.InputSchema.(map[string]any)["properties"].(map[string]any)
		if _, ok := props["instance"]; !ok {
			t.Errorf("%s: FleetDef without instance", tl.Def.Name)
		}
		if _, ok := tl.Def.InputSchema.(map[string]any)["properties"].(map[string]any)["instance"]; ok {
			t.Errorf("%s: Def (no controller) has instance", tl.Def.Name)
		}
		if !strings.Contains(tl.FleetDef.Description, noteInstance) {
			t.Errorf("%s: FleetDef without the instance note", tl.Def.Name)
		}
	}
	slices.Sort(noInstance)
	want := slices.Clone(fleetTools)
	slices.Sort(want)
	if !slices.Equal(noInstance, want) {
		t.Fatalf("tools without instance = %v, want only the fleet tools %v", noInstance, want)
	}
	for _, c := range []struct {
		tool string
		ids  []string
	}{
		{"get_fleet_live", ids(fleet.LiveOps)},
		{"post_fleet_live", ids(fleet.LivePostOps)},
		{"get_fleet_list", cachedIDs()},
	} {
		d := byName[c.tool].Def.Description
		for _, id := range c.ids {
			if !strings.Contains(d, id) {
				t.Errorf("%s: the description does not name %s", c.tool, id)
			}
		}
	}
}

func ids(ops []fleet.LiveOp) []string {
	out := make([]string, len(ops))
	for i, op := range ops {
		out[i] = op.ID
	}
	return out
}

func cachedIDs() []string {
	out := make([]string, len(fleet.CachedOps))
	for i, op := range fleet.CachedOps {
		out[i] = op.ID
	}
	return out
}
