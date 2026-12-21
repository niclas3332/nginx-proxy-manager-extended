package mcpserver

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

func TestCatalog(t *testing.T) {
	_, h := api.New(api.Deps{})
	tools, err := BuildCatalog(h)
	if err != nil {
		t.Fatalf("BuildCatalog: %v", err)
	}
	if len(tools) != 231 {
		t.Fatalf("len(tools) = %d, want 231", len(tools))
	}
	byName := map[string]Tool{}
	for _, tl := range tools {
		name := tl.Def.Name
		if _, dup := byName[name]; dup {
			t.Errorf("duplicate tool name %q", name)
		}
		byName[name] = tl
		if want := strings.ReplaceAll(tl.OperationID, "-", "_"); name != want {
			t.Errorf("tool %q: name does not match operation %q", name, tl.OperationID)
		}
		for kind, s := range map[string]any{"input": tl.Def.InputSchema, "output": tl.Def.OutputSchema} {
			b, err := json.Marshal(s)
			if err != nil {
				t.Fatalf("%s: marshal %s schema: %v", name, kind, err)
			}
			if strings.Contains(string(b), `"$ref"`) || strings.Contains(string(b), `"$schema"`) {
				t.Errorf("%s: %s schema contains $ref or $schema: %s", name, kind, b)
			}
		}
		in := tl.Def.InputSchema.(map[string]any)
		if in["type"] != "object" || in["additionalProperties"] != false {
			t.Errorf("%s: input schema type=%v additionalProperties=%v", name, in["type"], in["additionalProperties"])
		}
		if tl.Method != "GET" {
			if _, ok := in["properties"].(map[string]any)["dry_run"]; !ok {
				t.Errorf("%s: %s tool without dry_run", name, tl.Method)
			}
		}
	}

	props := func(name string) map[string]any {
		return byName[name].Def.InputSchema.(map[string]any)["properties"].(map[string]any)
	}
	required := func(name string) []string {
		return byName[name].Def.InputSchema.(map[string]any)["required"].([]string)
	}

	uh := byName["update_host"]
	if r := required("update_host"); !slices.Contains(r, "id") || !slices.Contains(r, "privacy") {
		t.Errorf("update_host required = %v, want id and privacy", r)
	}
	if !slices.Equal(uh.Require, []string{"privacy"}) {
		t.Errorf("update_host Require = %v", uh.Require)
	}
	for _, p := range []string{"dry_run", "name", "domains", "proxy"} {
		if _, ok := props("create_host")[p]; !ok {
			t.Errorf("create_host: no property %q", p)
		}
	}
	if !slices.Contains(required("create_host"), "name") {
		t.Errorf("create_host required = %v, want name", required("create_host"))
	}
	if r := required("get_analytics_top"); !slices.Equal(r, []string{"dimension"}) {
		t.Errorf("get_analytics_top required = %v", r)
	}
	out, _ := byName["list_hosts"].Def.OutputSchema.(map[string]any)
	if _, ok := out["properties"].(map[string]any)["hosts"]; !ok {
		t.Errorf("list_hosts output schema has no hosts property: %v", out)
	}
	if a := byName["delete_host"].Def.Annotations; a.DestructiveHint == nil || !*a.DestructiveHint {
		t.Error("delete_host: DestructiveHint not true")
	}
	if !byName["list_hosts"].Def.Annotations.ReadOnlyHint {
		t.Error("list_hosts: ReadOnlyHint not true")
	}
	for name, want := range map[string]authz.Scope{
		"nginx_config": "hosts:snippets", "delete_host": "hosts:delete", "get_me": "",
		"test_notification_channel": "notifications:write", "delete_notification_rule": "notifications:delete",
		"check_uptime_monitor": "uptime:write", "delete_uptime_monitor": "uptime:delete",
		"block_ip": "scanner:write", "update_scanner_settings": "settings:write", "list_error_groups": "logs:read",
		"create_site_upload_url": "sites:deploy", "delete_site": "sites:delete", "create_site": "sites:write",
		"start_app": "apps:write", "activate_app_version": "apps:deploy", "delete_app": "apps:delete",
		"update_build_settings": "settings:write",
		"scan_security":         "", "update_security_settings": "settings:write",
		"create_backup": "config:export", "delete_backup": "settings:write",
		"export_config": "config:export", "import_config": "settings:write",
		"update_oidc_settings": "settings:write", "delete_oauth_client": "tokens:write",
		"sync_crowdsec": "scanner:write", "list_crowdsec_decisions": "logs:read",
		"get_crowdsec_analytics": "logs:read", "list_crowdsec_history": "logs:read",
	} {
		if got := byName[name].Scope; got != want {
			t.Errorf("%s scope = %q, want %q", name, got, want)
		}
	}
}
