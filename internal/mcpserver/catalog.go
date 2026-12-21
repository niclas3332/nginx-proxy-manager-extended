// Package mcpserver serves the REST API as MCP tools. Every tool is exactly one REST operation.
package mcpserver

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/api"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// Tool is one MCP tool backed by exactly one REST operation.
type Tool struct {
	Def         *mcp.Tool // Name, Title, Description, InputSchema (map[string]any), OutputSchema (map[string]any or nil), Annotations
	OperationID string
	Scope       authz.Scope // api.MetaOf(op).Scope; "" = any authenticated principal
	Method      string      // GET, POST, PUT or DELETE
	Path        string      // huma path template, e.g. "/api/v1/hosts/{id}"
	PathParams  []string
	QueryParams []string
	HasBody     bool
	Require     []string // extra required arguments that Call checks: ["privacy"] for update_host
	// FleetDef is Def with the argument instance and a note about it: the handler lists it instead of Def while this
	// instance is a fleet controller. nil for the fleet operations, which the fleet proxy never forwards.
	FleetDef *mcp.Tool
	// Instance makes Call accept the argument instance (the handler sets it with FleetDef): the request then goes
	// through the fleet proxy /api/v1/fleet/instances/{id}/api/v1/... of this instance.
	Instance bool
	// QueryArg: the argument query (an object) holds extra query parameters the operation passes on (get_fleet_live).
	QueryArg bool
	// BodyArg: the argument body is the whole request body (the operation takes any JSON object, post_fleet_live).
	BodyArg bool
	// UploadURL: the answer is a one-time upload URL; run on another instance, Call points it at this controller's
	// fleet proxy.
	UploadURL bool
}

// Notes appended to tool descriptions as a last paragraph.
const (
	noteReplace   = "This replaces the whole object: read it with the matching get tool first, change the fields and send every field back. Omitted fields are reset, except secrets (passwords, DNS values, keys), which stay when omitted."
	noteHost      = "For hosts this resets privacy to the global level, proxy_profile_ids to all enabled profiles, turns deploy_endpoint off, resets site (spa off, cache_assets on), resets app (websockets on), resets security_headers to none, turns crowdsec_appsec off, resets limits to inherit and removes certificate_id, access_list_id and locations when omitted. privacy is required here: send \"\" to keep the global level."
	noteDelete    = "This cannot be undone. Call it with dry_run=true first."
	notePoll      = "ACME certificates are ordered in the background: poll get_certificate until status is valid or failed."
	noteLongList  = "The list is long (180+ providers). Use get_dns_provider with a code when you know the provider."
	noteRows      = "Rows are large: use a small limit such as 20 and page with cursor."
	noteUpload    = "Upload the archive with the returned curl command (zip or tar.gz of the build folder, index.html at the top). Never send file contents through MCP."
	noteAppUpload = "Upload the archive with the returned curl command (zip or tar.gz of the app folder, package.json at the top for Node.js). Never send file contents through MCP."
	noteResults   = "Returns up to limit rows (default 500): use a small limit such as 20, and page back by setting to to the time of the oldest row."
	noteDecisions = "Returns up to limit decisions (default 200, at most 1000), newest first; filter with ip, scope and type. truncated = more decisions exist: pass next_cursor as cursor for the next page."
	noteStartCmd  = "apply_start_command=true writes the start command into the app's config (it changes the app); without start_command npme reads the repository to detect it."
	noteFleetOnly = "This tool always runs on this instance: the fleet proxy never forwards fleet operations, so it has no instance argument."
	noteLive      = "Pass the operation's own query parameters (for example from, to, host, limit) in query; instance, dimension and cursors are arguments of this tool."
	noteInstance  = "Fleet: on this controller, instance runs the tool on another instance of the fleet (its ID or name from list_fleet_instances; absent or \"local\" = this instance). The request goes through the fleet proxy: it needs the scope on all resources, and the instance applies only what it allows this controller and the token's scopes on all resources. An upload URL from another instance goes through this controller and deploys to that instance."
	noteImport    = "The import merges: it never deletes, and every matched object with status update is replaced as a whole like an update tool would do it, so send complete objects (export_config gives them). Call it with dry_run=true first and read the items and the diff. Through MCP the request body is at most 1 MiB (the REST upload takes 4 MiB)."

	dryRunLine = "\nSet dry_run=true to validate the change and preview it without saving it (hosts, access lists, networks and proxy profiles return the nginx config diff)."

	// maxRefDepth limits nested $ref resolution (and stops recursive schemas).
	maxRefDepth = 32
)

type catalogEntry struct {
	op      string
	notes   []string
	require []string
	query   bool // the argument query (Tool.QueryArg)
	body    bool // the argument body (Tool.BodyArg)
	upload  bool // the answer is a one-time upload URL (Tool.UploadURL)
}

// catalog lists the exposed operations in tool order.
var catalog = []catalogEntry{
	{op: "list-hosts"},
	{op: "get-host"},
	{op: "create-host"},
	{op: "update-host", notes: []string{noteReplace, noteHost}, require: []string{"privacy"}},
	{op: "delete-host", notes: []string{noteDelete}},
	{op: "enable-host"},
	{op: "disable-host"},
	{op: "set-host-crowdsec-appsec"},
	{op: "check-host-dns"},
	{op: "get-public-addresses"},
	{op: "get-dns-check-settings"},
	{op: "update-dns-check-settings", notes: []string{noteReplace}},
	{op: "get-lan-address-settings"},
	{op: "update-lan-address-settings", notes: []string{noteReplace}},

	{op: "list-access-lists"},
	{op: "get-access-list"},
	{op: "create-access-list"},
	{op: "update-access-list", notes: []string{noteReplace}},
	{op: "delete-access-list", notes: []string{noteDelete}},

	{op: "list-networks"},
	{op: "get-network"},
	{op: "create-network"},
	{op: "update-network", notes: []string{noteReplace}},
	{op: "delete-network", notes: []string{noteDelete}},

	{op: "list-proxy-profiles"},
	{op: "get-proxy-profile"},
	{op: "create-proxy-profile"},
	{op: "update-proxy-profile", notes: []string{noteReplace}},
	{op: "delete-proxy-profile", notes: []string{noteDelete}},
	{op: "list-proxy-profile-suggestions"},

	{op: "list-certificates"},
	{op: "get-certificate"},
	{op: "create-certificate", notes: []string{notePoll}},
	{op: "update-certificate", notes: []string{noteReplace, notePoll}},
	{op: "delete-certificate", notes: []string{noteDelete}},
	{op: "renew-certificate", notes: []string{notePoll}},

	{op: "list-dns-providers", notes: []string{noteLongList}},
	{op: "get-dns-provider"},
	{op: "list-dns-credentials"},
	{op: "get-dns-credential"},
	{op: "create-dns-credential"},
	{op: "update-dns-credential", notes: []string{noteReplace}},
	{op: "delete-dns-credential", notes: []string{noteDelete}},
	{op: "test-dns-credential"},
	{op: "set-dns-credential-management"},

	{op: "list-dns-zones"},
	{op: "list-dns-records"},
	{op: "create-dns-record"},
	{op: "update-dns-record", notes: []string{noteReplace}},
	{op: "set-dns-record-proxied"},
	{op: "delete-dns-record", notes: []string{noteDelete}},
	{op: "sync-host-dns"},
	{op: "list-host-dns-records"},
	{op: "delete-host-dns-records", notes: []string{noteDelete}},

	{op: "get-analytics-summary"},
	{op: "get-analytics-timeseries"},
	{op: "get-analytics-top"},
	{op: "get-analytics-values"},
	{op: "get-analytics-split"},
	{op: "list-analytics-requests", notes: []string{noteRows}},
	{op: "get-analytics-settings"},
	{op: "update-analytics-settings"},
	{op: "list-analytics-segments"},
	{op: "create-analytics-segment"},
	{op: "update-analytics-segment", notes: []string{noteReplace}},
	{op: "delete-analytics-segment", notes: []string{noteDelete}},

	{op: "list-notification-event-types"},
	{op: "list-notification-channel-types"},
	{op: "list-notification-channels"},
	{op: "get-notification-channel"},
	{op: "create-notification-channel"},
	{op: "update-notification-channel", notes: []string{noteReplace}},
	{op: "delete-notification-channel", notes: []string{noteDelete}},
	{op: "test-notification-channel"},
	{op: "list-notification-rules"},
	{op: "get-notification-rule"},
	{op: "create-notification-rule"},
	{op: "update-notification-rule", notes: []string{noteReplace}},
	{op: "delete-notification-rule", notes: []string{noteDelete}},
	{op: "list-notification-events"},
	{op: "get-notification-settings"},
	{op: "update-notification-settings"},
	{op: "get-update-status"},
	{op: "get-system-status"},
	{op: "get-system-history"},

	{op: "list-uptime-monitors"},
	{op: "get-uptime-monitor"},
	{op: "create-uptime-monitor"},
	{op: "update-uptime-monitor", notes: []string{noteReplace}},
	{op: "delete-uptime-monitor", notes: []string{noteDelete}},
	{op: "pause-uptime-monitor"},
	{op: "resume-uptime-monitor"},
	{op: "check-uptime-monitor"},
	{op: "list-uptime-results", notes: []string{noteResults}},
	{op: "get-uptime-history"},
	{op: "list-uptime-incidents"},
	{op: "get-uptime-overview"},
	{op: "get-uptime-settings"},
	{op: "update-uptime-settings"},
	{op: "list-status-pages"},
	{op: "get-status-page"},
	{op: "create-status-page"},
	{op: "update-status-page", notes: []string{noteReplace}},
	{op: "delete-status-page", notes: []string{noteDelete}},
	{op: "list-error-groups"},
	{op: "list-errors", notes: []string{noteRows}},
	{op: "get-error-timeseries"},
	{op: "list-error-incidents"},
	{op: "list-broken-endpoints"},
	{op: "get-error-settings"},
	{op: "update-error-settings", notes: []string{noteReplace}},
	{op: "get-scanner-status"},
	{op: "list-scanner-blocks", notes: []string{noteRows}},
	{op: "block-ip"},
	{op: "unblock-ip"},
	{op: "check-ip-block"},
	{op: "get-threats"},
	{op: "get-threat-address"},
	{op: "get-honeypot-stats"},
	{op: "list-scanner-allow-list"},
	{op: "add-scanner-allow-entry"},
	{op: "remove-scanner-allow-entry"},
	{op: "forget-scanner-suspect"},
	{op: "get-scanner-settings"},
	{op: "update-scanner-settings", notes: []string{noteReplace}},
	{op: "get-scanner-rules"},
	{op: "update-scanner-rule-overrides"},
	{op: "get-block-responses"},
	{op: "update-block-responses", notes: []string{noteReplace}},
	{op: "list-sites"},
	{op: "get-site"},
	{op: "create-site"},
	{op: "update-site", notes: []string{noteReplace}},
	{op: "delete-site", notes: []string{noteDelete}},
	{op: "list-site-versions"},
	{op: "activate-site-version"},
	{op: "rollback-site"},
	{op: "delete-site-version", notes: []string{noteDelete}},
	{op: "create-site-upload-url", notes: []string{noteUpload}, upload: true},
	{op: "get-site-release-source"},
	{op: "put-site-release-source", notes: []string{noteReplace}},
	{op: "delete-site-release-source", notes: []string{noteDelete}},
	{op: "check-site-release"},
	{op: "get-site-release-check"},
	{op: "get-site-workflow"},
	{op: "get-sites-settings"},
	{op: "update-sites-settings", notes: []string{noteReplace}},

	{op: "list-domain-expiry"},
	{op: "get-domain-expiry-settings"},
	{op: "update-domain-expiry-settings", notes: []string{noteReplace}},

	{op: "list-apps"},
	{op: "get-app"},
	{op: "get-app-workflow"},
	{op: "create-app"},
	{op: "update-app", notes: []string{noteReplace}},
	{op: "delete-app", notes: []string{noteDelete}},
	{op: "start-app"},
	{op: "stop-app"},
	{op: "restart-app"},
	{op: "get-app-logs"},
	{op: "put-app-env", notes: []string{noteReplace}},
	{op: "list-app-versions"},
	{op: "create-app-upload-url", notes: []string{noteAppUpload}, upload: true},
	{op: "build-app-version"},
	{op: "get-app-build-log"},
	{op: "activate-app-version"},
	{op: "rollback-app"},
	{op: "delete-app-version", notes: []string{noteDelete}},
	{op: "get-app-resources"},
	{op: "get-apps-system"},
	{op: "get-apps-settings"},
	{op: "update-apps-settings", notes: []string{noteReplace}},
	{op: "list-runtimes"},
	{op: "install-runtime"},
	{op: "delete-runtime", notes: []string{noteDelete}},

	{op: "list-git-sources"},
	{op: "get-git-source"},
	{op: "create-git-source"},
	{op: "update-git-source", notes: []string{noteReplace, noteStartCmd}},
	{op: "delete-git-source", notes: []string{noteDelete}},
	{op: "rotate-git-source-key"},
	{op: "test-git-source"},
	{op: "detect-git-source"},
	{op: "trigger-build"},
	{op: "list-builds"},
	{op: "get-build"},
	{op: "get-build-log"},
	{op: "cancel-build"},
	{op: "list-previews"},
	{op: "delete-preview", notes: []string{noteDelete}},
	{op: "clear-build-cache"},
	{op: "get-build-settings"},
	{op: "update-build-settings", notes: []string{noteReplace}},

	{op: "get-security-overview"},
	{op: "list-security-findings"},
	{op: "get-security-finding"},
	{op: "list-security-packages"},
	{op: "scan-security"},
	{op: "get-security-settings"},
	{op: "update-security-settings", notes: []string{noteReplace}},

	{op: "list-backups"},
	{op: "get-backup"},
	{op: "create-backup"},
	{op: "delete-backup", notes: []string{noteDelete}},
	{op: "get-backup-settings"},
	{op: "update-backup-settings", notes: []string{noteReplace}},
	{op: "export-config"},
	{op: "import-config", notes: []string{noteImport}},

	{op: "get-oidc-settings"},
	{op: "update-oidc-settings", notes: []string{noteReplace}},
	{op: "list-oidc-links"},
	{op: "delete-oidc-link", notes: []string{noteDelete}},
	{op: "get-oauth-settings"},
	{op: "update-oauth-settings", notes: []string{noteReplace}},
	{op: "list-oauth-clients"},
	{op: "delete-oauth-client", notes: []string{noteDelete}},
	{op: "get-crowdsec-status"},
	{op: "get-crowdsec-settings"},
	{op: "update-crowdsec-settings", notes: []string{noteReplace}},
	{op: "sync-crowdsec"},
	{op: "list-crowdsec-decisions", notes: []string{noteDecisions}},
	{op: "delete-crowdsec-decision", notes: []string{noteDelete}},
	{op: "get-crowdsec-analytics"},
	{op: "list-crowdsec-history"},

	{op: "get-fleet", notes: []string{noteFleetOnly}},
	{op: "list-fleet-instances", notes: []string{noteFleetOnly}},
	{op: "get-fleet-list", notes: []string{noteFleetOnly}},
	{op: "get-fleet-live", notes: []string{noteLive, noteFleetOnly}, query: true},
	{op: "post-fleet-live", notes: []string{noteFleetOnly}, body: true},
	{op: "list-fleet-shares", notes: []string{noteFleetOnly}},
	{op: "get-fleet-share", notes: []string{noteFleetOnly}},
	{op: "use-dns-credential-on-instance", notes: []string{noteFleetOnly}},
	{op: "copy-captcha-secret", notes: []string{noteFleetOnly}},

	{op: "list-audit"},
	{op: "nginx-status"},
	{op: "nginx-config"},
	{op: "get-me"},
	{op: "list-token-scopes"},
}

// openWorld are the operations that talk to an outside system (ACME CA, DNS provider, notification channel,
// the target of an uptime monitor, GitHub, nodejs.org, a git repository, OSV.dev or the CrowdSec Local API).
var openWorld = map[string]bool{
	"create-certificate":    true,
	"update-certificate":    true,
	"renew-certificate":     true,
	"create-dns-credential": true,
	"update-dns-credential": true,
	"test-dns-credential":   true,
	// host saves and deletes call the DNS provider with dns.manage / delete_dns_records
	"use-dns-credential-on-instance": true,
	"create-host":                    true,
	"update-host":                    true,
	"delete-host":                    true,
	// DNS management: every operation calls the DNS provider (Cloudflare API)
	"set-dns-credential-management": true,
	"list-dns-zones":                true,
	"list-dns-records":              true,
	"create-dns-record":             true,
	"update-dns-record":             true,
	"set-dns-record-proxied":        true,
	"delete-dns-record":             true,
	"sync-host-dns":                 true,
	"list-host-dns-records":         true,
	"delete-host-dns-records":       true,
	"check-host-dns":                true, // DNS lookups and, with a linked credential, the Cloudflare API
	"test-notification-channel":     true,
	"check-uptime-monitor":          true,
	"check-site-release":            true,
	"list-runtimes":                 true,
	"install-runtime":               true,
	"test-git-source":               true,
	"detect-git-source":             true,
	"create-git-source":             true,
	"update-git-source":             true, // apply_start_command without start_command reads the repository
	"trigger-build":                 true,
	"scan-security":                 true,
	"update-crowdsec-settings":      true,
	"copy-captcha-secret":           true, // the targets check their CrowdSec Local API like update-crowdsec-settings
	"sync-crowdsec":                 true,
	"delete-crowdsec-decision":      true,
	"unblock-ip":                    true, // deletes the CrowdSec decisions of the address while CrowdSec is on
	"add-scanner-allow-entry":       true, // deletes the CrowdSec decisions of the entry while CrowdSec is on
	"import-config":                 true, // crowdsec and oidc settings, git sources with apply_start_command
}

// readOnlyPost are POST operations that change nothing (POST only for the body).
var readOnlyPost = map[string]bool{
	"post-fleet-live": true,
}

// fleetPath reports whether path is a fleet operation of this instance (/api/v1/fleet or below): the fleet proxy
// refuses these, so their tools have no instance argument.
func fleetPath(path string) bool {
	return path == "/api/v1/fleet" || strings.HasPrefix(path, "/api/v1/fleet/")
}

type goOp struct {
	method string
	path   string
	op     *huma.Operation
}

// BuildCatalog builds the tools in catalog order. It fails when an operation is missing, is Public or
// SessionOnly, a schema $ref cannot be resolved (or nests deeper than 32), a body property collides with a
// param name, or two tools get the same name.
func BuildCatalog(h huma.API) ([]Tool, error) {
	oapi := h.OpenAPI()
	ops := map[string]goOp{}
	for path, item := range oapi.Paths {
		for _, m := range []struct {
			method string
			op     *huma.Operation
		}{{http.MethodGet, item.Get}, {http.MethodPost, item.Post}, {http.MethodPut, item.Put}, {http.MethodDelete, item.Delete}, {http.MethodPatch, item.Patch}} {
			if m.op != nil && m.op.OperationID != "" {
				ops[m.op.OperationID] = goOp{method: m.method, path: path, op: m.op}
			}
		}
	}

	raw, err := json.Marshal(oapi)
	if err != nil {
		return nil, fmt.Errorf("mcpserver: marshal OpenAPI: %w", err)
	}
	var doc struct {
		Paths      map[string]map[string]any `json:"paths"`
		Components struct {
			Schemas map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("mcpserver: read OpenAPI: %w", err)
	}
	r := resolver{schemas: doc.Components.Schemas}

	tools := make([]Tool, 0, len(catalog))
	names := map[string]bool{}
	for _, e := range catalog {
		g, ok := ops[e.op]
		if !ok {
			return nil, fmt.Errorf("mcpserver: operation %q does not exist", e.op)
		}
		meta := api.MetaOf(g.op)
		if meta.Public || meta.SessionOnly {
			return nil, fmt.Errorf("mcpserver: operation %q is public or session-only", e.op)
		}
		jop, ok := doc.Paths[g.path][strings.ToLower(g.method)].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("mcpserver: operation %q not in the OpenAPI document", e.op)
		}
		t, err := buildTool(e, g, meta, jop, r)
		if err != nil {
			return nil, fmt.Errorf("mcpserver: %s: %w", e.op, err)
		}
		if names[t.Def.Name] {
			return nil, fmt.Errorf("mcpserver: duplicate tool name %q", t.Def.Name)
		}
		names[t.Def.Name] = true
		tools = append(tools, t)
	}
	return tools, nil
}

func buildTool(e catalogEntry, g goOp, meta api.OpMeta, jop map[string]any, r resolver) (Tool, error) {
	t := Tool{
		OperationID: e.op,
		Scope:       meta.Scope,
		Method:      g.method,
		Path:        g.path,
		Require:     slices.Clone(e.require),
		UploadURL:   e.upload,
	}
	props := map[string]any{}
	required := []string{}

	params, _ := jop["parameters"].([]any)
	hasDryRun := false
	for _, p := range params {
		pv, err := r.inline(p, 0)
		if err != nil {
			return Tool{}, err
		}
		pm, _ := pv.(map[string]any)
		name, _ := pm["name"].(string)
		in, _ := pm["in"].(string)
		if name == "" {
			return Tool{}, fmt.Errorf("parameter without a name")
		}
		if _, dup := props[name]; dup {
			return Tool{}, fmt.Errorf("parameter %q appears twice", name)
		}
		schema, _ := pm["schema"].(map[string]any)
		if schema == nil {
			schema = map[string]any{}
		}
		if d, ok := pm["description"].(string); ok && d != "" {
			if _, set := schema["description"]; !set {
				schema["description"] = d
			}
		}
		switch in {
		case "path":
			t.PathParams = append(t.PathParams, name)
			required = append(required, name)
		case "query":
			t.QueryParams = append(t.QueryParams, name)
			if req, _ := pm["required"].(bool); req {
				required = append(required, name)
			}
			if name == "dry_run" {
				hasDryRun = true
			}
		default:
			return Tool{}, fmt.Errorf("parameter %q in %q is not supported", name, in)
		}
		props[name] = schema
	}

	if rb, ok := jop["requestBody"].(map[string]any); ok {
		content, _ := rb["content"].(map[string]any)
		media, _ := content["application/json"].(map[string]any)
		if media == nil {
			return Tool{}, fmt.Errorf("request body is not application/json")
		}
		bv, err := r.inline(media["schema"], 0)
		if err != nil {
			return Tool{}, err
		}
		body, _ := bv.(map[string]any)
		if e.body {
			// any JSON: the tool takes it as one object argument body
			if body == nil {
				body = map[string]any{}
			}
			body["type"] = "object"
			if _, dup := props["body"]; dup {
				return Tool{}, fmt.Errorf("body argument collides with a parameter")
			}
			props["body"] = body
			required = append(required, "body")
			t.HasBody, t.BodyArg = true, true
			body = map[string]any{"type": "object"} // no properties to add below
		}
		if body == nil || body["type"] != "object" {
			return Tool{}, fmt.Errorf("request body is not an object")
		}
		stripSchemaProp(body)
		bprops, _ := body["properties"].(map[string]any)
		for name, s := range bprops {
			if _, dup := props[name]; dup {
				return Tool{}, fmt.Errorf("body property %q collides with a parameter", name)
			}
			props[name] = s
		}
		breq, _ := body["required"].([]any)
		for _, n := range breq {
			if s, ok := n.(string); ok {
				required = append(required, s)
			}
		}
		t.HasBody = true
	}
	if e.query {
		if _, dup := props["query"]; dup {
			return Tool{}, fmt.Errorf("query argument collides with a parameter")
		}
		props["query"] = map[string]any{
			"type":        "object",
			"description": "Query parameters of the operation: name to a string, number, boolean or a list of strings",
			"additionalProperties": map[string]any{"anyOf": []any{
				map[string]any{"type": []any{"string", "number", "boolean"}},
				map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			}},
		}
		t.QueryArg = true
	}
	for _, n := range e.require {
		if _, ok := props[n]; !ok {
			return Tool{}, fmt.Errorf("required argument %q is not a parameter or body property", n)
		}
		required = append(required, n)
	}

	out, err := outputSchema(jop, r)
	if err != nil {
		return Tool{}, err
	}
	var output any // stays a nil interface without a schema: the SDK checks OutputSchema != nil
	if out != nil {
		output = out
	}

	summary, _ := jop["summary"].(string)
	t.Def = &mcp.Tool{
		Name:        strings.ReplaceAll(e.op, "-", "_"),
		Title:       summary,
		Description: description(summary, jop, meta.Scope, hasDryRun, e.notes),
		InputSchema: map[string]any{
			"type":                 "object",
			"properties":           props,
			"required":             dedupe(required),
			"additionalProperties": false,
		},
		OutputSchema: output,
		Annotations:  annotations(e.op, g.method),
	}
	if !fleetPath(g.path) {
		if _, dup := props["instance"]; dup {
			return Tool{}, fmt.Errorf("property %q collides with the fleet argument instance", "instance")
		}
		fp := make(map[string]any, len(props)+1)
		for k, v := range props {
			fp[k] = v
		}
		fp["instance"] = map[string]any{
			"type": "string", "maxLength": maxInstanceRef,
			"description": "Run on this instance of the fleet: its ID or name (list_fleet_instances); absent or local = this instance",
		}
		fd := *t.Def
		fd.Description = t.Def.Description + "\n\n" + noteInstance
		fd.InputSchema = map[string]any{
			"type":                 "object",
			"properties":           fp,
			"required":             dedupe(required),
			"additionalProperties": false,
		}
		t.FleetDef = &fd
	}
	return t, nil
}

// outputSchema returns the inlined schema of the first 2xx application/json response, or nil when there is
// none or its root is not an object.
func outputSchema(jop map[string]any, r resolver) (map[string]any, error) {
	responses, _ := jop["responses"].(map[string]any)
	codes := make([]string, 0, len(responses))
	for c := range responses {
		if len(c) == 3 && c[0] == '2' {
			codes = append(codes, c)
		}
	}
	slices.Sort(codes)
	for _, c := range codes {
		resp, _ := responses[c].(map[string]any)
		content, _ := resp["content"].(map[string]any)
		media, _ := content["application/json"].(map[string]any)
		if media == nil {
			continue
		}
		v, err := r.inline(media["schema"], 0)
		if err != nil {
			return nil, err
		}
		m, _ := v.(map[string]any)
		if m == nil || m["type"] != "object" {
			return nil, nil
		}
		return m, nil
	}
	return nil, nil
}

func description(summary string, jop map[string]any, scope authz.Scope, dryRun bool, notes []string) string {
	var b strings.Builder
	b.WriteString(strings.TrimSuffix(summary, "."))
	b.WriteString(".")
	if d, _ := jop["description"].(string); d != "" {
		b.WriteString(" ")
		b.WriteString(d)
	}
	if scope == "" {
		b.WriteString("\n\nNeeds any valid API token.")
	} else {
		b.WriteString("\n\nNeeds the " + string(scope) + " scope.")
	}
	if dryRun {
		b.WriteString(dryRunLine)
	}
	if len(notes) > 0 {
		b.WriteString("\n\n")
		b.WriteString(strings.Join(notes, " "))
	}
	return b.String()
}

// annotations follow Ruling 14: GET is read-only; PUT and DELETE are destructive (PUT also idempotent);
// POST is not destructive except disable-host; enable-host and disable-host are idempotent; only operations
// that talk to the ACME CA, a DNS provider, a notification channel or a monitored target are open-world.
func annotations(op, method string) *mcp.ToolAnnotations {
	a := &mcp.ToolAnnotations{OpenWorldHint: new(openWorld[op])}
	switch method {
	case http.MethodGet:
		a.ReadOnlyHint = true
	case http.MethodPut:
		a.DestructiveHint = new(true)
		a.IdempotentHint = true
	case http.MethodDelete:
		a.DestructiveHint = new(true)
	case http.MethodPost:
		if readOnlyPost[op] {
			a.ReadOnlyHint = true
			break
		}
		a.DestructiveHint = new(op == "disable-host")
	default:
		a.DestructiveHint = new(op == "disable-host")
	}
	if op == "enable-host" || op == "disable-host" {
		a.IdempotentHint = true
	}
	return a
}

func dedupe(s []string) []string {
	out := make([]string, 0, len(s))
	for _, v := range s {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// resolver inlines "#/components/schemas/<name>" references.
type resolver struct {
	schemas map[string]any
}

// inline returns a deep copy of v with every $ref replaced by its schema (sibling keys of a $ref, such as
// description, override the referenced schema's keys) and "$schema" removed from every object's properties
// and required.
func (r resolver) inline(v any, depth int) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		if ref, ok := x["$ref"].(string); ok {
			if depth >= maxRefDepth {
				return nil, fmt.Errorf("schema $ref %q nests deeper than %d", ref, maxRefDepth)
			}
			name, ok := strings.CutPrefix(ref, "#/components/schemas/")
			target, found := r.schemas[name]
			if !ok || !found {
				return nil, fmt.Errorf("cannot resolve schema $ref %q", ref)
			}
			rv, err := r.inline(target, depth+1)
			if err != nil {
				return nil, err
			}
			m, _ := rv.(map[string]any)
			if m == nil {
				return nil, fmt.Errorf("schema $ref %q is not an object", ref)
			}
			for k, sv := range x {
				if k == "$ref" {
					continue
				}
				iv, err := r.inline(sv, depth)
				if err != nil {
					return nil, err
				}
				m[k] = iv
			}
			return m, nil
		}
		m := make(map[string]any, len(x))
		for k, sv := range x {
			iv, err := r.inline(sv, depth)
			if err != nil {
				return nil, err
			}
			m[k] = iv
		}
		stripSchemaProp(m)
		return m, nil
	case []any:
		s := make([]any, len(x))
		for i, sv := range x {
			iv, err := r.inline(sv, depth)
			if err != nil {
				return nil, err
			}
			s[i] = iv
		}
		return s, nil
	default:
		return v, nil
	}
}

// stripSchemaProp removes the "$schema" property huma adds to response and request bodies.
func stripSchemaProp(m map[string]any) {
	if props, ok := m["properties"].(map[string]any); ok {
		delete(props, "$schema")
	}
	if req, ok := m["required"].([]any); ok {
		m["required"] = slices.DeleteFunc(req, func(v any) bool { return v == "$schema" })
	}
}
