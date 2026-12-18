// Package authz defines scopes, resource grants, principals and API tokens.
package authz

import (
	"errors"
	"fmt"
)

type Scope string

const (
	ScopeHostsRead          Scope = "hosts:read"
	ScopeHostsWrite         Scope = "hosts:write"
	ScopeCertsRead          Scope = "certs:read"
	ScopeCertsWrite         Scope = "certs:write"
	ScopeSitesRead          Scope = "sites:read"
	ScopeSitesDeploy        Scope = "sites:deploy"
	ScopeSitesWrite         Scope = "sites:write"
	ScopeAppsRead           Scope = "apps:read"
	ScopeAppsWrite          Scope = "apps:write"
	ScopeAppsDeploy         Scope = "apps:deploy"
	ScopeAnalyticsRead      Scope = "analytics:read"
	ScopeLogsRead           Scope = "logs:read"
	ScopeScannerWrite       Scope = "scanner:write"
	ScopeUptimeRead         Scope = "uptime:read"
	ScopeUptimeWrite        Scope = "uptime:write"
	ScopeNotificationsWrite Scope = "notifications:write"
	ScopeNotificationsRead  Scope = "notifications:read"
	ScopeConfigExport       Scope = "config:export"
	ScopeAuditRead          Scope = "audit:read"
	ScopeTokensRead         Scope = "tokens:read"
	ScopeMetricsRead        Scope = "metrics:read"

	// Sensitive scopes.
	ScopeHostsSnippets       Scope = "hosts:snippets"
	ScopeHostsDelete         Scope = "hosts:delete"
	ScopeCertsDelete         Scope = "certs:delete"
	ScopeSitesDelete         Scope = "sites:delete"
	ScopeAppsDelete          Scope = "apps:delete"
	ScopeNotificationsDelete Scope = "notifications:delete"
	ScopeUptimeDelete        Scope = "uptime:delete"
	ScopeSecretsRead         Scope = "secrets:read"
	ScopeConfigExportSecrets Scope = "config:export-secrets"
	ScopeTokensWrite         Scope = "tokens:write"
	ScopeSettingsWrite       Scope = "settings:write"
)

var ErrUnknownScope = errors.New("unknown scope")

var normalScopes = []Scope{
	ScopeHostsRead, ScopeHostsWrite, ScopeCertsRead, ScopeCertsWrite,
	ScopeSitesRead, ScopeSitesDeploy, ScopeSitesWrite, ScopeAppsRead, ScopeAppsWrite,
	ScopeAppsDeploy, ScopeAnalyticsRead, ScopeLogsRead, ScopeScannerWrite, ScopeUptimeRead, ScopeUptimeWrite, ScopeNotificationsWrite,
	ScopeNotificationsRead, ScopeConfigExport, ScopeAuditRead, ScopeTokensRead, ScopeMetricsRead,
}

var sensitiveScopes = []Scope{
	ScopeHostsSnippets, ScopeHostsDelete, ScopeCertsDelete, ScopeSitesDelete,
	ScopeAppsDelete, ScopeNotificationsDelete, ScopeUptimeDelete, ScopeSecretsRead, ScopeConfigExportSecrets,
	ScopeTokensWrite, ScopeSettingsWrite,
}

// AllScopes lists every scope, normal ones first.
var AllScopes = append(append([]Scope{}, normalScopes...), sensitiveScopes...)

func IsSensitive(s Scope) bool {
	for _, x := range sensitiveScopes {
		if x == s {
			return true
		}
	}
	return false
}

func ParseScope(s string) (Scope, error) {
	for _, x := range AllScopes {
		if string(x) == s {
			return x, nil
		}
	}
	return "", fmt.Errorf("%w: %q", ErrUnknownScope, s)
}

type ResourceKind string

const (
	KindAll  ResourceKind = "*"
	KindHost ResourceKind = "host"
	KindSite ResourceKind = "site"
	KindApp  ResourceKind = "app"
)

// Grant allows one scope on a resource. Kind "*" means all resources;
// ID "*" means all resources of that kind.
type Grant struct {
	Scope Scope
	Kind  ResourceKind
	ID    string
}

type Preset struct {
	ID, Name, Description string
	Grants                []Grant
}

func grantsOnAll(scopes []Scope) []Grant {
	g := make([]Grant, 0, len(scopes))
	for _, s := range scopes {
		g = append(g, Grant{Scope: s, Kind: KindAll, ID: "*"})
	}
	return g
}

func fullAdminGrants() []Grant { return grantsOnAll(AllScopes) }

// Presets are the built-in grant templates. The grants of "deploy-site" and
// "deploy-app" have ID "" as a placeholder: the caller must set the site or app
// ID before use.
var Presets = []Preset{
	{
		ID:          "deploy-site",
		Name:        "Deploy one site",
		Description: "Deploy and read one static site and read its analytics. For GitHub Actions and npme deploy.",
		Grants: []Grant{
			{Scope: ScopeSitesDeploy, Kind: KindSite, ID: ""},
			{Scope: ScopeSitesRead, Kind: KindSite, ID: ""},
			{Scope: ScopeAnalyticsRead, Kind: KindSite, ID: ""},
		},
	},
	{
		ID:          "deploy-app",
		Name:        "Deploy one app",
		Description: "Deploy and read one app and read its analytics. For GitHub Actions and npme deploy --app.",
		Grants: []Grant{
			{Scope: ScopeAppsDeploy, Kind: KindApp, ID: ""},
			{Scope: ScopeAppsRead, Kind: KindApp, ID: ""},
			{Scope: ScopeAnalyticsRead, Kind: KindApp, ID: ""},
		},
	},
	{
		ID:          "analytics-readonly",
		Name:        "Analytics read-only",
		Description: "Read analytics, metrics, hosts and sites.",
		Grants:      grantsOnAll([]Scope{ScopeAnalyticsRead, ScopeMetricsRead, ScopeHostsRead, ScopeSitesRead}),
	},
	{
		ID:          "ai-agent",
		Name:        "AI agent",
		Description: "All non-sensitive scopes on all resources.",
		Grants:      grantsOnAll(normalScopes),
	},
	{
		ID:          "full-admin",
		Name:        "Full admin",
		Description: "All scopes, including sensitive ones, on all resources.",
		Grants:      fullAdminGrants(),
	},
}
