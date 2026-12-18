package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

type presetGrantBody struct {
	Scope     string `json:"scope" example:"sites:deploy"`
	Kind      string `json:"kind" example:"site"`
	ID        string `json:"id" doc:"Resource ID; empty means the caller sets it with preset_resource_id"`
	Sensitive bool   `json:"sensitive" doc:"Whether the scope is sensitive"`
}

type presetBody struct {
	ID          string            `json:"id" example:"deploy-site"`
	Name        string            `json:"name" example:"Deploy one site"`
	Description string            `json:"description"`
	Grants      []presetGrantBody `json:"grants"`
}

type presetsOutput struct {
	Body struct {
		Presets []presetBody `json:"presets"`
	}
}

// scopeDescriptions explains every scope in plain language for the token form.
var scopeDescriptions = map[authz.Scope]string{
	authz.ScopeHostsRead:           "See hosts, access lists, networks, proxy profiles and the nginx status.",
	authz.ScopeHostsWrite:          "Create and change hosts, access lists and networks. Custom nginx snippets need hosts:snippets.",
	authz.ScopeCertsRead:           "See certificates, their expiry dates and the names of DNS credentials.",
	authz.ScopeCertsWrite:          "Request, upload and renew certificates and save DNS credentials.",
	authz.ScopeSitesRead:           "See static sites, their versions, release source status and deploy workflows.",
	authz.ScopeSitesDeploy:         "Upload, activate and roll back versions of static sites, create one-time upload URLs and check GitHub releases.",
	authz.ScopeSitesWrite:          "Create static sites and change their settings and GitHub release source.",
	authz.ScopeAppsRead:            "See apps, their versions, logs, resources and environment variables (names, and values that are not secret), runtimes and sandbox protections.",
	authz.ScopeAppsWrite:           "Create apps, change their settings and environment, start, stop and restart them, install runtimes.",
	authz.ScopeAppsDeploy:          "Upload, build, activate and roll back app versions and create one-time upload URLs.",
	authz.ScopeAnalyticsRead:       "See visitor numbers, requests and other traffic analytics.",
	authz.ScopeLogsRead:            "See error reports (grouped and raw), error spike incidents, blocked IP addresses, the error and scanner settings, CrowdSec status and decisions.",
	authz.ScopeScannerWrite:        "Block and unblock IP addresses and start a CrowdSec sync.",
	authz.ScopeUptimeRead:          "See uptime monitors, results, incidents, status pages and uptime settings.",
	authz.ScopeUptimeWrite:         "Create, change, pause and run uptime monitors, edit status pages and uptime settings.",
	authz.ScopeNotificationsWrite:  "Create and change notification channels and rules, send test messages and change notification settings.",
	authz.ScopeNotificationsRead:   "See notification channels (without secrets), rules and the notification history. The history includes login alerts with username, IP and browser.",
	authz.ScopeConfigExport:        "List, create and inspect backups, read backup settings and export the configuration as YAML without secrets.",
	authz.ScopeAuditRead:           "Read the audit log: who changed what and when.",
	authz.ScopeTokensRead:          "See API tokens and presets, OIDC links and OAuth clients. Token secrets are never shown.",
	authz.ScopeMetricsRead:         "Read Prometheus metrics from /metrics.",
	authz.ScopeHostsSnippets:       "Read and write raw nginx snippets and see the full nginx config (full admin access).",
	authz.ScopeHostsDelete:         "Delete hosts, access lists and networks.",
	authz.ScopeCertsDelete:         "Delete certificates and DNS credentials.",
	authz.ScopeSitesDelete:         "Delete static sites and their versions.",
	authz.ScopeAppsDelete:          "Delete apps, app versions and runtimes.",
	authz.ScopeNotificationsDelete: "Delete notification channels and rules.",
	authz.ScopeUptimeDelete:        "Delete uptime monitors and status pages.",
	authz.ScopeSecretsRead:         "Read stored secrets in plain text. Not used yet (planned feature).",
	authz.ScopeConfigExportSecrets: "Download backups and export the configuration as YAML including secrets (DNS credentials, private keys, password hashes, snippets).",
	authz.ScopeTokensWrite:         "Create and revoke API tokens. A new token never gets more than the token or user that creates it.",
	authz.ScopeSettingsWrite:       "Change analytics settings, proxy profiles, the admin host and stream hosts.",
}

type scopeBody struct {
	Scope       string `json:"scope" example:"hosts:read"`
	Sensitive   bool   `json:"sensitive" doc:"Whether the scope is sensitive: it allows deleting, secrets, tokens, settings or full admin access; grant it only on purpose"`
	Description string `json:"description" doc:"What the scope allows, in plain language"`
}

type scopesOutput struct {
	Body struct {
		Scopes []scopeBody `json:"scopes" doc:"Every scope, normal ones first"`
	}
}

type tokenBody struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	CreatedBy        string           `json:"created_by" doc:"ID of the user who created the token"`
	CreatedAt        time.Time        `json:"created_at"`
	ExpiresAt        *time.Time       `json:"expires_at,omitempty"`
	LastUsedAt       *time.Time       `json:"last_used_at,omitempty"`
	LastUsedIP       string           `json:"last_used_ip,omitempty"`
	Grants           []grantBody      `json:"grants"`
	Kind             string           `json:"kind" enum:"api,oauth" doc:"api = created here; oauth = granted to an MCP client through OAuth"`
	OAuthClient      *oauthClientBody `json:"oauth_client,omitempty" doc:"The client of an oauth grant"`
	OAuthRedirectURI string           `json:"oauth_redirect_uri,omitempty" doc:"oauth grants: the redirect URI the admin approved; empty for grants approved before v1.1"`
}

type oauthClientBody struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	RedirectHost string `json:"redirect_host" doc:"Host of the client's first redirect URI"`
}

type tokensOutput struct {
	Body struct {
		Tokens []tokenBody `json:"tokens"`
	}
}

type createTokenInput struct {
	clientInfo
	Body struct {
		Name             string      `json:"name" minLength:"1" maxLength:"100" example:"deploy shop"`
		ExpiresAt        *time.Time  `json:"expires_at,omitempty" doc:"Token stops working at this time; omit for no expiry"`
		Grants           []grantBody `json:"grants,omitempty" doc:"Explicit grants; send either grants or preset"`
		Preset           string      `json:"preset,omitempty" example:"deploy-site" doc:"ID of a preset from GET /api/v1/tokens/presets"`
		PresetResourceID string      `json:"preset_resource_id,omitempty" example:"shop" doc:"Resource ID the preset applies to; required for deploy-site (site ID) and deploy-app (app ID)"`
	}
}

type createTokenOutput struct {
	Body struct {
		Token   string      `json:"token" doc:"The token. Shown only once."`
		ID      string      `json:"id"`
		Name    string      `json:"name"`
		Grants  []grantBody `json:"grants"`
		Warning string      `json:"warning" example:"This token is shown only once."`
	}
}

type tokenIDInput struct {
	clientInfo
	ID string `path:"id" doc:"Token ID"`
}

func grantBodies(grants []authz.Grant) []grantBody {
	out := make([]grantBody, 0, len(grants))
	for _, g := range grants {
		out = append(out, grantBody{Scope: string(g.Scope), Kind: string(g.Kind), ID: g.ID})
	}
	return out
}

// grantsFromRequest returns the grants of a create request, either the explicit
// ones or the ones of the chosen preset.
func grantsFromRequest(grants []grantBody, preset, resourceID string) ([]authz.Grant, error) {
	if (len(grants) > 0) == (preset != "") {
		return nil, Err(http.StatusUnprocessableEntity, "grants_or_preset_required",
			"Send exactly one of \"grants\" and \"preset\".",
			"Send either an explicit \"grants\" list or a \"preset\" ID from GET /api/v1/tokens/presets.")
	}
	if preset == "" {
		out := make([]authz.Grant, 0, len(grants))
		for _, g := range grants {
			out = append(out, authz.Grant{Scope: authz.Scope(g.Scope), Kind: authz.ResourceKind(g.Kind), ID: g.ID})
		}
		return out, nil
	}
	for _, p := range authz.Presets {
		if p.ID != preset {
			continue
		}
		out := make([]authz.Grant, 0, len(p.Grants))
		for _, g := range p.Grants {
			if g.ID == "" {
				g.ID = resourceID
			}
			out = append(out, g)
		}
		return out, nil
	}
	return nil, Err(http.StatusUnprocessableEntity, "unknown_preset",
		"Unknown preset.", "Use one of the preset IDs from GET /api/v1/tokens/presets.")
}

func registerTokens(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "list-token-presets",
		Method:      http.MethodGet,
		Path:        "/api/v1/tokens/presets",
		Summary:     "List token presets",
		Tags:        []string{"tokens"},
	}, OpMeta{Scope: authz.ScopeTokensRead}, func(ctx context.Context, _ *struct{}) (*presetsOutput, error) {
		out := &presetsOutput{}
		out.Body.Presets = make([]presetBody, 0, len(authz.Presets))
		for _, p := range authz.Presets {
			pb := presetBody{ID: p.ID, Name: p.Name, Description: p.Description, Grants: make([]presetGrantBody, 0, len(p.Grants))}
			for _, g := range p.Grants {
				pb.Grants = append(pb.Grants, presetGrantBody{
					Scope: string(g.Scope), Kind: string(g.Kind), ID: g.ID, Sensitive: authz.IsSensitive(g.Scope)})
			}
			out.Body.Presets = append(out.Body.Presets, pb)
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-token-scopes",
		Method:      http.MethodGet,
		Path:        "/api/v1/tokens/scopes",
		Summary:     "List all token scopes with descriptions",
		Tags:        []string{"tokens"},
	}, OpMeta{Scope: authz.ScopeTokensRead}, func(ctx context.Context, _ *struct{}) (*scopesOutput, error) {
		out := &scopesOutput{}
		out.Body.Scopes = make([]scopeBody, 0, len(authz.AllScopes))
		for _, s := range authz.AllScopes {
			out.Body.Scopes = append(out.Body.Scopes, scopeBody{
				Scope: string(s), Sensitive: authz.IsSensitive(s), Description: scopeDescriptions[s]})
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-tokens",
		Method:      http.MethodGet,
		Path:        "/api/v1/tokens",
		Summary:     "List API tokens",
		Description: "Revoked tokens are not listed. Secrets are never returned.",
		Tags:        []string{"tokens"},
	}, OpMeta{Scope: authz.ScopeTokensRead}, func(ctx context.Context, _ *struct{}) (*tokensOutput, error) {
		tokens, err := d.Tokens.List(ctx)
		if err != nil {
			d.Log.Error("list tokens", "error", err)
			return nil, internalError()
		}
		oauthClients, err := d.oauthClientBodies(ctx)
		if err != nil {
			d.Log.Error("list oauth clients", "error", err)
			return nil, internalError()
		}
		out := &tokensOutput{}
		out.Body.Tokens = make([]tokenBody, 0, len(tokens))
		for _, t := range tokens {
			out.Body.Tokens = append(out.Body.Tokens, tokenBody{
				ID: t.ID, Name: t.Name, CreatedBy: t.CreatedBy, CreatedAt: t.CreatedAt,
				ExpiresAt: t.ExpiresAt, LastUsedAt: t.LastUsedAt, LastUsedIP: t.LastUsedIP,
				Grants: grantBodies(t.Grants), Kind: t.Kind, OAuthClient: oauthClients[t.OAuthClientID],
				OAuthRedirectURI: t.OAuthRedirectURI,
			})
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID:   "create-token",
		Method:        http.MethodPost,
		Path:          "/api/v1/tokens",
		Summary:       "Create an API token",
		Description:   "The token is in the response and is never shown again. A token can only get grants the caller has.",
		Tags:          []string{"tokens"},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: authz.ScopeTokensWrite}, func(ctx context.Context, in *createTokenInput) (*createTokenOutput, error) {
		p, _ := authz.FromContext(ctx)
		grants, err := grantsFromRequest(in.Body.Grants, in.Body.Preset, in.Body.PresetResourceID)
		if err != nil {
			return nil, err
		}
		plain, tok, err := d.Tokens.Create(ctx, p, in.Body.Name, grants, in.Body.ExpiresAt)
		switch {
		case errors.Is(err, authz.ErrUnknownScope):
			return nil, Err(http.StatusUnprocessableEntity, "unknown_scope",
				"A grant has an unknown scope.", "Use scope names from GET /api/v1/tokens/presets or the API docs.")
		case errors.Is(err, authz.ErrNoGrants):
			return nil, Err(http.StatusUnprocessableEntity, "no_grants",
				"A token needs at least one grant.", "Send at least one grant or a preset.")
		case errors.Is(err, authz.ErrInvalidGrant):
			return nil, Err(http.StatusUnprocessableEntity, "invalid_grant",
				"A grant has an unknown resource kind or an empty resource ID.",
				"Use kind \"*\", \"host\", \"site\" or \"app\" with a non-empty id; for the deploy-site and deploy-app presets set preset_resource_id to the site or app ID.")
		case errors.Is(err, authz.ErrGrantExceedsOwn):
			return nil, Err(http.StatusForbidden, "grant_exceeds_own",
				"The token would get grants that the caller does not have.", "Only request grants that your own credentials include.")
		case errors.Is(err, authz.ErrExpiryRequired):
			return nil, Err(http.StatusUnprocessableEntity, "expiry_required",
				"A token created with an API token needs an expiry.", "Set \"expires_at\".")
		case errors.Is(err, authz.ErrExpiryExceedsParent):
			return nil, Err(http.StatusUnprocessableEntity, "expiry_exceeds_parent",
				"The expiry is later than the expiry of the API token that creates it.",
				"Set \"expires_at\" no later than the expiry of your own token.")
		case errors.Is(err, authz.ErrExpiryInPast):
			return nil, Err(http.StatusUnprocessableEntity, "expiry_in_past",
				"The expiry is in the past.", "Set \"expires_at\" to a time in the future.")
		case err != nil:
			d.Log.Error("create token", "error", err)
			return nil, internalError()
		}
		d.record(ctx, p, in.ip, "token.created", "token", tok.ID, map[string]any{"id": tok.ID, "name": tok.Name})
		out := &createTokenOutput{}
		out.Body.Token = plain
		out.Body.ID = tok.ID
		out.Body.Name = tok.Name
		out.Body.Grants = grantBodies(tok.Grants)
		out.Body.Warning = "This token is shown only once."
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID:   "revoke-token",
		Method:        http.MethodDelete,
		Path:          "/api/v1/tokens/{id}",
		Summary:       "Revoke an API token",
		Tags:          []string{"tokens"},
		DefaultStatus: http.StatusNoContent,
	}, OpMeta{Scope: authz.ScopeTokensWrite}, func(ctx context.Context, in *tokenIDInput) (*struct{}, error) {
		p, _ := authz.FromContext(ctx)
		// The name is for the audit entry; the grants bound the revoke: a caller
		// cannot revoke a token that has more than the caller has.
		tokens, err := d.Tokens.List(ctx)
		if err != nil {
			d.Log.Error("revoke token", "error", err)
			return nil, internalError()
		}
		name := ""
		for _, t := range tokens {
			if t.ID != in.ID {
				continue
			}
			name = t.Name
			for _, g := range t.Grants {
				if !p.Covers(g) {
					return nil, Err(http.StatusForbidden, "grant_exceeds_own",
						"This token has grants that you do not have.",
						"Revoke it with a session or a token that has all of its grants.")
				}
			}
		}
		err = d.Tokens.Revoke(ctx, in.ID)
		if errors.Is(err, authz.ErrTokenNotFound) {
			return nil, Err(http.StatusNotFound, "token_not_found",
				"No token with this ID.", "List tokens with GET /api/v1/tokens to find the ID.")
		}
		if err != nil {
			d.Log.Error("revoke token", "error", err)
			return nil, internalError()
		}
		d.record(ctx, p, in.ip, "token.revoked", "token", in.ID, map[string]any{"id": in.ID, "name": name})
		return nil, nil
	})
}

// oauthClientBodies loads the OAuth clients by ID for the token list.
func (d Deps) oauthClientBodies(ctx context.Context) (map[string]*oauthClientBody, error) {
	rows, err := d.Store.DB.QueryContext(ctx, "SELECT id, name, redirect_uris FROM oauth_clients")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*oauthClientBody{}
	for rows.Next() {
		var b oauthClientBody
		var uris string
		if err := rows.Scan(&b.ID, &b.Name, &uris); err != nil {
			return nil, err
		}
		var list []string
		if json.Unmarshal([]byte(uris), &list) == nil && len(list) > 0 {
			if u, err := url.Parse(list[0]); err == nil {
				b.RedirectHost = u.Host
			}
		}
		out[b.ID] = &b
	}
	return out, rows.Err()
}
