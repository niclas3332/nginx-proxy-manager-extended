package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/oauth"
)

type oauthRequestClient struct {
	ID            string `json:"id" doc:"Client ID: a UUID for a registered client, the https URL of its metadata document otherwise"`
	Kind          string `json:"kind" enum:"dcr,cimd,confidential" doc:"dcr = registered itself (name not verified), cimd = client metadata document at the client's own URL, confidential = created by an admin in npme, with a client secret"`
	Name          string `json:"name" doc:"Client name, given by the client and never verified (also for kind cimd)"`
	VerifiedHost  string `json:"verified_host" example:"client.example.com" doc:"Host of the client's metadata document URL (kind cimd), the only verified part of the client; empty for kind dcr"`
	ClientURI     string `json:"client_uri" doc:"Home page given by the client; empty when none"`
	RedirectURI   string `json:"redirect_uri" doc:"Where the browser goes after the decision"`
	RedirectHost  string `json:"redirect_host" example:"127.0.0.1:33418" doc:"Host of the redirect URI (the scheme for native app schemes)"`
	LocalhostOnly bool   `json:"localhost_only" doc:"Every redirect URI of the client is on this computer: approve only a connection you started here"`
}

type oauthRequestOutput struct {
	Body struct {
		ID                string             `json:"id"`
		Client            oauthRequestClient `json:"client"`
		Resource          string             `json:"resource" example:"https://npme.example.com/mcp" doc:"The resource the grant is for (the MCP endpoint)"`
		RequestedScopes   []string           `json:"requested_scopes" doc:"npme scopes the client asked for"`
		UnknownScopes     []string           `json:"unknown_scopes" doc:"Other scope values the client asked for; they are ignored"`
		PreselectedScopes []string           `json:"preselected_scopes" doc:"Scopes ticked by default: the requested normal scopes (sensitive ones never), or the AI agent preset when no npme scope was requested"`
		ExpiresAt         time.Time          `json:"expires_at" doc:"The request must be decided before this time"`
	}
}

type oauthRequestIDInput struct {
	clientInfo
	ID string `path:"id" maxLength:"64" doc:"Authorization request ID (from /oauth/consent?request=)"`
}

type approveOAuthRequestInput struct {
	clientInfo
	ID   string `path:"id" maxLength:"64" doc:"Authorization request ID"`
	Body struct {
		Scopes        []string `json:"scopes" minItems:"1" maxItems:"64" example:"[\"hosts:read\"]" doc:"Scopes of the grant, on all resources; only scopes you have yourself"`
		ExpiresInDays int      `json:"expires_in_days" minimum:"1" maximum:"365" example:"90" doc:"Lifetime of the grant in days"`
	}
}

type oauthRedirectOutput struct {
	Body struct {
		RedirectTo string `json:"redirect_to" doc:"The client's redirect URI with the answer; open it in the browser (window.location.assign)"`
	}
}

// OAuthSettingsBody are the OAuth settings plus the URLs MCP clients use.
type OAuthSettingsBody struct {
	Enabled                 bool     `json:"enabled" doc:"MCP clients can connect with OAuth; off answers 404 on every OAuth endpoint and refuses every OAuth access token"`
	DynamicRegistration     bool     `json:"dynamic_registration" doc:"Clients may register themselves (RFC 7591, for older MCP clients)"`
	ClientMetadataDocuments bool     `json:"client_metadata_documents" doc:"Clients may identify themselves by the https URL of a client metadata document"`
	Issuer                  string   `json:"issuer" example:"https://npme.example.com" doc:"Issuer (the admin origin); empty without an admin host"`
	MCPURL                  string   `json:"mcp_url" example:"https://npme.example.com/mcp" doc:"URL to enter in the MCP client; empty without an admin host"`
	MCPCORSOrigins          []string `json:"mcp_cors_origins" doc:"Browser origins that may call /mcp cross-origin with a Bearer token (MCP Inspector in direct mode); empty = off"`
}

type oauthSettingsOutput struct {
	Body OAuthSettingsBody
}

type updateOAuthSettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the settings without saving them"`
	Body   struct {
		Enabled                 bool     `json:"enabled"`
		DynamicRegistration     bool     `json:"dynamic_registration"`
		ClientMetadataDocuments bool     `json:"client_metadata_documents"`
		MCPCORSOrigins          []string `json:"mcp_cors_origins,omitempty" maxItems:"20" example:"[\"http://localhost:6274\"]" doc:"Browser origins (exactly scheme://host[:port]) that may call /mcp cross-origin: /mcp answers their CORS preflight and sends Access-Control-Allow-Origin, never credentials (Bearer only). Omitted or empty = off. Any page of a listed origin can then call /mcp with a token it holds."`
	}
}

type updateOAuthSettingsOutput struct {
	Body struct {
		OAuthSettingsBody
		DryRun bool `json:"dry_run"`
	}
}

type oauthClientItem struct {
	ID            string     `json:"id" doc:"Client ID: a UUID for a registered client, the https URL of its metadata document otherwise"`
	Kind          string     `json:"kind" enum:"dcr,cimd,confidential" doc:"dcr = registered itself, cimd = client metadata document, confidential = created in npme with a client secret"`
	Name          string     `json:"name" doc:"Client name, given by the client and never verified"`
	VerifiedHost  string     `json:"verified_host" doc:"Host of the client's metadata document URL (kind cimd), the only verified part; empty for kind dcr"`
	ClientURI     string     `json:"client_uri"`
	RedirectURIs  []string   `json:"redirect_uris"`
	RedirectHosts []string   `json:"redirect_hosts"`
	CreatedAt     time.Time  `json:"created_at"`
	LastUsedAt    *time.Time `json:"last_used_at" nullable:"true" doc:"Last token request of the client; null when never used"`
	ActiveGrants  int        `json:"active_grants" doc:"OAuth grants of the client that are neither revoked nor expired"`
}

func oauthClientItemOf(c oauth.Client) oauthClientItem {
	b := oauthClientItem{ID: c.ID, Kind: c.Kind, Name: c.Name, VerifiedHost: c.VerifiedHost(), ClientURI: c.ClientURI,
		RedirectURIs: c.RedirectURIs, RedirectHosts: oauth.RedirectHosts(c.RedirectURIs), CreatedAt: c.CreatedAt,
		ActiveGrants: c.ActiveGrants}
	if b.RedirectURIs == nil {
		b.RedirectURIs = []string{}
	}
	if !c.LastUsedAt.IsZero() {
		t := c.LastUsedAt
		b.LastUsedAt = &t
	}
	return b
}

type oauthClientsOutput struct {
	Body struct {
		Clients []oauthClientItem `json:"clients"`
	}
}

type oauthClientIDInput struct {
	clientInfo
	ID     string `path:"id" maxLength:"2048" doc:"Client ID (path-escaped: metadata document IDs are URLs)"`
	DryRun bool   `query:"dry_run" doc:"Check the deletion without deleting"`
}

type createOAuthClientInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the client without creating it (no secret)"`
	Body   struct {
		Name         string   `json:"name" minLength:"1" maxLength:"100" example:"Team agent" doc:"Name of the client, shown on the consent page and the Tokens page"`
		RedirectURIs []string `json:"redirect_uris" minItems:"1" maxItems:"10" example:"[\"https://agent.example.com/oauth/callback\"]" doc:"Allowed redirect URIs: https, http on localhost, or a native app scheme, without a fragment"`
	}
}

type createOAuthClientOutput struct {
	Body struct {
		Client       oauthClientItem `json:"client"`
		ClientSecret string          `json:"client_secret" doc:"The client secret; shown only in this answer (npme stores its SHA-256). The client sends it with client_secret_basic or client_secret_post. Empty on a dry run."`
		DryRun       bool            `json:"dry_run"`
	}
}

type deleteOAuthClientOutput struct {
	Body struct {
		Client        oauthClientItem `json:"client"`
		RevokedGrants int             `json:"revoked_grants" doc:"Grants of the client that were (dry run: would be) revoked"`
		DryRun        bool            `json:"dry_run"`
	}
}

func oauthUnavailable() error {
	return Err(http.StatusConflict, "oauth_unavailable", "OAuth is not available here.",
		"Open npme through its admin domain; an admin turns OAuth on under Settings.")
}

func oauthRequestMissing() error {
	return Err(http.StatusNotFound, "oauth_request_missing", "The authorization request does not exist, expired or was already decided.",
		"Start the connection again in the MCP client; a request is valid for 10 minutes and can be decided once.")
}

// oauthReady returns nil when the consent operations can run: OAuth is on and the request came through the admin host.
func (d Deps) oauthReady(ctx context.Context) error {
	if d.OAuth == nil {
		return oauthUnavailable()
	}
	if _, ok := AdminOrigin(ctx); !ok || !d.OAuth.Enabled(ctx) {
		return oauthUnavailable()
	}
	return nil
}

// oauthIssuer returns the admin origin of this request, else the origin of the enabled admin host's first domain,
// else "".
func (d Deps) oauthIssuer(ctx context.Context) (string, error) {
	if origin, ok := AdminOrigin(ctx); ok {
		return origin, nil
	}
	if d.Proxy != nil {
		list, err := d.Proxy.ListHosts(ctx)
		if err != nil {
			return "", err
		}
		for _, h := range list {
			if h.Kind == hosts.KindAdmin && h.Enabled && len(h.Domains) > 0 {
				return "https://" + h.Domains[0], nil
			}
		}
	}
	return "", nil
}

func (d Deps) oauthSettingsBody(ctx context.Context, s oauth.Settings) (OAuthSettingsBody, error) {
	b := OAuthSettingsBody{Enabled: s.Enabled, DynamicRegistration: s.DynamicRegistration, ClientMetadataDocuments: s.ClientMetadataDocuments,
		MCPCORSOrigins: s.MCPCORSOrigins}
	if b.MCPCORSOrigins == nil {
		b.MCPCORSOrigins = []string{}
	}
	issuer, err := d.oauthIssuer(ctx)
	if err != nil {
		return OAuthSettingsBody{}, err
	}
	if issuer != "" {
		b.Issuer, b.MCPURL = issuer, issuer+oauth.ResourcePath
	}
	return b, nil
}

// preselectedScopes are the requested normal scopes the approver has, or the AI agent preset when no npme scope was
// requested (Ruling 18). Sensitive scopes are never ticked in advance.
func preselectedScopes(requested []string, approver authz.Principal) []string {
	var cand []authz.Scope
	if len(requested) == 0 {
		for _, p := range authz.Presets {
			if p.ID == "ai-agent" {
				for _, g := range p.Grants {
					cand = append(cand, g.Scope)
				}
			}
		}
	} else {
		for _, r := range requested {
			cand = append(cand, authz.Scope(r))
		}
	}
	out := []string{}
	for _, sc := range cand {
		if !authz.IsSensitive(sc) && approver.Covers(authz.Grant{Scope: sc, Kind: authz.KindAll, ID: "*"}) && !slices.Contains(out, string(sc)) {
			out = append(out, string(sc))
		}
	}
	return out
}

func registerOAuth(h huma.API, d Deps) {
	const tag = "oauth"

	Register(h, huma.Operation{
		OperationID: "get-oauth-request", Method: http.MethodGet, Path: "/api/v1/oauth/requests/{id}",
		Summary: "Get a pending OAuth authorization request", Tags: []string{tag},
		Description: "For the consent page: the client, the requested scopes and the scopes ticked by default. Only for a logged-in " +
			"user through the admin host (else 409 oauth_unavailable). Errors: 404 oauth_request_missing.",
	}, OpMeta{SessionOnly: true}, func(ctx context.Context, in *oauthRequestIDInput) (*oauthRequestOutput, error) {
		if err := d.oauthReady(ctx); err != nil {
			return nil, err
		}
		r, ok := d.OAuth.Request(in.ID)
		if !ok {
			return nil, oauthRequestMissing()
		}
		p, _ := authz.FromContext(ctx)
		out := &oauthRequestOutput{}
		b := &out.Body
		b.ID, b.Resource, b.ExpiresAt = r.ID, r.Resource, r.ExpiresAt.UTC()
		b.Client = oauthRequestClient{ID: r.Client.ID, Kind: r.Client.Kind, Name: r.Client.Name, VerifiedHost: r.Client.VerifiedHost(),
			ClientURI: r.Client.ClientURI, RedirectURI: r.RedirectURI, RedirectHost: oauth.RedirectHost(r.RedirectURI),
			LocalhostOnly: oauth.LocalhostOnly(r.Client.RedirectURIs)}
		b.RequestedScopes, b.UnknownScopes = append([]string{}, r.Requested...), append([]string{}, r.Unknown...)
		b.PreselectedScopes = preselectedScopes(r.Requested, p)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "approve-oauth-request", Method: http.MethodPost, Path: "/api/v1/oauth/requests/{id}/approve",
		Summary: "Approve a pending OAuth authorization request", Tags: []string{tag},
		Description: "Grants the client the chosen scopes on all resources for the chosen number of days and returns the client's " +
			"redirect URI with the authorization code. The grant (a token of kind oauth on the Tokens page) is created when the client " +
			"exchanges the code. Only scopes you have yourself (403 grant_exceeds_own). Errors: 404 oauth_request_missing, 409 " +
			"oauth_grant_limit (100 active OAuth grants), 409 oauth_unavailable.",
	}, OpMeta{SessionOnly: true}, func(ctx context.Context, in *approveOAuthRequestInput) (*oauthRedirectOutput, error) {
		if err := d.oauthReady(ctx); err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
		scopes := make([]authz.Scope, len(in.Body.Scopes))
		for i, sc := range in.Body.Scopes {
			scopes[i] = authz.Scope(sc)
		}
		to, err := d.OAuth.Approve(ctx, in.ID, p, scopes, in.Body.ExpiresInDays, in.ip)
		var verr *hosts.ValidationError
		switch {
		case errors.As(err, &verr):
			return nil, invalidAnalyticsInput(verr.Field, verr.Reason)
		case errors.Is(err, oauth.ErrRequestMissing):
			return nil, oauthRequestMissing()
		case errors.Is(err, oauth.ErrGrantLimit):
			return nil, Err(http.StatusConflict, "oauth_grant_limit", "There are already 100 active OAuth grants.",
				"Revoke OAuth grants that are no longer used on the Tokens page, then approve again.")
		case errors.Is(err, authz.ErrGrantExceedsOwn):
			return nil, Err(http.StatusForbidden, "grant_exceeds_own",
				"The grant would get scopes that you do not have.", "Only choose scopes that your own account has.")
		case err != nil:
			d.Log.Error("approve oauth request", "error", err)
			return nil, internalError()
		}
		out := &oauthRedirectOutput{}
		out.Body.RedirectTo = to
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "deny-oauth-request", Method: http.MethodPost, Path: "/api/v1/oauth/requests/{id}/deny",
		Summary: "Deny a pending OAuth authorization request", Tags: []string{tag},
		Description: "Returns the client's redirect URI with error=access_denied. Recorded in the audit log as oauth.grant_denied. " +
			"Errors: 404 oauth_request_missing, 409 oauth_unavailable.",
	}, OpMeta{SessionOnly: true}, func(ctx context.Context, in *oauthRequestIDInput) (*oauthRedirectOutput, error) {
		if err := d.oauthReady(ctx); err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
		to, err := d.OAuth.Deny(ctx, in.ID, p, in.ip)
		if errors.Is(err, oauth.ErrRequestMissing) {
			return nil, oauthRequestMissing()
		}
		if err != nil {
			d.Log.Error("deny oauth request", "error", err)
			return nil, internalError()
		}
		out := &oauthRedirectOutput{}
		out.Body.RedirectTo = to
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-oauth-settings", Method: http.MethodGet, Path: "/api/v1/settings/oauth",
		Summary: "Get the OAuth settings", Tags: []string{"settings"},
		Description: "Whether MCP clients can connect with OAuth, which client registrations are allowed, and the issuer and MCP URL " +
			"(empty without an admin host: OAuth works only through the admin domain).",
	}, OpMeta{Scope: authz.ScopeTokensRead}, func(ctx context.Context, _ *struct{}) (*oauthSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeTokensRead); err != nil {
			return nil, err
		}
		if d.OAuth == nil {
			return nil, oauthUnavailable()
		}
		s, err := d.OAuth.Settings(ctx)
		var body OAuthSettingsBody
		if err == nil {
			body, err = d.oauthSettingsBody(ctx, s)
		}
		if err != nil {
			d.Log.Error("get oauth settings", "error", err)
			return nil, internalError()
		}
		return &oauthSettingsOutput{Body: body}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-oauth-settings", Method: http.MethodPut, Path: "/api/v1/settings/oauth",
		Summary: "Change the OAuth settings", Tags: []string{"settings"},
		Description: "Replaces the OAuth settings. Turning OAuth off refuses every OAuth access token at once; the grants stay listed " +
			"until they are revoked. mcp_cors_origins (MCP browser mode) is independent of OAuth: it also covers API tokens. " +
			"With dry_run=true it only validates. Recorded in the audit log as settings.oauth_updated.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateOAuthSettingsInput) (*updateOAuthSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		if d.OAuth == nil {
			return nil, oauthUnavailable()
		}
		origins, err := oauth.NormalizeCORSOrigins(in.Body.MCPCORSOrigins)
		var verr *hosts.ValidationError
		if errors.As(err, &verr) {
			return nil, invalidAnalyticsInput(verr.Field, verr.Reason)
		}
		after := oauth.Settings{Enabled: in.Body.Enabled, DynamicRegistration: in.Body.DynamicRegistration,
			ClientMetadataDocuments: in.Body.ClientMetadataDocuments, MCPCORSOrigins: origins}
		if !in.DryRun {
			before, err := d.OAuth.SetSettings(ctx, after)
			if err != nil {
				d.Log.Error("update oauth settings", "error", err)
				return nil, internalError()
			}
			p, _ := authz.FromContext(ctx)
			d.record(ctx, p, in.ip, "settings.oauth_updated", "settings", "oauth", map[string]any{"before": before, "after": after})
		}
		body, err := d.oauthSettingsBody(ctx, after)
		if err != nil {
			d.Log.Error("update oauth settings: read back", "error", err)
			return nil, internalError()
		}
		out := &updateOAuthSettingsOutput{}
		out.Body.OAuthSettingsBody, out.Body.DryRun = body, in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-oauth-clients", Method: http.MethodGet, Path: "/api/v1/oauth/clients",
		Summary: "List the OAuth clients", Tags: []string{tag},
		Description: "Clients that registered themselves, clients created in npme (kind confidential) and clients with a metadata document that got a grant, oldest first.",
	}, OpMeta{Scope: authz.ScopeTokensRead}, func(ctx context.Context, _ *struct{}) (*oauthClientsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeTokensRead); err != nil {
			return nil, err
		}
		out := &oauthClientsOutput{}
		out.Body.Clients = []oauthClientItem{}
		if d.OAuth == nil {
			return out, nil
		}
		list, err := d.OAuth.Clients(ctx)
		if err != nil {
			d.Log.Error("list oauth clients", "error", err)
			return nil, internalError()
		}
		for _, c := range list {
			out.Body.Clients = append(out.Body.Clients, oauthClientItemOf(c))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-oauth-client", Method: http.MethodPost, Path: "/api/v1/oauth/clients",
		Summary: "Create a confidential OAuth client", Tags: []string{tag}, DefaultStatus: http.StatusCreated,
		Description: "Registers a client with a client secret (for MCP clients that run on a server and keep a secret). The answer " +
			"has the client_id and the client_secret, which is never shown again. The client still needs PKCE and the admin's " +
			"approval on the consent page; at the token endpoint it authenticates with client_secret_basic or client_secret_post. " +
			"Errors: 422 invalid_input. Recorded in the audit log as oauth.client_created (never the secret).",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *createOAuthClientInput) (*createOAuthClientOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		if d.OAuth == nil {
			return nil, oauthUnavailable()
		}
		c, secret, err := d.OAuth.CreateClient(ctx, in.Body.Name, in.Body.RedirectURIs, in.DryRun)
		var verr *hosts.ValidationError
		switch {
		case errors.As(err, &verr):
			return nil, invalidAnalyticsInput(verr.Field, verr.Reason)
		case err != nil:
			d.Log.Error("create oauth client", "error", err)
			return nil, internalError()
		}
		if !in.DryRun {
			p, _ := authz.FromContext(ctx)
			d.record(ctx, p, in.ip, "oauth.client_created", "oauth_client", c.ID, map[string]any{"client_id": c.ID,
				"client_name": c.Name, "redirect_hosts": oauth.RedirectHosts(c.RedirectURIs)})
		}
		out := &createOAuthClientOutput{}
		out.Body.Client, out.Body.ClientSecret, out.Body.DryRun = oauthClientItemOf(c), secret, in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-oauth-client", Method: http.MethodDelete, Path: "/api/v1/oauth/clients/{id}",
		Summary: "Delete an OAuth client", Tags: []string{tag},
		Description: "Deletes the client and revokes all its grants and tokens; the client can connect again only after a new approval. " +
			"Errors: 404 not_found, 403 grant_exceeds_own (an active grant of the client has permissions the caller does not have). " +
			"Recorded in the audit log as oauth.client_deleted.",
	}, OpMeta{Scope: authz.ScopeTokensWrite}, func(ctx context.Context, in *oauthClientIDInput) (*deleteOAuthClientOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeTokensWrite); err != nil {
			return nil, err
		}
		notFound := Err(http.StatusNotFound, "not_found", "The OAuth client does not exist.",
			"List the clients with GET /api/v1/oauth/clients; path-escape client IDs that are URLs.")
		if d.OAuth == nil {
			return nil, notFound
		}
		list, err := d.OAuth.Clients(ctx)
		if err != nil {
			d.Log.Error("delete oauth client: list", "error", err)
			return nil, internalError()
		}
		i := slices.IndexFunc(list, func(c oauth.Client) bool { return c.ID == in.ID })
		if i < 0 {
			return nil, notFound
		}
		// Like revoke-token: a caller cannot revoke a grant that has more than the caller has. The check here serves
		// the dry run; DeleteClient repeats it in the transaction of the delete.
		p, _ := authz.FromContext(ctx)
		exceeds := func() error {
			return Err(http.StatusForbidden, "grant_exceeds_own", "A grant of this client has permissions that you do not have.",
				"Delete the client with a session or a token that has all permissions of its grants (see GET /api/v1/tokens).")
		}
		tokens, err := d.Tokens.List(ctx)
		if err != nil {
			d.Log.Error("delete oauth client: list grants", "error", err)
			return nil, internalError()
		}
		now := d.Now()
		for _, t := range tokens {
			if t.Kind != authz.TokenKindOAuth || t.OAuthClientID != in.ID || (t.ExpiresAt != nil && !t.ExpiresAt.After(now)) {
				continue
			}
			for _, g := range t.Grants {
				if !p.Covers(g) {
					return nil, exceeds()
				}
			}
		}
		out := &deleteOAuthClientOutput{}
		out.Body.Client, out.Body.RevokedGrants, out.Body.DryRun = oauthClientItemOf(list[i]), list[i].ActiveGrants, in.DryRun
		if in.DryRun {
			return out, nil
		}
		revoked, err := d.OAuth.DeleteClient(ctx, in.ID, p.Covers)
		switch {
		case errors.Is(err, oauth.ErrClientNotFound):
			return nil, notFound
		case errors.Is(err, authz.ErrGrantExceedsOwn): // a grant created after the check above
			return nil, exceeds()
		case err != nil:
			d.Log.Error("delete oauth client", "error", err)
			return nil, internalError()
		}
		out.Body.RevokedGrants = revoked
		d.record(ctx, p, in.ip, "oauth.client_deleted", "oauth_client", in.ID,
			map[string]any{"client_id": in.ID, "revoked_grants": revoked})
		return out, nil
	})
}
