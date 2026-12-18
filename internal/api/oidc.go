package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sso"
)

const (
	oidcCookie       = "__Host-npme_oidc"
	oidcCallbackPath = "/api/v1/auth/oidc/callback"
	oidcFlowMaxAge   = 600 // seconds, like the flow (10 min)
	oidcTOTPMaxAge   = 300 // seconds, like the pending TOTP login (5 min)
	oidcPortNote     = "Add the port if you open npme on a port other than 443."
)

// oidcCookieFor is the flow cookie: SameSite Lax, because the IdP sends the browser back with a cross-site
// top-level GET (Ruling 4).
func oidcCookieFor(value string, maxAge int) http.Cookie {
	return http.Cookie{Name: oidcCookie, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode}
}

type oidcLoginInfoOutput struct {
	Body struct {
		Available   bool   `json:"available" doc:"True when OIDC is on and this request came through the admin host, where OIDC sign-in works"`
		DisplayName string `json:"display_name" example:"Single sign-on" doc:"Label of the sign-in button"`
		OIDCOnly    bool   `json:"oidc_only" doc:"True when sign-in with password and passkey is turned off: only the OIDC button works (through the admin host)"`
	}
}

type beginOIDCLoginInput struct {
	clientInfo
	Body struct {
		Next string `json:"next,omitempty" maxLength:"2048" example:"/hosts" doc:"In-app path to open after the sign-in; anything else means /"`
	}
}

type beginOIDCLinkInput struct {
	clientInfo
	Session string `cookie:"__Host-npme_session"`
}

type oidcRedirectOutput struct {
	SetCookie http.Cookie `header:"Set-Cookie"`
	Body      struct {
		RedirectTo string `json:"redirect_to" doc:"URL of the identity provider; open it in the browser (window.location.assign)"`
	}
}

type oidcCallbackInput struct {
	clientInfo
	Code             string `query:"code" doc:"Authorization code from the identity provider"`
	State            string `query:"state" doc:"State of the sign-in"`
	Iss              string `query:"iss" doc:"Issuer of the answer (RFC 9207); must equal the configured issuer when sent"`
	Error            string `query:"error" doc:"Error code from the identity provider"`
	ErrorDescription string `query:"error_description" doc:"Error text from the identity provider; never shown or stored"`
	Cookie           string `cookie:"__Host-npme_oidc"`
}

type oidcCallbackOutput struct {
	Location  string        `header:"Location"`
	SetCookie []http.Cookie `header:"Set-Cookie"`
}

type finishOIDCTOTPInput struct {
	clientInfo
	Cookie string `cookie:"__Host-npme_oidc"`
	Body   struct {
		TOTPCode string `json:"totp_code" maxLength:"16" example:"123456" doc:"Current TOTP code"`
	}
}

type oidcSessionOutput struct {
	SetCookie []http.Cookie `header:"Set-Cookie"`
	Body      struct {
		Username string `json:"username" example:"admin" doc:"Name of the logged-in user"`
	}
}

type oidcLinkBody struct {
	ID          string     `json:"id"`
	Issuer      string     `json:"issuer" example:"https://auth.example.com"`
	Subject     string     `json:"subject" doc:"Subject (sub) of the identity at the provider"`
	Label       string     `json:"label" example:"admin" doc:"Name of the identity at the provider, for display only (never used to find the account)"`
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at" nullable:"true" doc:"Last sign-in with this identity; null when never used"`
}

func oidcLinkBodyOf(l sso.Link) oidcLinkBody {
	b := oidcLinkBody{ID: l.ID, Issuer: l.Issuer, Subject: l.Subject, Label: l.Label, CreatedAt: l.CreatedAt}
	if !l.LastLoginAt.IsZero() {
		t := l.LastLoginAt
		b.LastLoginAt = &t
	}
	return b
}

type oidcLinksOutput struct {
	Body struct {
		Links []oidcLinkBody `json:"links"`
	}
}

type oidcLinkIDInput struct {
	clientInfo
	ID     string `path:"id" doc:"Link ID"`
	DryRun bool   `query:"dry_run" doc:"Check the deletion without deleting"`
}

type deleteOIDCLinkOutput struct {
	Body struct {
		Link   oidcLinkBody `json:"link"`
		DryRun bool         `json:"dry_run"`
	}
}

// OIDCSettingsBody is the provider config without the secret, plus the redirect URI to register at the provider.
type OIDCSettingsBody struct {
	Enabled         bool           `json:"enabled"`
	Issuer          string         `json:"issuer" example:"https://auth.example.com" doc:"Issuer URL of the provider (https); kept exactly as typed, also a trailing /"`
	ClientID        string         `json:"client_id"`
	DisplayName     string         `json:"display_name" example:"Single sign-on" doc:"Label of the sign-in button"`
	ClientSecretSet bool           `json:"client_secret_set" doc:"True when a client secret is stored; the secret is never returned"`
	OIDCOnly        bool           `json:"oidc_only" doc:"Sign-in with password and passkey is turned off (403 password_login_disabled); npme reset-admin turns it off again"`
	RequiredGroups  []string       `json:"required_groups" doc:"A sign-in needs one of these groups in the groups claim; empty = no check"`
	GroupsClaim     string         `json:"groups_claim" example:"groups" doc:"Claim of the ID token or userinfo answer that lists the groups"`
	RedirectURI     string         `json:"redirect_uri" doc:"Redirect URI to register at the provider; empty without an admin host"`
	RedirectURINote string         `json:"redirect_uri_note" doc:"Hint for the redirect URI; empty when it came from this request"`
	Links           []oidcLinkBody `json:"links" doc:"Identities linked to the account"`
}

type oidcSettingsOutput struct {
	Body OIDCSettingsBody
}

type updateOIDCSettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the settings (and run discovery when enabled) without saving them"`
	Body   struct {
		Enabled        bool     `json:"enabled" doc:"Show the sign-in button; saving with true loads the discovery document of the issuer"`
		Issuer         string   `json:"issuer" maxLength:"512" example:"https://auth.example.com" doc:"Issuer URL (https, no query); required when enabled"`
		ClientID       string   `json:"client_id" maxLength:"255" doc:"Client ID at the provider; required when enabled"`
		DisplayName    string   `json:"display_name,omitempty" maxLength:"40" example:"Authelia" doc:"Label of the sign-in button; empty means \"Single sign-on\""`
		ClientSecret   *string  `json:"client_secret,omitempty" maxLength:"1024" nullable:"true" doc:"Client secret: omitted or null keeps the stored one, \"\" removes it (public client with PKCE only), a value replaces it. Never returned."`
		OIDCOnly       bool     `json:"oidc_only,omitempty" doc:"Turn sign-in with password and passkey off. Needs enabled=true and an identity linked at this issuer (else 409 oidc_not_linked). API tokens keep working; npme reset-admin turns it off."`
		RequiredGroups []string `json:"required_groups,omitempty" maxItems:"20" doc:"Refuse the sign-in (oidc_group_missing) unless the groups claim of the ID token or userinfo answer has one of these groups (exact match). Omitted = no check. Groups give no separate rights: npme has one admin."`
		GroupsClaim    string   `json:"groups_claim,omitempty" maxLength:"128" example:"groups" doc:"Claim that lists the groups (a string, a list of strings, or an object whose keys are the groups); omitted = groups"`
	}
}

type updateOIDCSettingsOutput struct {
	Body struct {
		OIDCSettingsBody
		DeletedLinks int  `json:"deleted_links" doc:"Links of other issuers that were (dry run: would be) deleted"`
		DryRun       bool `json:"dry_run"`
	}
}

func oidcUnavailable(name string) error {
	if name == "" {
		name = sso.DefaultDisplayName
	}
	return Err(http.StatusConflict, "oidc_unavailable", "Sign-in with "+name+" is not available here.",
		"Open npme through its admin domain to sign in with "+name+"; an admin turns OIDC on under Settings.")
}

func oidcProviderError() error {
	return Err(http.StatusBadGateway, "oidc_provider_error", "The identity provider could not be reached.",
		"Try again later; if it persists, check the issuer under Settings and the server logs.")
}

func oidcStateInvalid() error {
	return Err(http.StatusUnauthorized, "oidc_state_invalid", "The sign-in expired or was already used.",
		"Start the sign-in with your identity provider again.")
}

// oidcReady returns the config when OIDC is usable for this request (admin request, configured, on).
func (d Deps) oidcReady(ctx context.Context) (sso.Config, string, error) {
	if d.SSO == nil {
		return sso.Config{}, "", oidcUnavailable("")
	}
	cfg, err := d.SSO.Config(ctx)
	if err != nil {
		d.Log.Error("load oidc settings", "error", err)
		return sso.Config{}, "", internalError()
	}
	origin, admin := AdminOrigin(ctx)
	if !admin || !cfg.Enabled {
		return sso.Config{}, "", oidcUnavailable(cfg.DisplayName)
	}
	return cfg, origin + oidcCallbackPath, nil
}

// oidcRedirectURI returns the redirect URI for the settings page: from the admin request, else from the first
// domain of the enabled admin host with a note about the port (Ruling 3).
func (d Deps) oidcRedirectURI(ctx context.Context) (uri, note string, err error) {
	if origin, ok := AdminOrigin(ctx); ok {
		return origin + oidcCallbackPath, "", nil
	}
	if d.Proxy != nil {
		list, err := d.Proxy.ListHosts(ctx)
		if err != nil {
			return "", "", err
		}
		for _, h := range list {
			if h.Kind == hosts.KindAdmin && h.Enabled && len(h.Domains) > 0 {
				return "https://" + h.Domains[0] + oidcCallbackPath, oidcPortNote, nil
			}
		}
	}
	return "", "Create an admin host first: sign-in with OIDC works only through the admin domain.", nil
}

func (d Deps) oidcSettings(ctx context.Context, cfg sso.Config) (OIDCSettingsBody, error) {
	b := OIDCSettingsBody{Enabled: cfg.Enabled, Issuer: cfg.Issuer, ClientID: cfg.ClientID, DisplayName: cfg.DisplayName,
		ClientSecretSet: cfg.SecretSet, OIDCOnly: cfg.OIDCOnly, RequiredGroups: cfg.RequiredGroups, GroupsClaim: cfg.GroupsClaim,
		Links: []oidcLinkBody{}}
	if b.RequiredGroups == nil {
		b.RequiredGroups = []string{}
	}
	var err error
	if b.RedirectURI, b.RedirectURINote, err = d.oidcRedirectURI(ctx); err != nil {
		return OIDCSettingsBody{}, err
	}
	links, err := d.SSO.Links(ctx)
	if err != nil {
		return OIDCSettingsBody{}, err
	}
	for _, l := range links {
		b.Links = append(b.Links, oidcLinkBodyOf(l))
	}
	return b, nil
}

// oidcErrorCode maps an error of the sso service to the callback error code and the audit reason.
func oidcErrorCode(err error) (code, reason string) {
	switch {
	case errors.Is(err, sso.ErrProvider):
		return "oidc_provider_error", "provider_error"
	case errors.Is(err, sso.ErrUnavailable):
		return "oidc_unavailable", "state_invalid"
	case errors.Is(err, sso.ErrGroupMissing):
		return "oidc_group_missing", "group_missing"
	}
	return "oidc_state_invalid", "state_invalid"
}

func registerOIDC(h huma.API, d Deps) {
	starts := &loginStartBudget{now: d.Now, starts: map[string][]time.Time{}}

	Register(h, huma.Operation{
		OperationID: "get-oidc-login-info", Method: http.MethodGet, Path: "/api/v1/auth/oidc",
		Summary: "Get whether sign-in with OIDC is offered", Tags: []string{"auth"},
	}, OpMeta{Public: true}, func(ctx context.Context, _ *struct{}) (*oidcLoginInfoOutput, error) {
		out := &oidcLoginInfoOutput{}
		out.Body.DisplayName = sso.DefaultDisplayName
		if d.SSO == nil {
			return out, nil
		}
		cfg, err := d.SSO.Config(ctx)
		if err != nil {
			d.Log.Error("load oidc settings", "error", err)
			return out, nil
		}
		_, admin := AdminOrigin(ctx)
		out.Body.Available, out.Body.DisplayName = admin && cfg.Enabled, cfg.DisplayName
		out.Body.OIDCOnly = cfg.Enabled && cfg.OIDCOnly
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "begin-oidc-login", Method: http.MethodPost, Path: "/api/v1/auth/oidc/login",
		Summary: "Start a sign-in with the OIDC provider", Tags: []string{"auth"},
		Description: "Works only through the admin host while OIDC is on (else 409 oidc_unavailable). Returns the URL of the identity " +
			"provider and sets the flow cookie; the provider sends the browser back to GET /api/v1/auth/oidc/callback. At most 10 " +
			"starts per minute per address (429 too_many_attempts) and 8 open sign-ins per address (429 rate_limited, they end after " +
			"10 minutes); 502 oidc_provider_error when the provider cannot be reached. " +
			"Needs the header X-NPME-Request: 1 (else 403 csrf_header_missing).",
	}, OpMeta{Public: true}, func(ctx context.Context, in *beginOIDCLoginInput) (*oidcRedirectOutput, error) {
		_, redirectURI, err := d.oidcReady(ctx)
		if err != nil {
			return nil, err
		}
		if wait, ok := starts.take(limitKey(in.ip)); !ok {
			return nil, tooManyAttempts(wait)
		}
		return d.beginOIDC(ctx, limitKey(in.ip), sso.FlowLogin, redirectURI, safeNext(in.Body.Next), "", "")
	})

	Register(h, huma.Operation{
		OperationID: "begin-oidc-link", Method: http.MethodPost, Path: "/api/v1/auth/oidc/link",
		Summary: "Start linking an OIDC identity to the account", Tags: []string{"auth"},
		Description: "Works only through the admin host while OIDC is on (else 409 oidc_unavailable). Returns the URL of the identity " +
			"provider; after the sign-in there the identity is linked and the browser returns to /account?oidc=linked.",
	}, OpMeta{SessionOnly: true}, func(ctx context.Context, in *beginOIDCLinkInput) (*oidcRedirectOutput, error) {
		p, _ := authz.FromContext(ctx)
		_, redirectURI, err := d.oidcReady(ctx)
		if err != nil {
			return nil, err
		}
		// The flow is bound to this session: it finishes only while the session is still valid (a reset-admin
		// that deletes the sessions also ends a link flow started with a stolen one).
		sess, err := d.Sessions.Lookup(ctx, in.Session)
		if err != nil || sess.UserID != p.UserID {
			if err != nil && !errors.Is(err, auth.ErrSessionInvalid) {
				d.Log.Error("begin oidc link: look up session", "error", err)
				return nil, internalError()
			}
			return nil, Err(http.StatusForbidden, "session_required", "This operation is only available to a logged-in user.",
				"Log in with your username and password first.")
		}
		return d.beginOIDC(ctx, "", sso.FlowLink, redirectURI, "", p.UserID, sess.ID)
	})

	Register(h, huma.Operation{
		OperationID: "oidc-callback", Method: http.MethodGet, Path: oidcCallbackPath,
		Summary: "Finish a sign-in or link with the OIDC provider", Tags: []string{"auth"}, DefaultStatus: http.StatusSeeOther,
		Description: "The identity provider sends the browser here. Always answers 303: after a sign-in to the path given to " +
			"begin-oidc-login (or /login?step=oidc_totp&next=… when the account has TOTP), after linking to /account?oidc=linked; " +
			"on failure to /login?oidc_error=<code> (links: /account?oidc_error=<code>) with code oidc_state_invalid, " +
			"oidc_provider_error, oidc_not_linked, oidc_group_missing (none of the required groups), oidc_unavailable or too_many_attempts.",
	}, OpMeta{Public: true}, func(ctx context.Context, in *oidcCallbackInput) (*oidcCallbackOutput, error) {
		return d.oidcCallback(ctx, in), nil
	})

	Register(h, huma.Operation{
		OperationID: "finish-oidc-totp", Method: http.MethodPost, Path: "/api/v1/auth/oidc/totp",
		Summary: "Finish an OIDC sign-in with the TOTP code", Tags: []string{"auth"},
		Description: "Second step of an OIDC sign-in when the account has TOTP. The pending sign-in is valid for 5 minutes and allows up to " +
			"5 wrong codes (401 totp_invalid, each counted like a failed login); after the 5th wrong code, or when it expired, sign " +
			"in with the provider again. Errors: 409 oidc_unavailable (not through the admin host), 401 oidc_state_invalid " +
			"(expired, used or ended), 429 too_many_attempts. Needs the header X-NPME-Request: 1.",
	}, OpMeta{Public: true}, func(ctx context.Context, in *finishOIDCTOTPInput) (*oidcSessionOutput, error) {
		if _, _, err := d.oidcReady(ctx); err != nil {
			return nil, err
		}
		key := limitKey(in.ip)
		done, wait, ok := d.Limiter.Reserve(key)
		if !ok {
			return nil, tooManyAttempts(wait)
		}
		failed := false
		defer func() { done(failed) }()
		fail := func(reason string, perr error) (*oidcSessionOutput, error) {
			failed = true
			d.record(ctx, authz.Principal{Kind: authz.PrincipalAnonymous}, in.ip, "auth.login_failed", "", "",
				map[string]any{"method": "oidc", "reason": reason})
			return nil, perr
		}
		userID, linkID, ok := d.SSO.TOTPUser(in.Cookie)
		if !ok {
			return fail("state_invalid", oidcStateInvalid())
		}
		// The link must still exist (npme reset-admin deletes the links while this login waits).
		link, err := d.SSO.Link(ctx, linkID)
		var user auth.User
		if err == nil && link.UserID == userID {
			user, err = d.Users.GetByID(ctx, userID)
		} else if err == nil {
			err = sso.ErrNotLinked
		}
		if errors.Is(err, sso.ErrNotLinked) || errors.Is(err, auth.ErrNotFound) {
			d.SSO.TOTPResult(in.Cookie, true)
			return fail("state_invalid", oidcStateInvalid())
		}
		if err != nil {
			d.SSO.TOTPRelease(in.Cookie)
			d.Log.Error("oidc totp: load link and user", "error", err)
			return nil, internalError()
		}
		err = d.TOTP.Verify(ctx, user.ID, in.Body.TOTPCode)
		switch {
		case errors.Is(err, auth.ErrTOTPInvalid), errors.Is(err, auth.ErrTOTPReplay):
			d.SSO.TOTPResult(in.Cookie, false)
			return fail("totp_failed", totpInvalid())
		case errors.Is(err, auth.ErrTOTPNotEnrolled): // TOTP was turned off while this login waited
			d.SSO.TOTPResult(in.Cookie, true)
			return nil, oidcStateInvalid()
		case err != nil:
			d.SSO.TOTPRelease(in.Cookie)
			d.Log.Error("oidc totp: verify", "error", err)
			return nil, internalError()
		}
		d.SSO.TOTPResult(in.Cookie, true)
		sess, err := d.oidcLoggedIn(ctx, user, link, in.ip, in.ua)
		if err != nil {
			return nil, err
		}
		d.Limiter.Reset(key)
		out := &oidcSessionOutput{SetCookie: []http.Cookie{sess.SetCookie, oidcCookieFor("", -1)}}
		out.Body.Username = sess.Body.Username
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-oidc-links", Method: http.MethodGet, Path: "/api/v1/auth/oidc/links",
		Summary: "List the linked OIDC identities", Tags: []string{"auth"},
	}, OpMeta{Scope: authz.ScopeTokensRead}, func(ctx context.Context, _ *struct{}) (*oidcLinksOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeTokensRead); err != nil {
			return nil, err
		}
		out := &oidcLinksOutput{}
		out.Body.Links = []oidcLinkBody{}
		if d.SSO == nil {
			return out, nil
		}
		links, err := d.SSO.Links(ctx)
		if err != nil {
			d.Log.Error("list oidc links", "error", err)
			return nil, internalError()
		}
		for _, l := range links {
			out.Body.Links = append(out.Body.Links, oidcLinkBodyOf(l))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-oidc-link", Method: http.MethodDelete, Path: "/api/v1/auth/oidc/links/{id}",
		Summary: "Unlink an OIDC identity", Tags: []string{"auth"},
		Description: "The identity can no longer sign in. Errors: 404 not_found, 409 oidc_not_linked (the last identity of the issuer " +
			"while sign-in with OIDC only is on). Recorded in the audit log as auth.oidc_unlinked.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *oidcLinkIDInput) (*deleteOIDCLinkOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		notFound := Err(http.StatusNotFound, "not_found", "The OIDC link does not exist.",
			"List the links with GET /api/v1/auth/oidc/links.")
		if d.SSO == nil {
			return nil, notFound
		}
		l, err := d.SSO.Link(ctx, in.ID)
		if err == nil {
			err = d.SSO.CheckDeleteLink(ctx, l)
		}
		if err == nil && !in.DryRun {
			l, err = d.SSO.DeleteLink(ctx, in.ID)
		}
		switch {
		case errors.Is(err, sso.ErrNotLinked):
			return nil, notFound
		case errors.Is(err, sso.ErrLastLink):
			return nil, Err(http.StatusConflict, "oidc_not_linked",
				"This is the last identity linked at the issuer while sign-in with OIDC only is on.",
				"Turn off \"Only sign in with OIDC\" under Settings first, or link another identity.")
		case err != nil:
			d.Log.Error("delete oidc link", "error", err)
			return nil, internalError()
		}
		if !in.DryRun {
			p, _ := authz.FromContext(ctx)
			d.record(ctx, p, in.ip, "auth.oidc_unlinked", "oidc_link", l.ID, map[string]any{"link_id": l.ID, "issuer": l.Issuer})
		}
		out := &deleteOIDCLinkOutput{}
		out.Body.Link, out.Body.DryRun = oidcLinkBodyOf(l), in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-oidc-settings", Method: http.MethodGet, Path: "/api/v1/settings/oidc",
		Summary: "Get the OIDC sign-in settings", Tags: []string{"settings"},
		Description: "The provider config without the client secret (only client_secret_set), the redirect URI to register at the " +
			"provider and the linked identities.",
	}, OpMeta{Scope: authz.ScopeTokensRead}, func(ctx context.Context, _ *struct{}) (*oidcSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeTokensRead); err != nil {
			return nil, err
		}
		if d.SSO == nil {
			return nil, oidcUnavailable("")
		}
		cfg, err := d.SSO.Config(ctx)
		var body OIDCSettingsBody
		if err == nil {
			body, err = d.oidcSettings(ctx, cfg)
		}
		if err != nil {
			d.Log.Error("get oidc settings", "error", err)
			return nil, internalError()
		}
		return &oidcSettingsOutput{Body: body}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-oidc-settings", Method: http.MethodPut, Path: "/api/v1/settings/oidc",
		Summary: "Change the OIDC sign-in settings", Tags: []string{"settings"},
		Description: "Replaces the provider config. With enabled=true npme loads the discovery document of the issuer first " +
			"(422 oidc_discovery_failed with the reason). A new issuer deletes the identities linked at other issuers " +
			"(deleted_links). oidc_only=true turns sign-in with password and passkey off (403 password_login_disabled); it needs " +
			"enabled=true and an identity linked at the issuer (else 409 oidc_not_linked). With dry_run=true it only checks. " +
			"Recorded in the audit log as settings.oidc_updated (never the secret).",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateOIDCSettingsInput) (*updateOIDCSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		if d.SSO == nil {
			return nil, oidcUnavailable("")
		}
		b := in.Body
		before, after, secretChanged, deleted, err := d.SSO.SaveConfig(ctx, sso.ConfigInput{Enabled: b.Enabled, Issuer: b.Issuer,
			ClientID: b.ClientID, DisplayName: b.DisplayName, ClientSecret: b.ClientSecret, OIDCOnly: b.OIDCOnly,
			RequiredGroups: b.RequiredGroups, GroupsClaim: b.GroupsClaim}, in.DryRun)
		var verr *hosts.ValidationError
		switch {
		case errors.As(err, &verr):
			return nil, invalidAnalyticsInput(verr.Field, verr.Reason)
		case errors.Is(err, sso.ErrOIDCOnlyNotLinked):
			return nil, Err(http.StatusConflict, "oidc_not_linked",
				"Sign-in with OIDC only needs OIDC turned on and an identity linked at this issuer.",
				"Turn OIDC on and save, link your identity on the Account page, then turn on \"Only sign in with OIDC\".")
		case errors.Is(err, sso.ErrDiscovery):
			return nil, Err(http.StatusUnprocessableEntity, "oidc_discovery_failed",
				"The discovery document of the issuer could not be loaded ("+discoveryClass(err)+").",
				"Check the issuer URL: npme loads <issuer>/.well-known/openid-configuration, and its issuer must match exactly, also a trailing /.")
		case err != nil:
			d.Log.Error("update oidc settings", "error", err)
			return nil, internalError()
		}
		if !in.DryRun {
			p, _ := authz.FromContext(ctx)
			d.record(ctx, p, in.ip, "settings.oidc_updated", "settings", "oidc", map[string]any{"before": before, "after": after,
				"client_secret_changed": secretChanged, "deleted_links": deleted})
		}
		body, err := d.oidcSettings(ctx, after)
		if err != nil {
			d.Log.Error("update oidc settings: read back", "error", err)
			return nil, internalError()
		}
		out := &updateOIDCSettingsOutput{}
		out.Body.OIDCSettingsBody, out.Body.DeletedLinks, out.Body.DryRun = body, deleted, in.DryRun
		return out, nil
	})
}

// discoveryClass returns the error class of an sso.ErrDiscovery error (fixed texts of the sso package).
func discoveryClass(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		return s[i+2:]
	}
	return "unknown error"
}

// beginOIDC starts a flow; addr is the client address key of an unauthenticated start ("" = not limited).
func (d Deps) beginOIDC(ctx context.Context, addr string, kind sso.FlowKind, redirectURI, next, userID, sessionID string) (*oidcRedirectOutput, error) {
	authURL, cookie, err := d.SSO.BeginFrom(ctx, addr, kind, redirectURI, next, userID, sessionID)
	switch {
	case errors.Is(err, sso.ErrTooManyFlows):
		return nil, huma.ErrorWithHeaders(
			Err(http.StatusTooManyRequests, "rate_limited", "This address already has 8 sign-ins in progress.",
				"Finish a sign-in that is already open, or wait 10 minutes and try again."),
			http.Header{"Retry-After": {"600"}})
	case errors.Is(err, sso.ErrUnavailable):
		return nil, oidcUnavailable("")
	case errors.Is(err, sso.ErrProvider):
		d.Log.Warn("oidc: the identity provider cannot be reached", "class", discoveryClass(err))
		return nil, oidcProviderError()
	case err != nil:
		d.Log.Error("begin oidc flow", "error", err)
		return nil, internalError()
	}
	out := &oidcRedirectOutput{SetCookie: oidcCookieFor(cookie, oidcFlowMaxAge)}
	out.Body.RedirectTo = authURL
	return out, nil
}

// oidcLoggedIn records a finished OIDC sign-in with link (also its last_login_at) and starts the session.
func (d Deps) oidcLoggedIn(ctx context.Context, user auth.User, link sso.Link, ip, ua string) (*sessionOutput, error) {
	if err := d.SSO.TouchLink(ctx, link.ID); err != nil {
		d.Log.Error("oidc login: touch link", "error", err)
	}
	d.record(ctx, authz.SessionPrincipal(user.ID, user.Username), ip, "auth.login", "user", user.ID,
		map[string]any{"method": "oidc", "issuer": link.Issuer})
	d.loginSeen(ctx, user, ip, ua, "oidc")
	return d.startSession(ctx, user, ip, ua)
}

// oidcCallback handles the redirect back from the provider (Rulings 7–9, G4, G11). It always answers 303 and
// clears the flow cookie.
func (d Deps) oidcCallback(ctx context.Context, in *oidcCallbackInput) *oidcCallbackOutput {
	out := &oidcCallbackOutput{SetCookie: []http.Cookie{oidcCookieFor("", -1)}}
	redirect := func(kind sso.FlowKind, code string) *oidcCallbackOutput {
		if kind == sso.FlowLink {
			out.Location = "/account?oidc_error=" + code
		} else {
			out.Location = "/login?oidc_error=" + code
		}
		return out
	}
	_, redirectURI, err := d.oidcReady(ctx)
	if err != nil {
		return redirect(sso.FlowLogin, "oidc_unavailable")
	}
	key := limitKey(in.ip)
	done, _, ok := d.Limiter.Reserve(key)
	if !ok {
		return redirect(sso.FlowLogin, "too_many_attempts")
	}
	failed := false
	defer func() { done(failed) }()
	fail := func(kind sso.FlowKind, code, reason string) *oidcCallbackOutput {
		failed = true
		if kind != sso.FlowLink {
			d.record(ctx, authz.Principal{Kind: authz.PrincipalAnonymous}, in.ip, "auth.login_failed", "", "",
				map[string]any{"method": "oidc", "reason": reason})
		}
		return redirect(kind, code)
	}

	q := url.Values{}
	for k, v := range map[string]string{"code": in.Code, "state": in.State, "iss": in.Iss, "error": in.Error,
		"error_description": in.ErrorDescription} {
		if v != "" {
			q.Set(k, v)
		}
	}
	res, err := d.SSO.Finish(ctx, in.Cookie, q, redirectURI)
	if err != nil {
		if !errors.Is(err, sso.ErrStateInvalid) && !errors.Is(err, sso.ErrProvider) && !errors.Is(err, sso.ErrUnavailable) &&
			!errors.Is(err, sso.ErrGroupMissing) {
			d.Log.Error("finish oidc flow", "error", err)
			return redirect(res.Kind, "oidc_provider_error")
		}
		code, reason := oidcErrorCode(err)
		d.Log.Info("oidc sign-in failed", "ip", in.ip, "code", code)
		return fail(res.Kind, code, reason)
	}

	if res.Kind == sso.FlowLink {
		active, err := d.Sessions.Active(ctx, res.SessionID, res.UserID)
		if err != nil {
			d.Log.Error("oidc link: check session", "error", err)
			return redirect(sso.FlowLink, "oidc_state_invalid")
		}
		if !active { // the session that started the flow ended (logout, password change, reset-admin)
			failed = true
			return redirect(sso.FlowLink, "oidc_state_invalid")
		}
		user, err := d.Users.GetByID(ctx, res.UserID)
		if err != nil {
			d.Log.Error("oidc link: load user", "error", err)
			return redirect(sso.FlowLink, "oidc_state_invalid")
		}
		link, created, err := d.SSO.AddLink(ctx, user.ID, res)
		if err != nil {
			d.Log.Error("oidc link: add link", "error", err)
			return redirect(sso.FlowLink, "oidc_state_invalid")
		}
		if created {
			d.record(ctx, authz.SessionPrincipal(user.ID, user.Username), in.ip, "auth.oidc_linked", "oidc_link", link.ID,
				map[string]any{"link_id": link.ID, "issuer": link.Issuer, "subject": link.Subject})
		}
		out.Location = "/account?oidc=linked"
		return out
	}

	link, err := d.SSO.FindLink(ctx, res.Issuer, res.Subject)
	if errors.Is(err, sso.ErrNotLinked) {
		return fail(sso.FlowLogin, "oidc_not_linked", "not_linked")
	}
	var user auth.User
	if err == nil {
		user, err = d.Users.GetByID(ctx, link.UserID)
	}
	if err != nil {
		d.Log.Error("oidc login: load link", "error", err)
		return redirect(sso.FlowLogin, "oidc_provider_error")
	}
	next := safeNext(res.Next)
	if user.TOTPEnabled {
		out.SetCookie = []http.Cookie{oidcCookieFor(d.SSO.HoldTOTP(user.ID, link.ID), oidcTOTPMaxAge)}
		out.Location = "/login?step=oidc_totp&next=" + url.QueryEscape(next)
		return out
	}
	sess, err := d.oidcLoggedIn(ctx, user, link, in.ip, in.ua)
	if err != nil {
		return redirect(sso.FlowLogin, "oidc_provider_error")
	}
	d.Limiter.Reset(key)
	out.SetCookie = append(out.SetCookie, sess.SetCookie)
	out.Location = next
	return out
}

// passwordLoginOff returns 403 password_login_disabled while sign-in with OIDC only is on, else nil. Password and
// passkey sign-in call it before any credential is checked.
func (d Deps) passwordLoginOff(ctx context.Context) error {
	if d.SSO == nil || !d.SSO.OIDCOnly(ctx) {
		return nil
	}
	return Err(http.StatusForbidden, "password_login_disabled", "Sign-in with password and passkey is turned off.",
		"Sign in with the OIDC button on the login page (it works through the admin domain). If the identity provider is down, run npme reset-admin on the server.")
}
