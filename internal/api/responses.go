package api

import (
	"context"
	"net/http"
	"slices"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

// responseBody is one answer to blocked addresses or limited requests (hosts.Response).
type responseBody struct {
	Kind   string `json:"kind" enum:"inherit,close,status,site" doc:"inherit (hosts only): the instance's answer; close: nginx closes the connection without an answer (status 444 in the logs; Cloudflare shows its own 520 error page); status: the status with npme's small page or an empty body; site: a static site of this instance with the status (every path answers the site's file of that path, else its index.html)"`
	Status int    `json:"status,omitempty" minimum:"0" maximum:"599" doc:"kinds status and site: blocked 400-599 (not 444, 499; default 403), limited 429 or 503 (default 429; a connection limit keeps 503)"`
	Body   string `json:"body,omitempty" enum:"page,empty" doc:"kind status: page (default, npme's small page) or empty"`
	SiteID string `json:"site_id,omitempty" doc:"kind site: ID of the static site (create-site)"`
	// SiteName is the site of the fleet default (by name; output only).
	SiteName string `json:"site_name,omitempty" doc:"The name of the site (output; the fleet default names its site only by name). update-block-responses: used only without site_id (this instance's site of that name)"`
}

func responseModel(b *responseBody) *hosts.Response {
	if b == nil || b.Kind == hosts.ResponseInherit || b.Kind == "" {
		return nil
	}
	return &hosts.Response{Kind: b.Kind, Status: b.Status, Body: b.Body, SiteID: b.SiteID}
}

func responseOut(r hosts.Response, names map[string]string) responseBody {
	b := responseBody{Kind: r.Kind, Status: r.Status, Body: r.Body, SiteID: r.SiteID, SiteName: r.SiteName}
	if b.SiteName == "" && r.SiteID != "" {
		b.SiteName = names[r.SiteID]
	}
	return b
}

// hostResponseOut is a host's own answer: inherit when it has none (only for the kinds that have the field).
func hostResponseOut(r *hosts.Response, kind hosts.Kind, kinds []hosts.Kind) *responseBody {
	if !slices.Contains(kinds, kind) {
		return nil
	}
	if r == nil {
		return &responseBody{Kind: hosts.ResponseInherit}
	}
	b := responseOut(*r, nil)
	return &b
}

func responseSettingsOut(v proxy.ResponseSettingsView) ResponseSettingsOutputBody {
	b := ResponseSettingsOutputBody{
		Mode: v.Settings.Mode, Blocked: responseOut(v.Settings.Blocked, v.SiteNames), Limited: responseOut(v.Settings.Limited, v.SiteNames),
		Controller: v.Controller, Source: v.Source, BlockedFallback: v.BlockedFallback, LimitedFallback: v.LimitedFallback,
		InUse: responsesBody{Blocked: responseOut(v.InUse.Blocked, v.SiteNames), Limited: responseOut(v.InUse.Limited, v.SiteNames)},
	}
	if f := v.Fleet; f != nil {
		b.Fleet = &responsesBody{Blocked: responseOut(f.Blocked, nil), Limited: responseOut(f.Limited, nil)}
	}
	return b
}

type responsesBody struct {
	Blocked responseBody `json:"blocked" doc:"The answer to a blocked address (scanner and CrowdSec blocks, blocked ranges and user agents; not captcha decisions, not the admin host)"`
	Limited responseBody `json:"limited" doc:"The answer to a request the DoS limits refused (request rate: 429; a connection limit: 503)"`
}

type responseSettingsInputBody struct {
	Mode    string       `json:"mode,omitempty" enum:"own,fleet" doc:"own (default): this instance's answers; fleet: the fleet default while a controller shares one with this instance (managed instances), else this instance's"`
	Blocked responseBody `json:"blocked"`
	Limited responseBody `json:"limited"`
}

type ResponseSettingsOutputBody struct {
	Mode            string         `json:"mode" enum:"own,fleet"`
	Blocked         responseBody   `json:"blocked" doc:"This instance's own answer to blocked addresses"`
	Limited         responseBody   `json:"limited" doc:"This instance's own answer to limited requests"`
	Fleet           *responsesBody `json:"fleet,omitempty" doc:"The fleet default the controller shares with this instance (sites by name); absent when there is none"`
	Controller      string         `json:"controller,omitempty" doc:"Name of the controller that shares fleet"`
	Source          string         `json:"source" enum:"own,fleet" doc:"Where the answers in use come from"`
	InUse           responsesBody  `json:"in_use" doc:"The answers nginx uses for hosts without their own (sites resolved to this instance's sites)"`
	BlockedFallback bool           `json:"blocked_fallback" doc:"The chosen site does not exist on this instance: in_use.blocked is status 403 with npme's page"`
	LimitedFallback bool           `json:"limited_fallback" doc:"The chosen site does not exist on this instance: in_use.limited is status 429 with npme's page"`
}

type responseSettingsOutput struct {
	Body ResponseSettingsOutputBody
}

type updateResponseSettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the answers and test the nginx config without saving"`
	Body   responseSettingsInputBody
}

type updateResponseSettingsOutput struct {
	Body struct {
		ResponseSettingsOutputBody
		DryRun bool `json:"dry_run"`
	}
}

// registerResponses adds get-block-responses and update-block-responses.
func registerResponses(h huma.API, d Deps) {
	const tag = "scanner"
	read := authz.ScopeLogsRead
	Register(h, huma.Operation{
		OperationID: "get-block-responses", Method: http.MethodGet, Path: "/api/v1/settings/responses",
		Summary: "Get the answers to blocked addresses and limited requests", Tags: []string{tag},
		Description: "This instance's answers to blocked addresses and to requests the DoS limits refused (hosts without their own " +
			"block_response or limit_response use them), the fleet default a controller shares (sites by name) and what is in use. " +
			"A site the instance does not have falls back to status 403 (blocked) or 429 (limited) with npme's page. Needs logs:read on all resources.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*responseSettingsOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		v, err := d.Proxy.ResponseSettings(ctx)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "not_found")
		}
		return &responseSettingsOutput{Body: responseSettingsOut(v)}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-block-responses", Method: http.MethodPut, Path: "/api/v1/settings/responses",
		Summary: "Change the answers to blocked addresses and limited requests", Tags: []string{tag},
		Description: "Replaces this instance's answers (kind inherit is not allowed here). A site must exist on this instance (422 invalid_input). " +
			"On a fleet controller these answers are also the fleet default every instance with mode fleet uses (sites by name; an instance " +
			"without a site of that name uses the fallback). The nginx config is tested and reloaded; with dry_run=true it is only tested. " +
			"Close (444) makes Cloudflare show its own 520 error page: choose a page so visitors behind Cloudflare see yours. " +
			"Recorded in the audit log as settings.responses_updated.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateResponseSettingsInput) (*updateResponseSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		set := hosts.ResponseSettings{Mode: in.Body.Mode}
		for _, p := range []struct {
			b   responseBody
			dst *hosts.Response
		}{{in.Body.Blocked, &set.Blocked}, {in.Body.Limited, &set.Limited}} {
			*p.dst = hosts.Response{Kind: p.b.Kind, Status: p.b.Status, Body: p.b.Body, SiteID: p.b.SiteID, SiteName: p.b.SiteName}
		}
		v, err := d.Proxy.UpdateResponseSettings(ctx, actorOf(ctx, in.ip), set, in.DryRun)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, "not_found")
		}
		out := &updateResponseSettingsOutput{}
		out.Body.ResponseSettingsOutputBody, out.Body.DryRun = responseSettingsOut(v), in.DryRun
		return out, nil
	})
}
