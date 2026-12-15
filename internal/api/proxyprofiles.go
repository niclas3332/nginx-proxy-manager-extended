package api

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

type proxyProfileInputBody struct {
	Name       string   `json:"name" minLength:"1" example:"Cloudflare"`
	Kind       string   `json:"kind" example:"cloudflare" doc:"cloudflare, cloudflare_tunnel, generic or custom"`
	Header     string   `json:"header" example:"CF-Connecting-IP" doc:"CF-Connecting-IP, X-Forwarded-For or X-Real-IP"`
	CIDRs      []string `json:"cidrs" doc:"Trusted proxy addresses. An enabled profile needs at least one."`
	Enabled    bool     `json:"enabled" required:"false"`
	AutoUpdate bool     `json:"auto_update" required:"false" doc:"Cloudflare profiles: refresh the ranges daily"`
}

type proxyProfileBody struct {
	ID string `json:"id"`
	proxyProfileInputBody
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type proxyProfileChangeOutput struct {
	Status int
	Body   struct {
		ProxyProfile proxyProfileBody `json:"proxy_profile"`
		Diff         string           `json:"diff" doc:"Unified diff of the nginx config; empty if nothing changed"`
		DryRun       bool             `json:"dry_run"`
	}
}

type listProxyProfilesOutput struct {
	Body struct {
		ProxyProfiles []proxyProfileBody `json:"proxy_profiles"`
	}
}

type getProxyProfileOutput struct {
	Body struct {
		ProxyProfile proxyProfileBody `json:"proxy_profile"`
	}
}

type createProxyProfileInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate and render the change without saving it"`
	Body   proxyProfileInputBody
}

type updateProxyProfileInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate and render the change without saving it"`
	Body   proxyProfileInputBody
}

func proxyProfileModel(b proxyProfileInputBody) hosts.ProxyProfile {
	return hosts.ProxyProfile{
		Name: b.Name, Kind: b.Kind, Header: b.Header, CIDRs: slices.Clone(b.CIDRs),
		Enabled: b.Enabled, AutoUpdate: b.AutoUpdate,
	}
}

func proxyProfileResponse(p hosts.ProxyProfile) proxyProfileBody {
	return proxyProfileBody{
		ID: p.ID, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
		proxyProfileInputBody: proxyProfileInputBody{
			Name: p.Name, Kind: p.Kind, Header: p.Header, CIDRs: append([]string{}, p.CIDRs...),
			Enabled: p.Enabled, AutoUpdate: p.AutoUpdate,
		},
	}
}

func proxyProfileChange(res proxy.Result[hosts.ProxyProfile]) *proxyProfileChangeOutput {
	out := &proxyProfileChangeOutput{Status: http.StatusOK}
	out.Body.ProxyProfile = proxyProfileResponse(res.Item)
	out.Body.Diff, out.Body.DryRun = res.Diff, res.DryRun
	return out
}

func registerProxyProfiles(h huma.API, d Deps) {
	const nf = "proxy_profile_not_found"
	Register(h, huma.Operation{
		OperationID: "list-proxy-profiles", Method: http.MethodGet, Path: "/api/v1/proxy-profiles",
		Summary: "List proxy profiles", Tags: []string{"proxy-profiles"},
	}, OpMeta{Scope: authz.ScopeHostsRead}, func(ctx context.Context, _ *struct{}) (*listProxyProfilesOutput, error) {
		all, err := d.Proxy.ListProxyProfiles(ctx)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		out := &listProxyProfilesOutput{}
		out.Body.ProxyProfiles = make([]proxyProfileBody, 0, len(all))
		for _, x := range all {
			out.Body.ProxyProfiles = append(out.Body.ProxyProfiles, proxyProfileResponse(x))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-proxy-profile", Method: http.MethodGet, Path: "/api/v1/proxy-profiles/{id}",
		Summary: "Get a proxy profile", Tags: []string{"proxy-profiles"},
	}, OpMeta{Scope: authz.ScopeHostsRead}, func(ctx context.Context, in *objectIDInput) (*getProxyProfileOutput, error) {
		x, err := d.Proxy.GetProxyProfile(ctx, in.ID)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		out := &getProxyProfileOutput{}
		out.Body.ProxyProfile = proxyProfileResponse(x)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-proxy-profile", Method: http.MethodPost, Path: "/api/v1/proxy-profiles",
		Summary:       "Create a proxy profile",
		Description:   "Needs settings:write: a profile decides which client IPs nginx trusts. Answers 201, or 200 with dry_run=true.",
		Tags:          []string{"proxy-profiles"},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *createProxyProfileInput) (*proxyProfileChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeSettingsWrite, authz.KindAll, "*") {
			return nil, missingScope(authz.ScopeSettingsWrite)
		}
		res, err := d.Proxy.CreateProxyProfile(ctx, actorOf(ctx, in.ip), proxyProfileModel(in.Body), in.DryRun)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		out := proxyProfileChange(res)
		if !in.DryRun {
			out.Status = http.StatusCreated
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-proxy-profile", Method: http.MethodPut, Path: "/api/v1/proxy-profiles/{id}",
		Summary:     "Replace a proxy profile",
		Description: "Needs settings:write. The body replaces the whole profile. The ID in the path wins. Disabling a profile removes real-IP handling from the hosts that use it; their IP rules then see the proxy's address.",
		Tags:        []string{"proxy-profiles"},
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateProxyProfileInput) (*proxyProfileChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeSettingsWrite, authz.KindAll, "*") {
			return nil, missingScope(authz.ScopeSettingsWrite)
		}
		res, err := d.Proxy.UpdateProxyProfile(ctx, actorOf(ctx, in.ip), in.ID, proxyProfileModel(in.Body), in.DryRun)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		return proxyProfileChange(res), nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-proxy-profile", Method: http.MethodDelete, Path: "/api/v1/proxy-profiles/{id}",
		Summary: "Delete a proxy profile", Description: "Needs settings:write.", Tags: []string{"proxy-profiles"},
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *mutateObjectIDInput) (*proxyProfileChangeOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeSettingsWrite, authz.KindAll, "*") {
			return nil, missingScope(authz.ScopeSettingsWrite)
		}
		res, err := d.Proxy.DeleteProxyProfile(ctx, actorOf(ctx, in.ip), in.ID, in.DryRun)
		if err != nil {
			return nil, proxyError(ctx, d.Log, err, nf)
		}
		return proxyProfileChange(res), nil
	})
}
