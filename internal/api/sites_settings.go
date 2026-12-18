package api

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

type sitesSettingsBody struct {
	QuotaMB int `json:"sites_quota_mb" minimum:"0" maximum:"10485760" doc:"Largest extracted size of all stored site versions (previews included) in MiB; a deploy that would exceed it fails with 507 storage_full. 0 = no limit"`
}

type sitesSettingsOutput struct {
	Body struct {
		QuotaMB   int   `json:"sites_quota_mb" doc:"Largest extracted size of all stored site versions in MiB; 0 = no limit"`
		UsedBytes int64 `json:"used_bytes" doc:"Extracted size of all stored site versions now"`
	}
}

type updateSitesSettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the settings without saving them"`
	Body   sitesSettingsBody
}

type updateSitesSettingsOutput struct {
	Body struct {
		QuotaMB int  `json:"sites_quota_mb" doc:"Largest extracted size of all stored site versions in MiB; 0 = no limit"`
		DryRun  bool `json:"dry_run"`
	}
}

func registerSitesSettings(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "get-sites-settings", Method: http.MethodGet, Path: "/api/v1/settings/sites",
		Summary: "Get the sites settings", Tags: []string{"settings"},
		Description: "The disk quota of all static sites and how much is in use. Needs sites:read on all sites.",
	}, OpMeta{Scope: authz.ScopeSitesRead}, func(ctx context.Context, _ *struct{}) (*sitesSettingsOutput, error) {
		if p, _ := authz.FromContext(ctx); !p.Can(authz.ScopeSitesRead, authz.KindSite, "*") {
			return nil, missingScope(authz.ScopeSitesRead)
		}
		st, err := d.Sites.Settings(ctx)
		if err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		out := &sitesSettingsOutput{}
		out.Body.QuotaMB, out.Body.UsedBytes = st.QuotaMB, d.Sites.StorageBytes()
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-sites-settings", Method: http.MethodPut, Path: "/api/v1/settings/sites",
		Summary: "Change the sites settings", Tags: []string{"settings"},
		Description: "Replaces the settings. A lower quota deletes nothing: the next deploy that does not fit is refused " +
			"(507 storage_full). Recorded in the audit log as settings.sites_updated.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateSitesSettingsInput) (*updateSitesSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		st, err := d.Sites.UpdateSettings(ctx, siteActor(ctx, in.ip), sites.Settings{QuotaMB: in.Body.QuotaMB}, in.DryRun)
		if err != nil {
			return nil, siteError(ctx, d.Log, err)
		}
		out := &updateSitesSettingsOutput{}
		out.Body.QuotaMB, out.Body.DryRun = st.QuotaMB, in.DryRun
		return out, nil
	})
}
