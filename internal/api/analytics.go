package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

type analyticsSettingsBody struct {
	Privacy          string `json:"privacy" example:"anonymize_after" doc:"Global privacy level: full, anonymize_after, anonymous (IPv4 /24, IPv6 /48), no_ip or off (no rows; metrics still count). Hosts can set their own level. A stricter level also applies to stored rows; a looser level never restores data."`
	AnonymizeDays    int    `json:"anonymize_days" example:"7" doc:"For anonymize_after: days until a full IP is truncated (1..3650)"`
	RawRetentionDays int    `json:"raw_retention_days" example:"30" doc:"Days raw request rows are kept (1..3650). Minute rollups are kept 7 days, hour rollups 365 days, day rollups forever."`
	Bots             string `json:"bots" example:"store" doc:"store or drop (bot requests get no row; metrics still count)"`
}

type analyticsSettingsOutput struct {
	Body analyticsSettingsBody
}

type updateAnalyticsSettingsInput struct {
	clientInfo
	Body analyticsSettingsBody
}

func analyticsSettingsResponse(s analytics.Settings) *analyticsSettingsOutput {
	return &analyticsSettingsOutput{Body: analyticsSettingsBody(s)}
}

func analyticsUnavailable() error {
	return Err(http.StatusServiceUnavailable, "analytics_unavailable", "Analytics are not available.",
		"Analytics are turned off (NPME_ANALYTICS=off) or the analytics database could not be opened. Check the server logs.")
}

func registerAnalytics(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "get-analytics-settings", Method: http.MethodGet, Path: "/api/v1/settings/analytics",
		Summary: "Get the analytics settings", Tags: []string{"analytics"},
	}, OpMeta{Scope: authz.ScopeAnalyticsRead}, func(ctx context.Context, _ *struct{}) (*analyticsSettingsOutput, error) {
		if d.Analytics == nil {
			return nil, analyticsUnavailable()
		}
		return analyticsSettingsResponse(d.Analytics.Settings()), nil
	})

	Register(h, huma.Operation{
		OperationID: "update-analytics-settings", Method: http.MethodPut, Path: "/api/v1/settings/analytics",
		Summary: "Change the analytics settings", Tags: []string{"analytics"},
		Description: "Replaces all settings and returns the saved settings. Recorded in the audit log as analytics_settings.updated.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateAnalyticsSettingsInput) (*analyticsSettingsOutput, error) {
		if d.Analytics == nil {
			return nil, analyticsUnavailable()
		}
		p, _ := authz.FromContext(ctx)
		saved, err := d.Analytics.UpdateSettings(ctx, p, in.ip, analytics.Settings(in.Body))
		if errors.Is(err, hosts.ErrInvalid) {
			return nil, Err(http.StatusUnprocessableEntity, "invalid_input", err.Error(),
				"Fix the field named in the detail and send the request again.")
		}
		if err != nil {
			d.Log.Error("update analytics settings", "error", err)
			return nil, internalError()
		}
		return analyticsSettingsResponse(saved), nil
	})
}
