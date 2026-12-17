package api

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/version"
)

type versionOutput struct {
	Body struct {
		Version string `json:"version" example:"1.0.0" doc:"Server version"`
		Commit  string `json:"commit" example:"abc1234" doc:"Git commit of the build"`
	}
}

type updateStatusOutput struct {
	Body struct {
		Enabled   bool      `json:"enabled" doc:"The daily update check is on"`
		ForcedOff bool      `json:"forced_off" doc:"NPME_UPDATE_CHECK=off turns the check off regardless of the setting"`
		Current   string    `json:"current" example:"0.1.0" doc:"Running version"`
		Latest    string    `json:"latest" example:"v0.2.0" doc:"Tag of the latest release; empty before the first successful check"`
		URL       string    `json:"url" doc:"Release page of the latest release"`
		Available bool      `json:"available" doc:"latest is newer than current (never for dev and main builds)"`
		CheckedAt time.Time `json:"checked_at,omitzero" doc:"Time of the last check"`
		Error     string    `json:"error" doc:"Error of the last check, or empty"`
	}
}

func registerSystem(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "get-version",
		Method:      http.MethodGet,
		Path:        "/api/v1/system/version",
		Summary:     "Get server version",
		Tags:        []string{"system"},
	}, OpMeta{Public: true}, func(ctx context.Context, _ *struct{}) (*versionOutput, error) {
		out := &versionOutput{}
		out.Body.Version = version.Version
		out.Body.Commit = version.Commit
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-update-status",
		Method:      http.MethodGet,
		Path:        "/api/v1/system/update",
		Summary:     "Get the result of the update check",
		Description: "The result of the last daily check for a new npme release on GitHub.",
		Tags:        []string{"system"},
	}, OpMeta{}, func(ctx context.Context, _ *struct{}) (*updateStatusOutput, error) {
		u, err := d.Notify.UpdateStatus(ctx)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		out := &updateStatusOutput{}
		b := &out.Body
		b.Enabled, b.ForcedOff, b.Current, b.Latest, b.URL = u.Enabled, u.ForcedOff, u.Current, u.Latest, u.URL
		b.Available, b.CheckedAt, b.Error = u.Available, u.CheckedAt, u.Error
		return out, nil
	})
}

// OpenAPIYAML returns the OpenAPI document of h as YAML.
func OpenAPIYAML(h huma.API) ([]byte, error) {
	return h.OpenAPI().YAML()
}
