package api

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/version"
)

type versionOutput struct {
	Body struct {
		Version string `json:"version" example:"1.0.0" doc:"Server version"`
		Commit  string `json:"commit" example:"abc1234" doc:"Git commit of the build"`
	}
}

func registerSystem(h huma.API) {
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
}

// OpenAPIYAML returns the OpenAPI document of h as YAML.
func OpenAPIYAML(h huma.API) ([]byte, error) {
	return h.OpenAPI().YAML()
}
