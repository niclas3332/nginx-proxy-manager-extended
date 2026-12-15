package api

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs/dnscatalog"
)

type dnsFieldBody struct {
	Name        string `json:"name" example:"CF_DNS_API_TOKEN" doc:"Environment variable name; use it as key in the values of a DNS credential"`
	Description string `json:"description"`
}

type dnsProviderBody struct {
	Code        string         `json:"code" example:"cloudflare" doc:"Provider code; use it as provider of a DNS credential"`
	Name        string         `json:"name" example:"Cloudflare"`
	URL         string         `json:"url"`
	Credentials []dnsFieldBody `json:"credentials" doc:"Settings that hold credentials"`
	Additional  []dnsFieldBody `json:"additional" doc:"Optional settings"`
}

type listDNSProvidersOutput struct {
	Body struct {
		Providers []dnsProviderBody `json:"providers"`
	}
}

type getDNSProviderInput struct {
	Code string `path:"code" example:"cloudflare"`
}

type getDNSProviderOutput struct {
	Body struct {
		Provider dnsProviderBody `json:"provider"`
	}
}

func dnsFields(in []dnscatalog.Field) []dnsFieldBody {
	out := make([]dnsFieldBody, 0, len(in))
	for _, f := range in {
		out = append(out, dnsFieldBody{Name: f.Name, Description: f.Description})
	}
	return out
}

func dnsProviderResponse(p dnscatalog.Provider) dnsProviderBody {
	return dnsProviderBody{Code: p.Code, Name: p.Name, URL: p.URL, Credentials: dnsFields(p.Credentials), Additional: dnsFields(p.Additional)}
}

func registerDNSProviders(h huma.API) {
	Register(h, huma.Operation{
		OperationID: "list-dns-providers", Method: http.MethodGet, Path: "/api/v1/dns-providers",
		Summary: "List DNS providers", Description: "The providers that can answer the ACME DNS-01 challenge, with the settings each one needs.",
		Tags: []string{"dns-credentials"},
	}, OpMeta{Scope: authz.ScopeCertsRead}, func(ctx context.Context, _ *struct{}) (*listDNSProvidersOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsRead); err != nil {
			return nil, err
		}
		out := &listDNSProvidersOutput{}
		all := dnscatalog.All()
		out.Body.Providers = make([]dnsProviderBody, 0, len(all))
		for _, p := range all {
			out.Body.Providers = append(out.Body.Providers, dnsProviderResponse(p))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-dns-provider", Method: http.MethodGet, Path: "/api/v1/dns-providers/{code}",
		Summary: "Get a DNS provider", Tags: []string{"dns-credentials"},
	}, OpMeta{Scope: authz.ScopeCertsRead}, func(ctx context.Context, in *getDNSProviderInput) (*getDNSProviderOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsRead); err != nil {
			return nil, err
		}
		p, ok := dnscatalog.Get(in.Code)
		if !ok {
			return nil, Err(http.StatusNotFound, "not_found", "Not found.", "List the providers with GET /api/v1/dns-providers to find the code.")
		}
		out := &getDNSProviderOutput{}
		out.Body.Provider = dnsProviderResponse(p)
		return out, nil
	})
}
