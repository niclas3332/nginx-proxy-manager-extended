package api

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/nginx"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
)

// requireGlobal checks a global grant: certificates and DNS credentials have no per-object grants.
func requireGlobal(ctx context.Context, scope authz.Scope) error {
	p, _ := authz.FromContext(ctx)
	if !p.Can(scope, authz.KindAll, "*") {
		return missingScope(scope)
	}
	return nil
}

// certsError maps an error of the certs service to an API problem. Unknown errors are logged and become a 500.
func certsError(ctx context.Context, log *slog.Logger, err error) error {
	var verr *hosts.ValidationError
	switch {
	case errors.Is(err, certs.ErrReloadFailed):
		return nginxReloadFailed()
	case errors.Is(err, certs.ErrNginxRejected):
		// the certificate was not saved: drop the "config committed" text of the reload error (one consistent text)
		detail := strings.Replace(err.Error(), proxy.ErrActivateFailed.Error()+": ", "nginx did not reload: ", 1)
		if testErr := (*nginx.TestError)(nil); errors.As(err, &testErr) {
			detail = testErr.Output
		}
		return nginxConfigInvalid(ctx, detail,
			"nginx did not load the new certificate. Nothing was saved; the old certificate is still served.")
	case errors.Is(err, hosts.ErrInvalid), errors.As(err, &verr):
		return Err(http.StatusUnprocessableEntity, "invalid_input", err.Error(),
			"Fix the field named in the detail and send the request again.")
	case errors.Is(err, hosts.ErrNotFound):
		return Err(http.StatusNotFound, "not_found", "Not found.",
			"List the objects with the matching GET endpoint to find the ID.")
	case errors.Is(err, certs.ErrInUse):
		return Err(http.StatusConflict, "in_use", "It is still in use.",
			"Remove it from the hosts or certificates that use it first.")
	case errors.Is(err, hosts.ErrConflict):
		return Err(http.StatusConflict, "conflict", err.Error(), "Load the object again and repeat the change.")
	case errors.Is(err, certs.ErrNotRenewable):
		return Err(http.StatusUnprocessableEntity, "not_renewable", err.Error(),
			"Only ACME certificates can be renewed. Upload a new certificate with PUT instead.")
	case errors.Is(err, certs.ErrCredentialsInvalid):
		return Err(http.StatusUnprocessableEntity, "dns_credentials_invalid", err.Error(),
			"Check the values against the settings of the provider (GET /api/v1/dns-providers/{code}).")
	case errors.Is(err, certs.ErrIssuanceBusy):
		return Err(http.StatusServiceUnavailable, "issuance_busy", err.Error(),
			"A certificate order is running. Try again in a minute.")
	}
	if p, ok := contextProblem(log, "certs service", err); ok {
		return p
	}
	log.Error("certs service", "error", err)
	return internalError()
}

type dnsCredentialInputBody struct {
	Name     string            `json:"name" minLength:"1" example:"Cloudflare main"`
	Provider string            `json:"provider" example:"cloudflare" doc:"Provider code from GET /api/v1/dns-providers"`
	Values   map[string]string `json:"values,omitempty" doc:"Settings by environment variable name; empty values are ignored. Required on create. Values are stored encrypted and never returned. On update: values replace all stored values (send every setting again, also to change one); omit values or send an empty object to keep the stored ones (rename only). Changing the provider needs values."`
}

type dnsCredentialBody struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Provider  string    `json:"provider"`
	Fields    []string  `json:"fields" doc:"Names of the settings that are set; the values are never returned"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type dnsCredentialChangeOutput struct {
	Status int
	Body   struct {
		DNSCredential dnsCredentialBody `json:"dns_credential"`
		DryRun        bool              `json:"dry_run"`
	}
}

type listDNSCredentialsOutput struct {
	Body struct {
		DNSCredentials []dnsCredentialBody `json:"dns_credentials"`
	}
}

type getDNSCredentialOutput struct {
	Body struct {
		DNSCredential dnsCredentialBody `json:"dns_credential"`
	}
}

type createDNSCredentialInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate and check the values without saving them"`
	Body   dnsCredentialInputBody
}

type updateDNSCredentialInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate and check the values without saving them"`
	Body   dnsCredentialInputBody
}

func dnsCredentialResponse(d certs.DNSCredential) dnsCredentialBody {
	return dnsCredentialBody{
		ID: d.ID, Name: d.Name, Provider: d.Provider, Fields: slices.Sorted(maps.Keys(d.Values)),
		CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt,
	}
}

func dnsCredentialChange(status int, d certs.DNSCredential, dryRun bool) *dnsCredentialChangeOutput {
	out := &dnsCredentialChangeOutput{Status: status}
	out.Body.DNSCredential, out.Body.DryRun = dnsCredentialResponse(d), dryRun
	return out
}

func registerDNSCredentials(h huma.API, d Deps) {
	const tag = "dns-credentials"
	Register(h, huma.Operation{
		OperationID: "list-dns-credentials", Method: http.MethodGet, Path: "/api/v1/dns-credentials",
		Summary: "List DNS credentials", Tags: []string{tag},
	}, OpMeta{Scope: authz.ScopeCertsRead}, func(ctx context.Context, _ *struct{}) (*listDNSCredentialsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsRead); err != nil {
			return nil, err
		}
		all, err := d.Certs.ListDNSCredentials(ctx)
		if err != nil {
			return nil, certsError(ctx, d.Log, err)
		}
		out := &listDNSCredentialsOutput{}
		out.Body.DNSCredentials = make([]dnsCredentialBody, 0, len(all))
		for _, c := range all {
			out.Body.DNSCredentials = append(out.Body.DNSCredentials, dnsCredentialResponse(c))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-dns-credential", Method: http.MethodGet, Path: "/api/v1/dns-credentials/{id}",
		Summary: "Get a DNS credential", Tags: []string{tag},
	}, OpMeta{Scope: authz.ScopeCertsRead}, func(ctx context.Context, in *objectIDInput) (*getDNSCredentialOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsRead); err != nil {
			return nil, err
		}
		c, err := d.Certs.GetDNSCredential(ctx, in.ID)
		if err != nil {
			return nil, certsError(ctx, d.Log, err)
		}
		out := &getDNSCredentialOutput{}
		out.Body.DNSCredential = dnsCredentialResponse(c)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-dns-credential", Method: http.MethodPost, Path: "/api/v1/dns-credentials",
		Summary:       "Create a DNS credential",
		Description:   "Answers 201, or 200 with dry_run=true (nothing is saved). The values are checked against the provider (422 dns_credentials_invalid) and are never returned.",
		Tags:          []string{tag},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: authz.ScopeCertsWrite}, func(ctx context.Context, in *createDNSCredentialInput) (*dnsCredentialChangeOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsWrite); err != nil {
			return nil, err
		}
		c, err := d.Certs.CreateDNSCredential(ctx, actorOf(ctx, in.ip), dnsCredentialModel(in.Body), in.DryRun)
		if err != nil {
			return nil, certsError(ctx, d.Log, err)
		}
		status := http.StatusCreated
		if in.DryRun {
			status = http.StatusOK
		}
		return dnsCredentialChange(status, c, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "update-dns-credential", Method: http.MethodPut, Path: "/api/v1/dns-credentials/{id}",
		Summary:     "Update a DNS credential",
		Description: "Name and provider are replaced. Values sent replace all stored values (they are not merged): send every setting again, also to change one. Without values the stored ones stay (rename only); changing the provider then answers 422.",
		Tags:        []string{tag},
	}, OpMeta{Scope: authz.ScopeCertsWrite}, func(ctx context.Context, in *updateDNSCredentialInput) (*dnsCredentialChangeOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsWrite); err != nil {
			return nil, err
		}
		c, err := d.Certs.UpdateDNSCredential(ctx, actorOf(ctx, in.ip), in.ID, dnsCredentialModel(in.Body), in.DryRun)
		if err != nil {
			return nil, certsError(ctx, d.Log, err)
		}
		return dnsCredentialChange(http.StatusOK, c, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-dns-credential", Method: http.MethodDelete, Path: "/api/v1/dns-credentials/{id}",
		Summary: "Delete a DNS credential", Description: "Answers 409 in_use while a certificate uses it.",
		Tags: []string{tag},
	}, OpMeta{Scope: authz.ScopeCertsDelete}, func(ctx context.Context, in *mutateObjectIDInput) (*dnsCredentialChangeOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsDelete); err != nil {
			return nil, err
		}
		c, err := d.Certs.DeleteDNSCredential(ctx, actorOf(ctx, in.ip), in.ID, in.DryRun)
		if err != nil {
			return nil, certsError(ctx, d.Log, err)
		}
		return dnsCredentialChange(http.StatusOK, c, in.DryRun), nil
	})
}

func dnsCredentialModel(b dnsCredentialInputBody) certs.DNSCredential {
	return certs.DNSCredential{Name: b.Name, Provider: b.Provider, Values: maps.Clone(b.Values)}
}
