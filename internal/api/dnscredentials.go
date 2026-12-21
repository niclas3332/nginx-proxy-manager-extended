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
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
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
	if p, ok := shareInUseProblem(err); ok {
		return p
	}
	switch {
	case errors.Is(err, fleetapply.ErrManaged):
		return fleetManagedProblem()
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
	case errors.Is(err, hosts.ErrNameTaken):
		return Err(http.StatusConflict, "name_taken", err.Error(), "Use a different name.")
	case errors.Is(err, certs.ErrNotRenewable):
		return Err(http.StatusUnprocessableEntity, "not_renewable", err.Error(),
			"Only ACME certificates can be renewed. Upload a new certificate with PUT instead.")
	case errors.Is(err, certs.ErrCredentialsInvalid):
		return Err(http.StatusUnprocessableEntity, "dns_credentials_invalid", err.Error(),
			"Check the values against the settings of the provider (GET /api/v1/dns-providers/{code}).")
	case errors.Is(err, certs.ErrIssuanceBusy):
		return Err(http.StatusServiceUnavailable, "issuance_busy", err.Error(),
			"A certificate order is running. Try again in a minute.")
	case errors.Is(err, certs.ErrRateLimited):
		return huma.ErrorWithHeaders(
			Err(http.StatusTooManyRequests, "rate_limited", "Too many DNS credential tests: at most 10 per minute.",
				"Wait a minute and test again."),
			http.Header{"Retry-After": {"60"}})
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

type dnsCredentialCheckBody struct {
	State     string    `json:"state" enum:"ok,invalid,untested" doc:"ok: a test record was created and removed; invalid: the provider refused (see error); untested: no test yet, or no domain to test with"`
	CheckedAt time.Time `json:"checked_at,omitzero" doc:"When the last test or certificate order ran"`
	Error     string    `json:"error,omitempty" doc:"Error of the provider (state invalid) or why nothing was tested (state untested), without credential values"`
	Domain    string    `json:"domain,omitempty" doc:"Domain of the test record (_acme-challenge.<domain>)"`
}

type dnsCredentialBody struct {
	ID        string                 `json:"id"`
	Name      string                 `json:"name"`
	Provider  string                 `json:"provider"`
	Fields    []string               `json:"fields" doc:"Names of the settings that are set; the values are never returned"`
	Check     dnsCredentialCheckBody `json:"check" doc:"Result of the last real test: a manual test, the background test after a save, the daily test, or a certificate order with this credential"`
	CreatedAt time.Time              `json:"created_at"`
	UpdatedAt time.Time              `json:"updated_at"`
	// FleetManaged is set on list and get answers only.
	FleetManaged bool `json:"fleet_managed,omitempty" doc:"true for a copy shared by the fleet controller: change it there (else 409 fleet_managed)"`
	// DNSManagement is set on list and get answers only.
	DNSManagement bool `json:"dns_management,omitempty" doc:"Used for DNS management on this instance (set-dns-credential-management): its zones show on the DNS page"`
}

type testDNSCredentialInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Check the request and return the stored check without testing"`
	Body   *struct {
		Domain string `json:"domain,omitempty" maxLength:"253" example:"example.com" doc:"Domain to create the test record for; a leading *. is dropped. Default: the first domain of a certificate that uses the credential"`
	}
}

type testDNSCredentialOutput struct {
	Body struct {
		Check dnsCredentialCheckBody `json:"check"`
	}
}

func dnsCredentialCheckResponse(c certs.CredentialCheck) dnsCredentialCheckBody {
	state := c.State
	if state == "" {
		state = certs.CheckUntested
	}
	return dnsCredentialCheckBody{State: state, CheckedAt: c.CheckedAt, Error: c.Error, Domain: c.Domain}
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
		Check: dnsCredentialCheckResponse(d.Check), CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt,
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
		managed := dnsManaged(ctx, d)
		for _, c := range all {
			b := dnsCredentialResponse(c)
			b.FleetManaged = d.Certs.FleetManaged(ctx, fleetapply.KindDNSCredential, c.ID)
			b.DNSManagement = managed[c.ID]
			out.Body.DNSCredentials = append(out.Body.DNSCredentials, b)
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
		out.Body.DNSCredential.FleetManaged = d.Certs.FleetManaged(ctx, fleetapply.KindDNSCredential, c.ID)
		out.Body.DNSCredential.DNSManagement = dnsManaged(ctx, d)[c.ID]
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
		OperationID: "test-dns-credential", Method: http.MethodPost, Path: "/api/v1/dns-credentials/{id}/test",
		Summary: "Test a DNS credential",
		Description: "Creates the TXT record _acme-challenge.<domain> with the stored values and removes it again (no propagation wait, at most 60 s). " +
			"The result is stored and returned; a refused value is state invalid with the error, not an error answer. Without a domain and without a certificate that uses the credential the state is untested. " +
			"At most 10 tests per minute (429 rate_limited); 503 issuance_busy while a certificate order holds the ACME lock.",
		Tags: []string{tag},
	}, OpMeta{Scope: authz.ScopeCertsWrite}, func(ctx context.Context, in *testDNSCredentialInput) (*testDNSCredentialOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsWrite); err != nil {
			return nil, err
		}
		domain := ""
		if in.Body != nil {
			domain = in.Body.Domain
		}
		c, err := d.Certs.TestDNSCredential(ctx, actorOf(ctx, in.ip), in.ID, domain, in.DryRun)
		if err != nil {
			return nil, certsError(ctx, d.Log, err)
		}
		out := &testDNSCredentialOutput{}
		out.Body.Check = dnsCredentialCheckResponse(c)
		return out, nil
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
		forgetShare(ctx, d, fleetapply.KindDNSCredential, in.ID, in.DryRun, err)
		if err != nil {
			return nil, certsError(ctx, d.Log, err)
		}
		return dnsCredentialChange(http.StatusOK, c, in.DryRun), nil
	})
}

func dnsCredentialModel(b dnsCredentialInputBody) certs.DNSCredential {
	return certs.DNSCredential{Name: b.Name, Provider: b.Provider, Values: maps.Clone(b.Values)}
}
