package api

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"slices"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleetapply"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

type certificateInputBody struct {
	Name            string   `json:"name" minLength:"1" example:"Shop"`
	Source          string   `json:"source" example:"acme" doc:"acme (issued by Let's Encrypt or another ACME CA) or custom (uploaded)"`
	Domains         []string `json:"domains,omitempty" doc:"acme only. Wildcards (*.example.com) need challenge dns."`
	Challenge       string   `json:"challenge,omitempty" example:"http" doc:"acme only: http or dns"`
	DNSCredentialID string   `json:"dns_credential_id,omitempty" doc:"acme only: required for challenge dns"`
	Email           string   `json:"email,omitempty" doc:"acme only: contact address for the ACME account"`
	Staging         bool     `json:"staging,omitempty" doc:"acme only: use the staging CA of Let's Encrypt (certificates are not trusted)"`
	KeyType         string   `json:"key_type,omitempty" example:"ec256" doc:"acme only: ec256 (default), ec384, rsa2048 or rsa4096"`
	CertPEM         string   `json:"cert_pem,omitempty" doc:"custom only: certificate chain in PEM, leaf first. On update, omit cert_pem and key_pem to only rename the certificate; the uploaded certificate stays."`
	KeyPEM          string   `json:"key_pem,omitempty" doc:"custom only: private key in PEM. Never returned."`
}

type certificateBody struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Source          string    `json:"source"`
	Domains         []string  `json:"domains" doc:"For custom certificates: the names read from the uploaded certificate"`
	Challenge       string    `json:"challenge,omitempty"`
	DNSCredentialID string    `json:"dns_credential_id,omitempty"`
	Email           string    `json:"email,omitempty"`
	Staging         bool      `json:"staging"`
	KeyType         string    `json:"key_type,omitempty"`
	Status          string    `json:"status" doc:"pending, valid or failed"`
	Issuer          string    `json:"issuer,omitempty" doc:"Common name of the issuer of the leaf certificate; empty until a certificate exists"`
	Expired         bool      `json:"expired" doc:"not_after is in the past"`
	NotBefore       time.Time `json:"not_before,omitzero"`
	NotAfter        time.Time `json:"not_after,omitzero"`
	LastError       string    `json:"last_error,omitempty" doc:"Error of the last failed order, without credentials"`
	Failures        int       `json:"failures" doc:"Consecutive failed orders"`
	NextAttemptAt   time.Time `json:"next_attempt_at,omitzero" doc:"When the next order is tried"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
	// FleetManaged is set on list and get answers only.
	FleetManaged bool `json:"fleet_managed,omitempty" doc:"true for a copy shared by the fleet controller: change it there (else 409 fleet_managed)"`
}

type certificateChangeOutput struct {
	Status int
	Body   struct {
		Certificate certificateBody `json:"certificate"`
		DryRun      bool            `json:"dry_run"`
	}
}

type listCertificatesOutput struct {
	Body struct {
		Certificates []certificateBody `json:"certificates"`
	}
}

type getCertificateOutput struct {
	Body struct {
		Certificate certificateBody `json:"certificate"`
	}
}

type createCertificateInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate without saving"`
	Body   certificateInputBody
}

type updateCertificateInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate without saving"`
	Body   certificateInputBody
}

type renewCertificateInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Check that the certificate can be renewed and return it as it would be after the request, without changing anything"`
}

func certificateModel(b certificateInputBody) certs.Certificate {
	return certs.Certificate{
		Name: b.Name, Source: b.Source, Domains: slices.Clone(b.Domains), Challenge: b.Challenge,
		DNSCredentialID: b.DNSCredentialID, Email: b.Email, Staging: b.Staging, KeyType: b.KeyType,
		CertPEM: b.CertPEM, KeyPEM: b.KeyPEM,
	}
}

// leafIssuer returns the common name of the issuer of the first certificate in the PEM chain.
func leafIssuer(certPEM string) string {
	rest := []byte(certPEM)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return ""
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return ""
		}
		return c.Issuer.CommonName
	}
}

// certificateResponse never contains the PEM or the key.
func certificateResponse(c certs.Certificate, now time.Time) certificateBody {
	return certificateBody{
		ID: c.ID, Name: c.Name, Source: c.Source, Domains: append([]string{}, c.Domains...), Challenge: c.Challenge,
		DNSCredentialID: c.DNSCredentialID, Email: c.Email, Staging: c.Staging, KeyType: c.KeyType, Status: c.Status,
		Issuer: leafIssuer(c.CertPEM), Expired: c.Ready() && !c.NotAfter.IsZero() && c.NotAfter.Before(now),
		NotBefore: c.NotBefore, NotAfter: c.NotAfter, LastError: c.LastError, Failures: c.Failures,
		NextAttemptAt: c.NextAttemptAt, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
	}
}

// adminCertScope: changing or deleting the certificate of the admin host also needs settings:write.
func adminCertScope(ctx context.Context, d Deps, id string) error {
	p, _ := authz.FromContext(ctx)
	return adminRefScope(ctx, d, p, func(h hosts.Host) bool { return h.CertificateID == id })
}

func registerCertificates(h huma.API, d Deps) {
	const tag = "certificates"
	change := func(status int, c certs.Certificate, dryRun bool) *certificateChangeOutput {
		out := &certificateChangeOutput{Status: status}
		out.Body.Certificate, out.Body.DryRun = certificateResponse(c, d.Now()), dryRun
		return out
	}

	Register(h, huma.Operation{
		OperationID: "list-certificates", Method: http.MethodGet, Path: "/api/v1/certificates",
		Summary: "List certificates", Tags: []string{tag},
	}, OpMeta{Scope: authz.ScopeCertsRead}, func(ctx context.Context, _ *struct{}) (*listCertificatesOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsRead); err != nil {
			return nil, err
		}
		all, err := d.Certs.ListCertificates(ctx)
		if err != nil {
			return nil, certsError(ctx, d.Log, err)
		}
		out := &listCertificatesOutput{}
		out.Body.Certificates = make([]certificateBody, 0, len(all))
		now := d.Now()
		for _, c := range all {
			b := certificateResponse(c, now)
			b.FleetManaged = d.Certs.FleetManaged(ctx, fleetapply.KindCertificate, c.ID)
			out.Body.Certificates = append(out.Body.Certificates, b)
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-certificate", Method: http.MethodGet, Path: "/api/v1/certificates/{id}",
		Summary: "Get a certificate", Tags: []string{tag},
	}, OpMeta{Scope: authz.ScopeCertsRead}, func(ctx context.Context, in *objectIDInput) (*getCertificateOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsRead); err != nil {
			return nil, err
		}
		c, err := d.Certs.GetCertificate(ctx, in.ID)
		if err != nil {
			return nil, certsError(ctx, d.Log, err)
		}
		out := &getCertificateOutput{}
		out.Body.Certificate = certificateResponse(c, d.Now())
		out.Body.Certificate.FleetManaged = d.Certs.FleetManaged(ctx, fleetapply.KindCertificate, c.ID)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-certificate", Method: http.MethodPost, Path: "/api/v1/certificates",
		Summary: "Create a certificate",
		Description: "Answers 201, or 200 with dry_run=true (nothing is saved). An ACME certificate starts as pending and is ordered in the background; " +
			"poll status. A custom certificate is parsed and served at once. The private key is never returned.",
		Tags:          []string{tag},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: authz.ScopeCertsWrite}, func(ctx context.Context, in *createCertificateInput) (*certificateChangeOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsWrite); err != nil {
			return nil, err
		}
		c, err := d.Certs.CreateCertificate(ctx, actorOf(ctx, in.ip), certificateModel(in.Body), in.DryRun)
		if err != nil {
			return nil, certsError(ctx, d.Log, err)
		}
		status := http.StatusCreated
		if in.DryRun {
			status = http.StatusOK
		}
		return change(status, c, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "update-certificate", Method: http.MethodPut, Path: "/api/v1/certificates/{id}",
		Summary: "Replace a certificate",
		Description: "ACME: a changed order (domains, challenge, credential, key type, staging) sets status pending; the old certificate is served until the new one arrives. " +
			"Custom: a new cert_pem and key_pem replace the upload; without both, only the name changes. " +
			"A new upload for a certificate that a host serves is loaded into nginx before it is saved: if nginx rejects it, the answer is 422 nginx_config_invalid and nothing is saved. " +
			"Changing the certificate of the admin host also needs settings:write.",
		Tags: []string{tag},
	}, OpMeta{Scope: authz.ScopeCertsWrite}, func(ctx context.Context, in *updateCertificateInput) (*certificateChangeOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsWrite); err != nil {
			return nil, err
		}
		if err := adminCertScope(ctx, d, in.ID); err != nil {
			return nil, err
		}
		c, err := d.Certs.UpdateCertificate(ctx, actorOf(ctx, in.ip), in.ID, certificateModel(in.Body), in.DryRun)
		if err != nil {
			return nil, certsError(ctx, d.Log, err)
		}
		return change(http.StatusOK, c, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-certificate", Method: http.MethodDelete, Path: "/api/v1/certificates/{id}",
		Summary:     "Delete a certificate",
		Description: "Answers 409 in_use while a host uses the certificate. Deleting the certificate of the admin host also needs settings:write.",
		Tags:        []string{tag},
	}, OpMeta{Scope: authz.ScopeCertsDelete}, func(ctx context.Context, in *mutateObjectIDInput) (*certificateChangeOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsDelete); err != nil {
			return nil, err
		}
		if err := adminCertScope(ctx, d, in.ID); err != nil {
			return nil, err
		}
		c, err := d.Certs.DeleteCertificate(ctx, actorOf(ctx, in.ip), in.ID, in.DryRun)
		forgetShare(ctx, d, fleetapply.KindCertificate, in.ID, in.DryRun, err)
		if err != nil {
			return nil, certsError(ctx, d.Log, err)
		}
		return change(http.StatusOK, c, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "renew-certificate", Method: http.MethodPost, Path: "/api/v1/certificates/{id}/renew",
		Summary:     "Renew a certificate now",
		Description: "Sets the ACME certificate to pending and wakes the worker; the order runs in the background. Resets the failure backoff and last_error. Custom certificates answer 422 not_renewable.",
		Tags:        []string{tag},
	}, OpMeta{Scope: authz.ScopeCertsWrite}, func(ctx context.Context, in *renewCertificateInput) (*certificateChangeOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeCertsWrite); err != nil {
			return nil, err
		}
		c, err := d.Certs.RenewCertificate(ctx, actorOf(ctx, in.ip), in.ID, in.DryRun)
		if err != nil {
			return nil, certsError(ctx, d.Log, err)
		}
		return change(http.StatusOK, c, in.DryRun), nil
	})
}
