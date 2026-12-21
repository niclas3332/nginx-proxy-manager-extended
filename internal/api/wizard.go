package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/adminnet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/wizard"
)

type wizardAdminHostBody struct {
	_             struct{} `nullable:"true"`
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Domains       []string `json:"domains"`
	CertificateID string   `json:"certificate_id"`
	Enabled       bool     `json:"enabled"`
}

type wizardCertificateBody struct {
	_         struct{}   `nullable:"true"`
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Status    string     `json:"status" enum:"pending,valid,failed" doc:"Issuance status"`
	LastError string     `json:"last_error" doc:"Error of the last failed issuance, as plain text"`
	NotAfter  *time.Time `json:"not_after" doc:"Expiry of the issued certificate; null before it is issued"`
}

type wizardBody struct {
	Status          string                 `json:"status" enum:"in_progress,completed,skipped" doc:"State of the setup wizard; instances claimed before the wizard existed report completed"`
	Domain          string                 `json:"domain" doc:"Admin domain chosen in the wizard; empty before"`
	CertificateID   string                 `json:"certificate_id" doc:"Certificate created in the wizard; empty before"`
	TOTPEnabled     bool                   `json:"totp_enabled" doc:"Whether the logged-in user has TOTP enabled"`
	ViaAdminHost    bool                   `json:"via_admin_host" doc:"True when this request came through the admin host (admin domain)"`
	AdminHost       *wizardAdminHostBody   `json:"admin_host" doc:"The admin host, or null when none exists"`
	Certificate     *wizardCertificateBody `json:"certificate" doc:"The wizard's certificate, else the admin host's; null when neither exists"`
	AdminPortAccess string                 `json:"admin_port_access" enum:"network,loopback" doc:"Who may use the admin port (8081)"`
	AdminAllowlist  []string               `json:"admin_allowlist" doc:"Address ranges of NPME_ADMIN_ALLOW (loopback included)"`
	HTTPPort        int                    `json:"http_port" doc:"nginx HTTP port inside the container (NPME_HTTP_PORT)"`
	HTTPSPort       int                    `json:"https_port" doc:"nginx HTTPS port inside the container (NPME_HTTPS_PORT)"`
	StreamHosts     int                    `json:"stream_hosts" doc:"Number of stream hosts; a stream relaying to the published HTTP or HTTPS port bypasses the admin host's network rule"`
}

type wizardOutput struct {
	Body wizardBody
}

type updateWizardInput struct {
	clientInfo
	Body struct {
		Status        string `json:"status" enum:"in_progress,completed,skipped" doc:"New wizard state"`
		Domain        string `json:"domain,omitempty" maxLength:"253" example:"npme.example.com" doc:"Admin domain; omitted keeps the stored one. A changed domain without certificate_id clears the stored certificate."`
		CertificateID string `json:"certificate_id,omitempty" maxLength:"64" doc:"Certificate created for the admin domain; omitted keeps the stored one"`
	}
}

type wizardDomainInput struct {
	Body struct {
		Domain string `json:"domain" maxLength:"253" example:"npme.example.com" doc:"A full domain name, no wildcard, no IP address"`
	}
}

type domainCheckOutput struct {
	Body struct {
		Domain    string   `json:"domain" doc:"The checked domain, normalized"`
		Addresses []string `json:"addresses" doc:"A and AAAA addresses of the domain"`
		Result    string   `json:"result" enum:"ok,dns_not_found,not_reachable,other_server,nginx_off" doc:"ok: npme answered through the domain on port 80. dns_not_found: no A/AAAA record. not_reachable: nothing answered on port 80. other_server: another server answered. nginx_off: nginx does not run."`
		Detail    string   `json:"detail" doc:"Plain text for the UI (error text or HTTP status)"`
	}
}

type httpsCheckOutput struct {
	Body struct {
		OK       bool       `json:"ok" doc:"True when nginx serves a trusted certificate for the domain and the admin host answers"`
		Detail   string     `json:"detail" doc:"Plain text for the UI"`
		NotAfter *time.Time `json:"not_after" doc:"Expiry of the served certificate; null when TLS failed"`
	}
}

// wizardDomain normalizes and checks a domain for the wizard: a full domain name, no wildcard, no IP address
// (including all-numeric names like 10.0.0.010), no localhost or *.localhost. Any other input is 422 invalid_input.
func wizardDomain(s string) (string, error) {
	bad := func(reason string) error {
		return Err(http.StatusUnprocessableEntity, "invalid_input", "domain: "+reason,
			"Enter a full domain name like npme.example.com, without wildcard, port, path or IP address.")
	}
	t := strings.TrimSpace(s)
	if strings.HasPrefix(t, "*.") {
		return "", bad("a wildcard is not allowed")
	}
	if _, err := netip.ParseAddr(strings.Trim(t, "[]")); err == nil {
		return "", bad("an IP address is not allowed")
	}
	d, err := hosts.NormalizeDomain("domain", t)
	if err != nil {
		return "", bad("not a valid domain name")
	}
	if err := hosts.ValidDomain("domain", d); err != nil || strings.HasPrefix(d, "*.") {
		return "", bad("not a valid domain name")
	}
	if d == "localhost" || strings.HasSuffix(d, ".localhost") {
		return "", bad("localhost names are not allowed")
	}
	if strings.Trim(d, "0123456789.") == "" {
		return "", bad("an IP address is not allowed")
	}
	return d, nil
}

// checker returns the wizard checker; without one the checks answer like NPME_NGINX=off.
func (d Deps) checker() *wizard.Checker {
	if d.Checker == nil {
		return &wizard.Checker{}
	}
	return d.Checker
}

// wizardResponse combines the stored wizard state with the live facts: TOTP, admin host, certificate, admin port.
func (d Deps) wizardResponse(ctx context.Context, st auth.WizardState) (*wizardOutput, error) {
	p, _ := authz.FromContext(ctx)
	out := &wizardOutput{}
	b := &out.Body
	b.Status, b.Domain, b.CertificateID = string(st.Status), st.Domain, st.CertificateID
	b.HTTPPort, b.HTTPSPort = d.HTTPPort, d.HTTPSPort
	_, b.ViaAdminHost = adminRequestFrom(ctx)
	b.AdminAllowlist = d.AdminAllow
	if b.AdminAllowlist == nil {
		b.AdminAllowlist = []string{}
	}

	user, err := d.Users.GetByID(ctx, p.UserID)
	if err != nil {
		return nil, err
	}
	b.TOTPEnabled = user.TOTPEnabled

	access, err := adminnet.LoadAccess(ctx, d.Store)
	if access == "" {
		return nil, err
	}
	if err != nil {
		d.Log.Error("setup wizard: admin port access", "error", err) // invalid stored value: the gate uses network
	}
	b.AdminPortAccess = string(access)

	if d.Proxy != nil {
		list, err := d.Proxy.ListHosts(ctx)
		if err != nil {
			return nil, err
		}
		for _, h := range list {
			switch h.Kind {
			case hosts.KindStream:
				b.StreamHosts++
			case hosts.KindAdmin:
				if b.AdminHost == nil {
					domains := h.Domains
					if domains == nil {
						domains = []string{}
					}
					b.AdminHost = &wizardAdminHostBody{ID: h.ID, Name: h.Name, Domains: domains, CertificateID: h.CertificateID, Enabled: h.Enabled}
				}
			}
		}
	}

	certID := st.CertificateID
	if certID == "" && b.AdminHost != nil {
		certID = b.AdminHost.CertificateID
	}
	if certID != "" && d.Certs != nil {
		c, err := d.Certs.GetCertificate(ctx, certID)
		switch {
		case errors.Is(err, hosts.ErrNotFound): // deleted since: no certificate
		case err != nil:
			return nil, err
		default:
			b.Certificate = &wizardCertificateBody{ID: c.ID, Name: c.Name, Status: c.Status, LastError: c.LastError}
			if c.Ready() && !c.NotAfter.IsZero() {
				na := c.NotAfter.UTC()
				b.Certificate.NotAfter = &na
			}
		}
	}
	return out, nil
}

// loadWizard returns the stored state; an unreadable value is logged and reads as completed.
func (d Deps) loadWizard(ctx context.Context) (auth.WizardState, error) {
	st, err := auth.LoadWizard(ctx, d.Store)
	if st.Status == "" {
		return st, err
	}
	if err != nil {
		d.Log.Error("setup wizard state", "error", err)
	}
	return st, nil
}

func registerWizard(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "get-setup-wizard", Method: http.MethodGet, Path: "/api/v1/setup/wizard",
		Summary: "Get the setup wizard state", Tags: []string{"setup"},
		Description: "Combines the stored wizard state with live facts (TOTP, admin host, its certificate, admin port access), " +
			"so a reload or a second browser resumes at the right step.",
	}, OpMeta{SessionOnly: true, FleetSession: true}, func(ctx context.Context, _ *struct{}) (*wizardOutput, error) {
		st, err := d.loadWizard(ctx)
		if err != nil {
			d.Log.Error("get setup wizard", "error", err)
			return nil, internalError()
		}
		out, err := d.wizardResponse(ctx, st)
		if err != nil {
			d.Log.Error("get setup wizard", "error", err)
			return nil, internalError()
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-setup-wizard", Method: http.MethodPut, Path: "/api/v1/setup/wizard",
		Summary: "Update the setup wizard state", Tags: []string{"setup"},
		Description: "Stores the wizard state, the chosen domain and the certificate. skipped and completed end the wizard; " +
			"in_progress starts it again. Recorded in the audit log as setup.wizard_updated.",
	}, OpMeta{SessionOnly: true, FleetSession: true, Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateWizardInput) (*wizardOutput, error) {
		p, _ := authz.FromContext(ctx)
		st, err := d.loadWizard(ctx)
		if err != nil {
			d.Log.Error("update setup wizard", "error", err)
			return nil, internalError()
		}
		if in.Body.Domain != "" {
			domain, err := wizardDomain(in.Body.Domain)
			if err != nil {
				return nil, err
			}
			if domain != st.Domain && in.Body.CertificateID == "" {
				st.CertificateID = "" // the stored certificate belongs to the old domain
			}
			st.Domain = domain
		}
		if in.Body.CertificateID != "" {
			if d.Certs == nil {
				return nil, internalError()
			}
			_, err := d.Certs.GetCertificate(ctx, in.Body.CertificateID)
			if errors.Is(err, hosts.ErrNotFound) {
				return nil, Err(http.StatusUnprocessableEntity, "invalid_input", "certificate_id: no such certificate",
					"Send the id of an existing certificate (GET /api/v1/certificates).")
			}
			if err != nil {
				d.Log.Error("update setup wizard: load certificate", "error", err)
				return nil, internalError()
			}
			st.CertificateID = in.Body.CertificateID
		}
		st.Status = auth.WizardStatus(in.Body.Status)
		st.UpdatedAt = d.Now().UTC().UnixMilli()
		if err := auth.SaveWizard(ctx, d.Store, st); err != nil {
			d.Log.Error("update setup wizard", "error", err)
			return nil, internalError()
		}
		d.record(ctx, p, in.ip, "setup.wizard_updated", "settings", "setup_wizard",
			map[string]any{"status": string(st.Status), "domain": st.Domain})
		out, err := d.wizardResponse(ctx, st)
		if err != nil {
			d.Log.Error("update setup wizard", "error", err)
			return nil, internalError()
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "check-setup-domain", Method: http.MethodPost, Path: "/api/v1/setup/wizard/domain-check",
		Summary: "Check that a domain reaches this npme", Tags: []string{"setup"},
		Description: "Resolves the domain, writes a random probe file into the ACME webroot and fetches it through " +
			"http://<domain>/.well-known/acme-challenge/ (10 s, no redirects, at most 1 KiB read). The result is advisory: " +
			"a router without NAT loopback makes a working setup fail this check.",
	}, OpMeta{SessionOnly: true, FleetSession: true, Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *wizardDomainInput) (*domainCheckOutput, error) {
		domain, err := wizardDomain(in.Body.Domain)
		if err != nil {
			return nil, err
		}
		res, err := d.checker().CheckDomain(ctx, domain)
		if err != nil {
			d.Log.Error("setup wizard domain check", "error", err)
			return nil, internalError()
		}
		out := &domainCheckOutput{}
		out.Body.Domain, out.Body.Addresses, out.Body.Result, out.Body.Detail = res.Domain, res.Addresses, res.Result, res.Detail
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "check-setup-https", Method: http.MethodPost, Path: "/api/v1/setup/wizard/https-check",
		Summary: "Check that nginx serves a trusted certificate for a domain", Tags: []string{"setup"},
		Description: "Connects to nginx's HTTPS port on this machine with the domain as SNI, verifies the certificate " +
			"against the system roots and fetches /healthz through the admin host. 503 means the certificate is not issued yet.",
	}, OpMeta{SessionOnly: true, FleetSession: true, Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *wizardDomainInput) (*httpsCheckOutput, error) {
		domain, err := wizardDomain(in.Body.Domain)
		if err != nil {
			return nil, err
		}
		res, err := d.checker().CheckHTTPS(ctx, domain)
		if err != nil {
			d.Log.Error("setup wizard HTTPS check", "error", err)
			return nil, internalError()
		}
		out := &httpsCheckOutput{}
		out.Body.OK, out.Body.Detail = res.OK, res.Detail
		if !res.NotAfter.IsZero() {
			na := res.NotAfter.UTC()
			out.Body.NotAfter = &na
		}
		return out, nil
	})
}
