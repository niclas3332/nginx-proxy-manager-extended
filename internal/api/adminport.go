package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/adminnet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/certs"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

type adminPortSettingsBody struct {
	Access    string   `json:"access" enum:"network,loopback" example:"network" doc:"network: the admin port (8081) accepts the addresses of NPME_ADMIN_ALLOW. loopback: only this machine (127.0.0.0/8, ::1), for example the Docker health check; use npme through the admin host."`
	Allowlist []string `json:"allowlist" doc:"Address ranges of NPME_ADMIN_ALLOW that the admin port accepts in mode network (loopback is always included)"`
}

type adminPortSettingsOutput struct {
	Body adminPortSettingsBody
}

type updateAdminPortSettingsInput struct {
	clientInfo
	Body struct {
		Access string `json:"access" enum:"network,loopback" example:"loopback" doc:"loopback needs an enabled admin host whose certificate is valid (else 409 admin_host_required)"`
	}
}

func adminHostRequired() error {
	return Err(http.StatusConflict, "admin_host_required",
		"Port 8081 can only be limited when the admin host works.",
		"Finish the admin host and its certificate first (setup wizard steps 2–5).")
}

// adminPortResponse returns the stored access mode with the allowlist of NPME_ADMIN_ALLOW.
func (d Deps) adminPortResponse(a adminnet.Access) *adminPortSettingsOutput {
	allow := d.AdminAllow
	if allow == nil {
		allow = []string{}
	}
	return &adminPortSettingsOutput{Body: adminPortSettingsBody{Access: string(a), Allowlist: allow}}
}

// adminHostWorks reports whether an enabled admin host exists whose certificate is valid and has a PEM chain.
func (d Deps) adminHostWorks(ctx context.Context) (bool, error) {
	if d.Proxy == nil || d.Certs == nil {
		return false, nil
	}
	list, err := d.Proxy.ListHosts(ctx)
	if err != nil {
		return false, err
	}
	for _, h := range list {
		if h.Kind != hosts.KindAdmin || !h.Enabled || h.CertificateID == "" {
			continue
		}
		c, err := d.Certs.GetCertificate(ctx, h.CertificateID)
		if errors.Is(err, hosts.ErrNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}
		if c.Status == certs.StatusValid && c.Ready() {
			return true, nil
		}
	}
	return false, nil
}

func registerAdminPort(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "get-admin-port-settings", Method: http.MethodGet, Path: "/api/v1/settings/admin-port",
		Summary: "Get the admin port access", Tags: []string{"settings"},
		Description: "Returns who may use the admin port (8081): network (NPME_ADMIN_ALLOW) or loopback (only this machine).",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, _ *struct{}) (*adminPortSettingsOutput, error) {
		a, err := adminnet.LoadAccess(ctx, d.Store)
		if a == "" {
			d.Log.Error("get admin port settings", "error", err)
			return nil, internalError()
		}
		if err != nil {
			d.Log.Error("get admin port settings", "error", err) // invalid stored value: the gate uses network
		}
		return d.adminPortResponse(a), nil
	})

	Register(h, huma.Operation{
		OperationID: "update-admin-port-settings", Method: http.MethodPut, Path: "/api/v1/settings/admin-port",
		Summary: "Change the admin port access", Tags: []string{"settings"},
		Description: "loopback limits the admin port (8081) to this machine and needs an enabled admin host whose certificate is valid " +
			"(409 admin_host_required). npme reset-admin --admin-port-only sets network again. Recorded in the audit log as settings.admin_port_updated.",
	}, OpMeta{SessionOnly: true, Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateAdminPortSettingsInput) (*adminPortSettingsOutput, error) {
		p, _ := authz.FromContext(ctx)
		a := adminnet.Access(in.Body.Access)
		if a == adminnet.AccessLoopback {
			ok, err := d.adminHostWorks(ctx)
			if err != nil {
				d.Log.Error("update admin port settings: check the admin host", "error", err)
				return nil, internalError()
			}
			if !ok {
				return nil, adminHostRequired()
			}
		}
		if err := adminnet.SaveAccess(ctx, d.Store, a); err != nil {
			d.Log.Error("update admin port settings", "error", err)
			return nil, internalError()
		}
		if d.AdminGate != nil {
			d.AdminGate.Set(a)
		}
		d.record(ctx, p, in.ip, "settings.admin_port_updated", "settings", "admin_port", map[string]any{"access": string(a)})
		return d.adminPortResponse(a), nil
	})
}
