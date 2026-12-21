package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"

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
		Access string `json:"access" enum:"network,loopback" example:"loopback" doc:"loopback needs an enabled admin host whose certificate is valid and not expired, and a request through the admin host or from this machine (else 409 admin_host_required)"`
	}
}

func adminHostRequired() error {
	return Err(http.StatusConflict, "admin_host_required",
		"Port 8081 can only be limited when the admin host works.",
		"Finish the admin host and its certificate first (setup wizard steps 2–5).")
}

// notThroughAdminHost answers a loopback request that did not come through the admin host: the browser would lock
// itself out of port 8081.
func notThroughAdminHost() error {
	return Err(http.StatusConflict, "admin_host_required",
		"Port 8081 can only be limited from the admin domain, so this browser keeps access.",
		"Open npme on your admin domain (https://<admin host>) and switch to loopback there.")
}

// keepsAccess reports whether the client keeps access after the switch to loopback: the request came through the
// admin host, or from this machine.
func keepsAccess(ctx context.Context, ip string) bool {
	if _, ok := adminRequestFrom(ctx); ok {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	return err == nil && addr.Unmap().WithZone("").IsLoopback()
}

// adminPortResponse returns the stored access mode with the allowlist of NPME_ADMIN_ALLOW.
func (d Deps) adminPortResponse(a adminnet.Access) *adminPortSettingsOutput {
	allow := d.AdminAllow
	if allow == nil {
		allow = []string{}
	}
	return &adminPortSettingsOutput{Body: adminPortSettingsBody{Access: string(a), Allowlist: allow}}
}

// AdminHostWorks reports whether an enabled admin host exists whose certificate is valid, has a PEM chain and is
// not expired (an uploaded certificate keeps status valid after it expires).
func (d Deps) AdminHostWorks(ctx context.Context) (bool, error) {
	_, ok, err := d.AdminHostDomain(ctx)
	return ok, err
}

// AdminHostDomain returns the first domain of the usable admin host (see AdminHostWorks); ok is false without one.
func (d Deps) AdminHostDomain(ctx context.Context) (string, bool, error) {
	if d.Proxy == nil || d.Certs == nil {
		return "", false, nil
	}
	list, err := d.Proxy.ListHosts(ctx)
	if err != nil {
		return "", false, err
	}
	for _, h := range list {
		ok, err := d.adminHostUsable(ctx, h)
		if err != nil {
			return "", false, err
		}
		if ok && len(h.Domains) > 0 {
			return h.Domains[0], true, nil
		}
	}
	return "", false, nil
}

// adminHostUsable reports whether h is an enabled admin host whose certificate is valid, has a PEM chain and is not
// expired.
func (d Deps) adminHostUsable(ctx context.Context, h hosts.Host) (bool, error) {
	if d.Certs == nil || h.Kind != hosts.KindAdmin || !h.Enabled || h.CertificateID == "" {
		return false, nil
	}
	c, err := d.Certs.GetCertificate(ctx, h.CertificateID)
	if errors.Is(err, hosts.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return c.Status == certs.StatusValid && c.Ready() && d.Now().Before(c.NotAfter), nil
}

// loopbackGuard protects the only way in while port 8081 is limited to this machine: a change of the stored admin
// host that would leave it deleted (after == nil), disabled, no longer an admin host, or without a valid, issued and
// unexpired certificate is refused with 409 admin_host_required. Call it only when the stored host is the admin host
// (also on dry runs). It holds for sessions, API tokens and MCP alike.
func (d Deps) loopbackGuard(ctx context.Context, after *hosts.Host) error {
	if d.Store == nil {
		return nil
	}
	a, err := adminnet.LoadAccess(ctx, d.Store)
	if a == "" {
		d.Log.Error("admin host change: load the admin port access", "error", err)
		return internalError()
	}
	if a != adminnet.AccessLoopback { // an unreadable stored value counts as network, like the gate
		return nil
	}
	if after != nil {
		ok, err := d.adminHostUsable(ctx, *after)
		if err != nil {
			d.Log.Error("admin host change: check the certificate", "error", err)
			return internalError()
		}
		if ok {
			return nil
		}
	}
	return Err(http.StatusConflict, "admin_host_required",
		"Port 8081 is limited to this machine; this change would leave no working admin host.",
		"Set port 8081 to network first (Settings → Admin port 8081).")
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
		Description: "loopback limits the admin port (8081) to this machine. It needs an enabled admin host whose certificate is valid and " +
			"not expired, and the request must come through the admin host, from this machine or from a fleet controller (else 409 admin_host_required). npme reset-admin --admin-port-only sets network again. Recorded in the audit log as settings.admin_port_updated.",
	}, OpMeta{SessionOnly: true, FleetSession: true, Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateAdminPortSettingsInput) (*adminPortSettingsOutput, error) {
		p, _ := authz.FromContext(ctx)
		a := adminnet.Access(in.Body.Access)
		if a == adminnet.AccessLoopback {
			ok, err := d.AdminHostWorks(ctx)
			if err != nil {
				d.Log.Error("update admin port settings: check the admin host", "error", err)
				return nil, internalError()
			}
			if !ok {
				return nil, adminHostRequired()
			}
			// A controller reaches this instance over the fleet connection, never through port 8081, so it keeps access.
			if p.Kind != authz.PrincipalFleet && !keepsAccess(ctx, in.ip) {
				return nil, notThroughAdminHost()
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
