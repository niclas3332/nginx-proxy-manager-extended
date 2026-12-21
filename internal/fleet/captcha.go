package fleet

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

// maxCaptchaAnswer caps the answer of POST /fleet/captcha-secret (provider, site key ≤ 255 and secret ≤ 512 bytes).
const maxCaptchaAnswer = 16 << 10

// CaptchaCredentials are an instance's captcha provider ("" = none), site key and plain secret ("" = none). They
// cross only the fleet transport from an instance to its controller (copy-captcha-secret); never an API answer, a log
// line or the audit log.
type CaptchaCredentials struct {
	Provider string `json:"provider"`
	SiteID   string `json:"site_id"`
	Secret   string `json:"secret"`
}

// CaptchaSource reads this instance's captcha credentials (crowdsec.Service.CaptchaCredentials).
type CaptchaSource func(ctx context.Context) (CaptchaCredentials, error)

// RemoteProblem is a problem answer of an instance to an internal fleet call.
type RemoteProblem struct {
	Status             int
	Code, Detail, Hint string
}

func (e *RemoteProblem) Error() string {
	return fmt.Sprintf("fleet: instance answered %d %s", e.Status, e.Code)
}

// captchaSecret is POST /fleet/captcha-secret: this instance's captcha provider, site key and secret for the
// controller, which writes them to other instances. Only the controller connection reaches /fleet/ paths, and only
// while the fleet token holds settings:write on all resources (the right to change these settings here); else 403
// missing_scope. The answer is never cached and never logged; every answered read is recorded here as
// fleet.captcha_secret_read (actor: the controller and its acting user, never the secret).
func (m *Member) captchaSecret(w http.ResponseWriter, r *http.Request) {
	ok, err := m.holdsGlobal(r.Context(), authz.ScopeSettingsWrite)
	if err != nil {
		m.o.Log.Error("fleet: read the rights of the controller for the captcha secret", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal_error", "Internal error.", "Check the npme log.")
		return
	}
	if !ok {
		writeProblem(w, http.StatusForbidden, "missing_scope", "The controller's rights on this instance do not include settings:write.",
			"Give the controller a preset with settings:write on this instance (full-admin).")
		return
	}
	c, err := m.o.CaptchaSecret(r.Context())
	if err != nil {
		m.o.Log.Error("fleet: read the captcha settings", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal_error", "Internal error.", "Check the npme log.")
		return
	}
	label := m.controllerName()
	if a := internalActor(r.Context()); a != "" {
		label += " (" + a + ")"
	}
	m.audit(r.Context(), authz.Principal{Kind: authz.PrincipalFleet, Label: label}, "fleet.captcha_secret_read",
		map[string]any{"provider": c.Provider, "secret_set": c.Secret != ""})
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, c)
}

// CaptchaSecret reads the captcha credentials of a managed instance over the fleet transport (controller only); actor
// is the acting user, recorded by the instance. An instance that refuses answers a *RemoteProblem; an instance
// without the route (another npme version) a *RemoteProblem with code fleet_version_mismatch.
func (s *Service) CaptchaSecret(ctx context.Context, instanceID, actor string) (CaptchaCredentials, error) {
	c, err := s.needController(ctx)
	if err != nil {
		return CaptchaCredentials{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://fleet/fleet/captcha-secret", http.NoBody)
	if err != nil {
		return CaptchaCredentials{}, err
	}
	req.Header.Set(headerActor, cleanActor(actor))
	resp, err := c.Do(ctx, instanceID, req)
	if err != nil {
		return CaptchaCredentials{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCaptchaAnswer+1))
	if err != nil {
		return CaptchaCredentials{}, err
	}
	if len(body) > maxCaptchaAnswer {
		return CaptchaCredentials{}, &RemoteProblem{Status: http.StatusBadGateway, Code: "fleet_instance_error", Detail: "The instance's answer is too large."}
	}
	if resp.StatusCode != http.StatusOK {
		var p struct{ Code, Detail, Hint string }
		if json.Unmarshal(body, &p) != nil || p.Code == "" {
			if resp.StatusCode == http.StatusNotFound {
				return CaptchaCredentials{}, &RemoteProblem{Status: http.StatusConflict, Code: "fleet_version_mismatch",
					Detail: "The instance does not know this operation: it runs another npme version.", Hint: "Update the instance to the controller's npme version."}
			}
			return CaptchaCredentials{}, &RemoteProblem{Status: http.StatusBadGateway, Code: "fleet_instance_error", Detail: fmt.Sprintf("The instance answered HTTP %d.", resp.StatusCode)}
		}
		return CaptchaCredentials{}, &RemoteProblem{Status: resp.StatusCode, Code: p.Code, Detail: p.Detail, Hint: p.Hint}
	}
	var out CaptchaCredentials
	if err := json.Unmarshal(body, &out); err != nil {
		return CaptchaCredentials{}, &RemoteProblem{Status: http.StatusBadGateway, Code: "fleet_instance_error", Detail: "The instance's answer is not valid."}
	}
	return out, nil
}
