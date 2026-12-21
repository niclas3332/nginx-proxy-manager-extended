package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/crowdsec"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
)

type copyCaptchaSecretInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Only check: the source's settings are checked without reading its secret, every target validates the change with a placeholder secret, nothing is written"`
	Body   struct {
		From string   `json:"from" minLength:"1" maxLength:"64" example:"local" doc:"Instance that has the captcha secret: an instance ID, or local for this controller"`
		To   []string `json:"to" minItems:"1" maxItems:"100" doc:"Instances that get the provider, site key and secret: instance IDs, or local for this controller"`
	}
}

type captchaCopyResult struct {
	Instance string `json:"instance" doc:"Instance ID (local = this controller)"`
	Name     string `json:"name" doc:"Instance name"`
	OK       bool   `json:"ok" doc:"The settings were written (dry run: would be)"`
	Code     string `json:"code,omitempty" doc:"Problem code of a failed write (for example crowdsec_unreachable, fleet_unreachable, missing_scope)"`
	Detail   string `json:"detail,omitempty"`
	Hint     string `json:"hint,omitempty"`
}

type copyCaptchaSecretOutput struct {
	Body struct {
		Provider string              `json:"provider" doc:"The captcha provider written (turnstile or hcaptcha)"`
		SiteID   string              `json:"site_id" doc:"The public site key written"`
		Results  []captchaCopyResult `json:"results" doc:"One entry per target, in the order of to"`
		DryRun   bool                `json:"dry_run"`
	}
}

// captchaSecretMissing is the 409 of a source without a complete captcha setup.
func captchaSecretMissing(name string) error {
	return Err(http.StatusConflict, "captcha_secret_missing", name+" has no captcha provider with site key and secret key.",
		"Choose an instance that has them (Settings → CrowdSec → Captcha), or enter the secret key yourself.")
}

// registerFleetCaptcha registers copy-captcha-secret on a controller: the captcha provider, site key and secret of one
// instance are written to others without the secret ever leaving the servers (read on the source over the fleet
// transport, written through update-crowdsec-settings of each target).
func registerFleetCaptcha(h huma.API, d Deps, begin func(ctx context.Context, ip string) (*fleet.Service, authz.Principal, context.Context, error), root *rootHandler) {
	Register(h, huma.Operation{
		OperationID: "copy-captcha-secret", Method: http.MethodPost, Path: "/api/v1/fleet/captcha-secret/copy",
		Summary: "Use the captcha secret of one instance on others", Tags: []string{"fleet"},
		Description: "Reads the CrowdSec captcha provider, site key and secret key of the instance from (local = this controller; a managed " +
			"instance answers only while its preset for this controller has settings:write, and records fleet.captcha_secret_read) and writes " +
			"all three to every instance of to through update-crowdsec-captcha (only these fields change; the other CrowdSec settings of a " +
			"target stay). The secret is never returned, logged or written to the audit log: the targets record settings.crowdsec_updated " +
			"with captcha_secret_changed, this controller fleet.captcha_secret_copied (instance names and provider). A dry run never reads " +
			"or sends the secret: it checks the source's settings and lets every target validate a placeholder. A source without provider, " +
			"site key or secret: 409 captcha_secret_missing. Each target has its own result (a failed target does not stop the others). " +
			"Needs settings:write on all resources, and config:export-secrets on all resources when a target is not local (the secret then " +
			"leaves this controller; else 403 missing_scope). Controller only.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *copyCaptchaSecretInput) (*copyCaptchaSecretOutput, error) {
		s, p, ctx, err := begin(ctx, in.ip)
		if err != nil {
			return nil, err
		}
		if err := s.RequireController(ctx); err != nil {
			return nil, fleetError(ctx, d, err)
		}
		if d.CrowdSec == nil {
			return nil, noCrowdSec()
		}
		nameOf := func(id string) (string, bool) {
			if id == "local" {
				return s.Name(ctx), true
			}
			st, _, _, ok := s.Controller().Lookup(id)
			return st.Name, ok
		}
		fromName, ok := nameOf(in.Body.From)
		if !ok {
			return nil, Err(http.StatusNotFound, "not_found", "There is no instance with the ID in from.", "List the instances with get-fleet; local = this controller.")
		}
		var to []string
		for _, id := range in.Body.To {
			if id == in.Body.From {
				return nil, Err(http.StatusUnprocessableEntity, "invalid_input", "to must not contain the instance in from.", "Remove it from to.")
			}
			if _, ok := nameOf(id); !ok {
				return nil, Err(http.StatusNotFound, "not_found", "There is no instance with the ID "+id+".", "List the instances with get-fleet; local = this controller.")
			}
			if !slices.Contains(to, id) {
				to = append(to, id)
			}
		}
		// A secret sent to another instance can be read there by whoever controls it: like an export with secrets.
		if slices.ContainsFunc(to, func(id string) bool { return id != "local" }) && !slices.Contains(authz.GlobalScopes(p), authz.ScopeConfigExportSecrets) {
			return nil, Err(http.StatusForbidden, "missing_scope", "Copying the captcha secret to another instance needs config:export-secrets on all resources.",
				"Use a user or token with config:export-secrets (the admin's web session has it), or copy only to this controller (local).")
		}

		var src fleet.CaptchaCredentials
		switch {
		case in.DryRun:
			// never read or send the secret on a dry run: the source's settings say whether it has one
			if src, err = captchaPublic(ctx, d, root, p, in.Body.From); err != nil {
				return nil, err
			}
		case in.Body.From == "local":
			src.Provider, src.SiteID, src.Secret, err = d.CrowdSec.CaptchaCredentials(ctx)
			if err != nil {
				d.Log.Error("copy captcha secret: read the local settings", "error", err)
				return nil, internalError()
			}
		default:
			if src, err = s.CaptchaSecret(ctx, in.Body.From, p.Label); err != nil {
				var rp *fleet.RemoteProblem
				if errors.As(err, &rp) {
					return nil, Err(rp.Status, rp.Code, fromName+": "+rp.Detail, rp.Hint)
				}
				return nil, fleetError(ctx, d, err)
			}
		}
		if src.Provider == "" || src.Provider == crowdsec.CaptchaNone || src.SiteID == "" || src.Secret == "" {
			return nil, captchaSecretMissing(fromName)
		}

		out := &copyCaptchaSecretOutput{}
		out.Body.Provider, out.Body.SiteID, out.Body.DryRun = src.Provider, src.SiteID, in.DryRun
		out.Body.Results = []captchaCopyResult{}
		var written []string
		for _, id := range to {
			name, _ := nameOf(id)
			r := captchaCopyResult{Instance: id, Name: name}
			if pr := writeCaptcha(ctx, root, p, id, src, in.DryRun); pr != nil {
				r.Code, r.Detail, r.Hint = pr.Code, pr.Detail, pr.Hint
			} else {
				r.OK = true
				written = append(written, name)
			}
			out.Body.Results = append(out.Body.Results, r)
		}
		if !in.DryRun && len(written) > 0 {
			d.record(ctx, p, in.ip, "fleet.captcha_secret_copied", "settings", "crowdsec",
				map[string]any{"from": fromName, "to": written, "provider": src.Provider})
		}
		return out, nil
	})
}

// dryRunSecret stands in for the secret on a dry run: it passes the validation of the targets.
const dryRunSecret = "npme-dry-run-placeholder"

// captchaPublic is the captcha state of an instance without its secret (get-crowdsec-settings): Secret is
// dryRunSecret when one is stored, else "".
func captchaPublic(ctx context.Context, d Deps, root *rootHandler, p authz.Principal, id string) (fleet.CaptchaCredentials, error) {
	if id == "local" {
		set, _, err := d.CrowdSec.Settings(ctx)
		if err == nil {
			var sec crowdsec.SecretsSet
			if sec, err = d.CrowdSec.StoredSecrets(ctx); err == nil {
				c := fleet.CaptchaCredentials{Provider: set.CaptchaProvider, SiteID: set.CaptchaSiteID}
				if sec.CaptchaSecret {
					c.Secret = dryRunSecret
				}
				return c, nil
			}
		}
		d.Log.Error("copy captcha secret: read the local settings", "error", err)
		return fleet.CaptchaCredentials{}, internalError()
	}
	status, raw := instanceCall(ctx, root, p, http.MethodGet, "/api/v1/fleet/instances/"+url.PathEscape(id)+"/api/v1/settings/crowdsec", nil)
	if status != http.StatusOK {
		return fleet.CaptchaCredentials{}, callProblem(status, raw)
	}
	var cur CrowdSecSettingsBody
	if err := json.Unmarshal(raw, &cur); err != nil {
		return fleet.CaptchaCredentials{}, callProblem(http.StatusBadGateway, nil)
	}
	c := fleet.CaptchaCredentials{Provider: cur.CaptchaProvider, SiteID: cur.CaptchaSiteID}
	if cur.CaptchaSecretSet {
		c.Secret = dryRunSecret
	}
	return c, nil
}

// writeCaptcha writes provider, site key and secret to one instance with update-crowdsec-captcha (only these fields
// change), in process (local) or through the fleet proxy. A dry run sends dryRunSecret instead of the secret. It
// returns the problem of a failed write; the secret is only in the request body.
func writeCaptcha(ctx context.Context, root *rootHandler, p authz.Principal, id string, c fleet.CaptchaCredentials, dry bool) *Problem {
	target := "/api/v1/settings/crowdsec/captcha"
	if id != "local" {
		target = "/api/v1/fleet/instances/" + url.PathEscape(id) + target
	}
	secret := c.Secret
	if dry {
		target += "?dry_run=true"
		secret = dryRunSecret
	}
	body := map[string]any{"provider": c.Provider, "site_id": c.SiteID, "secret": secret}
	if status, raw := instanceCall(ctx, root, p, http.MethodPatch, target, body); status/100 != 2 {
		return callProblem(status, raw)
	}
	return nil
}

// callProblem is the problem of a failed in-process call (its problem answer, else a generic one).
func callProblem(status int, raw []byte) *Problem {
	var pr Problem
	if json.Unmarshal(raw, &pr) == nil && pr.Code != "" {
		return &pr
	}
	return &Problem{Code: "fleet_instance_error", ErrorModel: huma.ErrorModel{Status: http.StatusBadGateway,
		Detail: "The instance answered HTTP " + http.StatusText(status) + "."}}
}
