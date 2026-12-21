package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/crowdsec"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// CrowdSecSettingsBody are the CrowdSec bouncer settings as returned (the key is never returned).
type CrowdSecSettingsBody struct {
	Enabled           bool     `json:"enabled" doc:"Pull ban decisions from the CrowdSec Local API and block their addresses"`
	LAPIURL           string   `json:"lapi_url" example:"http://crowdsec:8080" doc:"URL of the CrowdSec Local API (http or https, optional path prefix)"`
	PollSeconds       int      `json:"poll_seconds" example:"10" doc:"Seconds between two syncs (10..300)"`
	Origins           []string `json:"origins" example:"[\"crowdsec\",\"CAPI\"]" doc:"Decision origins to pull: crowdsec, cscli, CAPI, lists, console; empty = all"`
	KeySet            bool     `json:"key_set" doc:"True when a bouncer key is stored; the key is never returned"`
	InsecureTransport bool     `json:"insecure_transport" doc:"True when lapi_url is http with a public host name or address: the key then crosses the network in plain text"`
	StoredInvalid     bool     `json:"stored_invalid" doc:"true when the stored settings could not be read: CrowdSec is off until valid settings are saved; always false after a save"`
	CrowdSecExtraFields
	MachinePasswordSet bool   `json:"machine_password_set" doc:"True when a machine password is stored; it is never returned"`
	CaptchaSecretSet   bool   `json:"captcha_secret_set" doc:"True when a captcha secret is stored; it is never returned"`
	AppSecEffectiveURL string `json:"appsec_effective_url" doc:"The AppSec URL npme uses: appsec_url, or http://<LAPI host>:7422/"`
	AccessLogPath      string `json:"access_log_path" doc:"Path of the access log file inside the container"`
	RemoveProtected    bool   `json:"remove_protected" doc:"With machine_id and machine_password: npme deletes CrowdSec decisions of exact own addresses it never bans (allow list, resolved hostname entries, fleet addresses; never trusted proxy profiles or private ranges) at the LAPI, at most once per address per 5 minutes; ranges are never deleted"`
}

// CrowdSecExtraFields are the P18 settings: alert push, AppSec, access log file and captcha.
type CrowdSecExtraFields struct {
	MachineID           string `json:"machine_id" maxLength:"255" doc:"Machine name for the alert push (cscli machines add npme --password …); with machine_password every automatic scanner block is pushed to the LAPI as an alert with a ban decision (scenario npme/scanner; blocks of a honeypot host npme/honeypot). Empty: no push."`
	AppSecURL           string `json:"appsec_url" maxLength:"512" example:"http://crowdsec:7422" doc:"URL of the CrowdSec AppSec component for hosts with crowdsec_appsec; empty: http://<LAPI host>:7422/"`
	AccessLogFile       bool   `json:"access_log_file" doc:"Write every request to <data>/logs/access.log (nginx combined format with the host in front, like NPM) for CrowdSec log acquisition; rotated at 50 MiB, 3 files. Works also while enabled is false."`
	CaptchaProvider     string `json:"captcha_provider" enum:"none,turnstile,hcaptcha" doc:"Provider of the captcha page for CrowdSec captcha decisions: none (captcha decisions are skipped), turnstile (Cloudflare) or hcaptcha"`
	CaptchaSiteID       string `json:"captcha_site_id" maxLength:"255" doc:"Public site key of the captcha provider (Turnstile and hCaptcha call it sitekey); required with a provider"`
	CaptchaGraceMinutes int    `json:"captcha_grace_minutes" minimum:"0" maximum:"10080" doc:"Minutes a solved captcha is not asked again (5..10080; 0 = 240)"`
}

type crowdsecSettingsOutput struct{ Body CrowdSecSettingsBody }

type updateCrowdSecSettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the settings and check the LAPI without saving"`
	Body   struct {
		Enabled     bool     `json:"enabled" doc:"Pull ban decisions from the CrowdSec Local API and block their addresses"`
		LAPIURL     string   `json:"lapi_url" maxLength:"512" example:"http://crowdsec:8080" doc:"URL of the CrowdSec Local API (http or https, optional path prefix, no user, query or fragment); required when enabled"`
		PollSeconds int      `json:"poll_seconds,omitempty" example:"10" doc:"Seconds between two syncs (10..300); 0 or absent = 10"`
		Origins     []string `json:"origins,omitempty" maxItems:"5" doc:"Decision origins to pull: crowdsec, cscli, CAPI, lists, console; empty or absent = all"`
		Key         *string  `json:"key,omitempty" maxLength:"512" doc:"Bouncer key from cscli bouncers add npme. Absent: keep the stored key; empty: remove it; required when enabled"`
		// P18 fields: absent = off/empty (the PUT replaces the settings), secrets absent = keep
		MachineID           string  `json:"machine_id,omitempty" maxLength:"255" doc:"Machine name for the alert push; empty or absent: no push"`
		MachinePassword     *string `json:"machine_password,omitempty" maxLength:"512" doc:"Machine password. Absent: keep; empty: remove; required with machine_id"`
		AppSecURL           string  `json:"appsec_url,omitempty" maxLength:"512" example:"http://crowdsec:7422" doc:"AppSec URL; empty or absent: http://<LAPI host>:7422/"`
		AccessLogFile       bool    `json:"access_log_file,omitempty" doc:"Write <data>/logs/access.log for CrowdSec log acquisition"`
		CaptchaProvider     string  `json:"captcha_provider,omitempty" enum:"none,turnstile,hcaptcha" doc:"none (default), turnstile or hcaptcha"`
		CaptchaSiteID       string  `json:"captcha_site_id,omitempty" maxLength:"255" doc:"Public site key of the captcha provider; required with a provider"`
		CaptchaSecret       *string `json:"captcha_secret,omitempty" maxLength:"512" doc:"Secret key of the captcha provider. Absent: keep; empty: remove; required with a provider"`
		CaptchaGraceMinutes int     `json:"captcha_grace_minutes,omitempty" minimum:"0" maximum:"10080" doc:"Minutes a solved captcha is not asked again (5..10080); 0 or absent: 240"`
		RemoveProtected     *bool   `json:"remove_protected,omitempty" doc:"Delete CrowdSec decisions of never-banned addresses at the LAPI (needs the machine login); absent: true"`
	}
}

type updateCrowdSecSettingsOutput struct {
	Body struct {
		CrowdSecSettingsBody
		DryRun bool `json:"dry_run" doc:"true when the settings were only validated and checked, not saved"`
	}
}

type updateCrowdSecCaptchaInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate without saving"`
	Body   struct {
		Provider string  `json:"provider" enum:"none,turnstile,hcaptcha" doc:"Captcha provider: none (captcha decisions are skipped), turnstile or hcaptcha"`
		SiteID   string  `json:"site_id,omitempty" maxLength:"255" doc:"Public site key of the provider; required with a provider"`
		Secret   *string `json:"secret,omitempty" maxLength:"512" doc:"Secret key of the provider. Absent: keep; empty: remove; required with a provider when none is stored"`
	}
}

type CrowdSecStatusBody struct {
	State               string         `json:"state" doc:"off, starting (no sync yet), ok or failing (the current blocks stay)"`
	LastSyncAt          time.Time      `json:"last_sync_at,omitzero" doc:"Last sync attempt; absent before the first"`
	LastSuccessAt       time.Time      `json:"last_success_at,omitzero" doc:"Last successful sync; absent before the first"`
	LastError           string         `json:"last_error" doc:"Reason of the last failed sync: timeout, connection failed, TLS error, redirect not followed, HTTP <status>, invalid response, bouncer key rejected bouncer key unreadable; save the key again, or response too large; empty after a success"`
	Decisions           int            `json:"decisions" doc:"Current decisions"`
	Addresses           int            `json:"addresses" doc:"Blocked addresses (at most 100000 together with captcha)"`
	Ranges              int            `json:"ranges" doc:"Blocked ranges too large to expand (in nginx's range file, at most 10000)"`
	Captcha             int            `json:"captcha" doc:"Addresses that get the captcha page"`
	Alerts              string         `json:"alerts" doc:"Alert push: off (no machine credentials or CrowdSec off), ok or failing"`
	AlertError          string         `json:"alert_error" doc:"Reason of the last failed alert push; empty when ok"`
	Skipped             map[string]int `json:"skipped" doc:"Current decisions that block nothing, by reason: unsupported_type (not ban), unsupported_scope (not ip or range), invalid_value, range_too_large (a ban range shorter than IPv4 /16 or IPv6 /48, a captcha range shorter than IPv4 /24 or IPv6 /120), protected (never blocked: loopback, trusted proxy, allow list, private network), limit (100000 addresses reached)"`
	ProtectedRemoved24h int            `json:"protected_removed_24h" doc:"Decisions of never-banned addresses npme deleted at the LAPI in the last 24 hours (remove_protected)"`
	ProtectedError      string         `json:"protected_error" doc:"Reason of the last failed delete of such a decision (retried after 5 minutes); empty after a success or while remove_protected is off"`
}

type crowdsecStatusOutput struct{ Body CrowdSecStatusBody }

type syncCrowdSecInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Check that CrowdSec is on without starting a sync"`
}

type syncCrowdSecOutput struct {
	Body struct {
		CrowdSecStatusBody
		DryRun bool `json:"dry_run" doc:"true when no sync was started"`
	}
}

type listCrowdSecDecisionsInput struct {
	IP     string `query:"ip" maxLength:"64" example:"203.0.113.9" doc:"Only decisions that cover this address"`
	Scope  string `query:"scope" enum:"ip,range,other" doc:"Only decisions of this scope (other: any scope besides ip and range)"`
	Type   string `query:"type" enum:"ban,captcha,other" doc:"Only decisions of this type"`
	Limit  int    `query:"limit" default:"200" minimum:"1" maximum:"1000" doc:"Maximum number of decisions"`
	Cursor string `query:"cursor" maxLength:"20" doc:"next_cursor of the previous page"`
}

type crowdsecDecisionBody struct {
	ID         int64     `json:"id" doc:"Decision ID at the LAPI"`
	Type       string    `json:"type" example:"ban" doc:"ban, captcha or another type (only ban and, with a captcha provider, captcha apply)"`
	Origin     string    `json:"origin" example:"CAPI"`
	Scenario   string    `json:"scenario" example:"crowdsecurity/ssh-bf"`
	Scope      string    `json:"scope" example:"Ip"`
	Value      string    `json:"value" example:"203.0.113.9"`
	Until      time.Time `json:"until" doc:"When the decision ends"`
	Applied    bool      `json:"applied" doc:"True when the decision blocks at least one address; with ip, when it blocks that address (a protected address in a blocking range shows false with skip_reason protected)"`
	SkipReason string    `json:"skip_reason" doc:"Why nothing is blocked (see skipped of the status); empty when applied"`
}

type listCrowdSecDecisionsOutput struct {
	Body struct {
		Decisions  []crowdsecDecisionBody `json:"decisions" doc:"Newest (highest ID) first"`
		Truncated  bool                   `json:"truncated" doc:"True when more decisions match than limit"`
		NextCursor string                 `json:"next_cursor" doc:"Pass as cursor to get the next page; empty on the last page"`
	}
}

type deleteCrowdSecDecisionInput struct {
	clientInfo
	ID     int64 `path:"id" minimum:"1" doc:"Decision ID (id of list-crowdsec-decisions)"`
	DryRun bool  `query:"dry_run" doc:"Check that the decision is listed and that the machine login is set, without deleting it"`
}

type deleteCrowdSecDecisionOutput struct {
	Body struct {
		Decision crowdsecDecisionBody `json:"decision" doc:"The decision as it was listed"`
		DryRun   bool                 `json:"dry_run" doc:"true when the decision was only checked and not deleted"`
	}
}

func noCrowdSec() error {
	return Err(http.StatusServiceUnavailable, "internal_error", "CrowdSec is not set up on this instance.",
		"Restart npme; if it persists, check the server logs.")
}

func crowdsecDisabled() error {
	return Err(http.StatusConflict, "crowdsec_disabled", "CrowdSec is off.",
		"Turn it on in Settings → CrowdSec (update-crowdsec-settings with enabled=true).")
}

func crowdsecMachineRequired() error {
	return Err(http.StatusConflict, "crowdsec_machine_required", "Removing a CrowdSec block needs the machine login.",
		"Enter Machine ID and Machine password in Settings → CrowdSec.")
}

// crowdsecLAPIError is the 502 of a failed delete at the LAPI; class is a fixed ErrorClass text.
func crowdsecLAPIError(err error) error {
	class := crowdsec.ErrorClass(err)
	hint := "Check that npme reaches the CrowdSec Local API (Settings → CrowdSec shows the sync state) and try again."
	if errors.Is(err, crowdsec.ErrMachineRejected) {
		hint = "Check Machine ID and Machine password in Settings → CrowdSec (cscli machines list)."
	}
	return Err(http.StatusBadGateway, "crowdsec_unreachable", "The CrowdSec Local API did not delete the decision ("+class+").", hint)
}

func crowdsecDecisionOf(x crowdsec.DecisionView) crowdsecDecisionBody {
	return crowdsecDecisionBody{ID: x.ID, Type: x.Type, Origin: x.Origin, Scenario: x.Scenario, Scope: x.Scope, Value: x.Value,
		Until: time.UnixMilli(x.Until).UTC(), Applied: x.Applied, SkipReason: x.SkipReason}
}

func crowdsecStatusOf(s crowdsec.Status) CrowdSecStatusBody {
	b := CrowdSecStatusBody{State: s.State, LastError: s.LastError, Decisions: s.Decisions, Addresses: s.Addresses, Skipped: s.Skipped,
		Ranges: s.Ranges, Captcha: s.Captcha, Alerts: s.Alerts, AlertError: s.AlertError,
		ProtectedRemoved24h: s.ProtectedRemoved24h, ProtectedError: s.ProtectedError}
	if s.LastSyncAt > 0 {
		b.LastSyncAt = time.UnixMilli(s.LastSyncAt).UTC()
	}
	if s.LastSuccessAt > 0 {
		b.LastSuccessAt = time.UnixMilli(s.LastSuccessAt).UTC()
	}
	if b.Skipped == nil {
		b.Skipped = map[string]int{}
	}
	return b
}

func crowdsecSettingsOf(d Deps, s crowdsec.Settings, sec crowdsec.SecretsSet, storedInvalid bool) CrowdSecSettingsBody {
	provider := s.CaptchaProvider
	if provider == "" {
		provider = crowdsec.CaptchaNone
	}
	return CrowdSecSettingsBody{Enabled: s.Enabled, LAPIURL: s.LAPIURL, PollSeconds: s.PollSeconds, Origins: orEmpty(s.Origins),
		KeySet: sec.Key, InsecureTransport: crowdsec.InsecureTransport(s.LAPIURL), StoredInvalid: storedInvalid,
		CrowdSecExtraFields: CrowdSecExtraFields{MachineID: s.MachineID, AppSecURL: s.AppSecURL, AccessLogFile: s.AccessLogFile,
			CaptchaProvider: provider, CaptchaSiteID: s.CaptchaSiteID, CaptchaGraceMinutes: s.Grace()},
		MachinePasswordSet: sec.MachinePassword, CaptchaSecretSet: sec.CaptchaSecret, AppSecEffectiveURL: s.EffectiveAppSecURL(),
		AccessLogPath: d.CrowdSecAccessLogPath, RemoveProtected: s.RemoveProtected}
}

func registerCrowdSec(h huma.API, d Deps) {
	const tag = "crowdsec"
	read := authz.ScopeLogsRead

	Register(h, huma.Operation{
		OperationID: "get-crowdsec-status", Method: http.MethodGet, Path: "/api/v1/crowdsec/status",
		Summary: "Get the CrowdSec bouncer status", Tags: []string{tag},
		Description: "State of the decision sync, current decisions, blocked addresses and the decisions that block nothing by reason. " +
			"Needs logs:read on all resources.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*crowdsecStatusOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		if d.CrowdSec == nil {
			return nil, noCrowdSec()
		}
		return &crowdsecStatusOutput{Body: crowdsecStatusOf(d.CrowdSec.Status())}, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-crowdsec-settings", Method: http.MethodGet, Path: "/api/v1/settings/crowdsec",
		Summary: "Get the CrowdSec bouncer settings", Tags: []string{tag},
		Description: "The settings and whether a bouncer key is stored (the key is never returned). Needs logs:read on all resources.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*crowdsecSettingsOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		if d.CrowdSec == nil {
			return nil, noCrowdSec()
		}
		s, _, storedInvalid, err := d.CrowdSec.SettingsState(ctx)
		if err != nil {
			d.Log.Error("read crowdsec settings", "error", err)
			return nil, internalError()
		}
		sec, err := d.CrowdSec.StoredSecrets(ctx)
		if err != nil {
			d.Log.Error("read crowdsec settings", "error", err)
			return nil, internalError()
		}
		return &crowdsecSettingsOutput{Body: crowdsecSettingsOf(d, s, sec, storedInvalid)}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-crowdsec-settings", Method: http.MethodPut, Path: "/api/v1/settings/crowdsec",
		Summary: "Change the CrowdSec bouncer settings", Tags: []string{tag},
		Description: "Replaces the settings. With enabled=true npme first calls GET <lapi_url>/v1/decisions?ip=192.0.2.1 with the key " +
			"and, with machine_id, logs in at <lapi_url>/v1/watchers/login (422 crowdsec_unreachable with the reason). Secrets (key, " +
			"machine_password, captcha_secret): absent keeps, empty removes. A saved change starts a full sync; turning CrowdSec off removes its blocks. " +
			"nginx is never reloaded. With dry_run=true it only validates and checks. Recorded in the audit log as " +
			"settings.crowdsec_updated (never the key).",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateCrowdSecSettingsInput) (*updateCrowdSecSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		if d.CrowdSec == nil {
			return nil, noCrowdSec()
		}
		b := in.Body
		removeProtected := b.RemoveProtected == nil || *b.RemoveProtected
		before, after, changed, err := d.CrowdSec.Save(ctx, crowdsec.Settings{Enabled: b.Enabled, LAPIURL: b.LAPIURL,
			PollSeconds: b.PollSeconds, Origins: b.Origins, MachineID: b.MachineID, AppSecURL: b.AppSecURL, AccessLogFile: b.AccessLogFile,
			CaptchaProvider: b.CaptchaProvider, CaptchaSiteID: b.CaptchaSiteID, CaptchaGraceMinutes: b.CaptchaGraceMinutes,
			RemoveProtected: removeProtected},
			crowdsec.Secrets{Key: b.Key, MachinePassword: b.MachinePassword, CaptchaSecret: b.CaptchaSecret}, true, in.DryRun)
		var verr *hosts.ValidationError
		var cerr *crowdsec.CheckError
		switch {
		case errors.As(err, &verr):
			return nil, invalidAnalyticsInput(verr.Field, verr.Reason)
		case errors.As(err, &cerr):
			hint := "Check the LAPI URL and that npme can reach it: npme calls <lapi_url>/v1/decisions?ip=192.0.2.1 with the key in X-Api-Key."
			if cerr.Class == crowdsec.ErrKeyRejected.Error() {
				hint = "Create a bouncer key with cscli bouncers add npme and send it as key."
			}
			if cerr.Class == crowdsec.ErrMachineRejected.Error() {
				hint = "Create the machine with cscli machines add <machine_id> --password <password> and send both."
			}
			return nil, Err(http.StatusUnprocessableEntity, "crowdsec_unreachable",
				"The CrowdSec Local API check failed ("+cerr.Class+").", hint)
		case err != nil:
			if ctx.Err() == nil {
				d.Log.Error("update crowdsec settings", "error", err)
			}
			return nil, internalError()
		}
		sec, err := d.CrowdSec.StoredSecrets(ctx)
		if err != nil {
			d.Log.Error("update crowdsec settings: read back", "error", err)
			return nil, internalError()
		}
		if in.DryRun {
			for _, x := range []struct {
				in  *string
				dst *bool
			}{{b.Key, &sec.Key}, {b.MachinePassword, &sec.MachinePassword}, {b.CaptchaSecret, &sec.CaptchaSecret}} {
				if x.in != nil {
					*x.dst = strings.TrimSpace(*x.in) != ""
				}
			}
		}
		if !in.DryRun {
			p, _ := authz.FromContext(ctx)
			d.record(ctx, p, in.ip, "settings.crowdsec_updated", "settings", "crowdsec",
				map[string]any{"before": before, "after": after, "key_changed": changed.Key,
					"machine_password_changed": changed.MachinePassword, "captcha_secret_changed": changed.CaptchaSecret})
		}
		out := &updateCrowdSecSettingsOutput{}
		out.Body.CrowdSecSettingsBody, out.Body.DryRun = crowdsecSettingsOf(d, after, sec, false), in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-crowdsec-captcha", Method: http.MethodPatch, Path: "/api/v1/settings/crowdsec/captcha",
		Summary: "Change only the captcha provider, site key and secret", Tags: []string{tag},
		Description: "Changes the three captcha fields of the CrowdSec settings and keeps every other setting as it is stored now (one " +
			"save under the settings lock, so a concurrent change is never undone; the Local API is not checked). secret: absent keeps, " +
			"empty removes. 409 stored_settings_invalid while the stored settings cannot be read (save the whole settings first). " +
			"Recorded in the audit log as settings.crowdsec_updated with captcha_secret_changed (never the secret). Needs settings:write on all resources.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateCrowdSecCaptchaInput) (*updateCrowdSecSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		if d.CrowdSec == nil {
			return nil, noCrowdSec()
		}
		b := in.Body
		before, after, changed, err := d.CrowdSec.SaveCaptcha(ctx, b.Provider, b.SiteID, b.Secret, in.DryRun)
		var verr *hosts.ValidationError
		switch {
		case errors.As(err, &verr):
			field := map[string]string{"captcha_provider": "provider", "captcha_site_id": "site_id", "captcha_secret": "secret"}[verr.Field]
			if field == "" {
				field = verr.Field
			}
			return nil, invalidAnalyticsInput(field, verr.Reason)
		case errors.Is(err, crowdsec.ErrStoredInvalid):
			return nil, Err(http.StatusConflict, "stored_settings_invalid", "The stored CrowdSec settings cannot be read.",
				"Save the whole CrowdSec settings first (update-crowdsec-settings).")
		case err != nil:
			if ctx.Err() == nil {
				d.Log.Error("update crowdsec captcha", "error", err)
			}
			return nil, internalError()
		}
		sec, err := d.CrowdSec.StoredSecrets(ctx)
		if err != nil {
			d.Log.Error("update crowdsec captcha: read back", "error", err)
			return nil, internalError()
		}
		if in.DryRun && b.Secret != nil {
			sec.CaptchaSecret = strings.TrimSpace(*b.Secret) != ""
		}
		if !in.DryRun {
			p, _ := authz.FromContext(ctx)
			d.record(ctx, p, in.ip, "settings.crowdsec_updated", "settings", "crowdsec",
				map[string]any{"before": before, "after": after, "key_changed": false, "machine_password_changed": false,
					"captcha_secret_changed": changed.CaptchaSecret})
		}
		out := &updateCrowdSecSettingsOutput{}
		out.Body.CrowdSecSettingsBody, out.Body.DryRun = crowdsecSettingsOf(d, after, sec, false), in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "sync-crowdsec", Method: http.MethodPost, Path: "/api/v1/crowdsec/sync",
		Summary: "Start a full CrowdSec sync now", Tags: []string{tag},
		Description: "Asks the bouncer for a full sync now (also after a rejected key) and returns the status before it ran; " +
			"read get-crowdsec-status a few seconds later. 409 crowdsec_disabled while CrowdSec is off, at most 6 per minute " +
			"(429 rate_limited). Recorded in the audit log as crowdsec.sync_requested. Needs scanner:write on all resources.",
	}, OpMeta{Scope: authz.ScopeScannerWrite}, func(ctx context.Context, in *syncCrowdSecInput) (*syncCrowdSecOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeScannerWrite); err != nil {
			return nil, err
		}
		if d.CrowdSec == nil {
			return nil, noCrowdSec()
		}
		var err error
		if in.DryRun {
			if !d.CrowdSec.Enabled() {
				err = crowdsec.ErrDisabled
			}
		} else {
			err = d.CrowdSec.SyncNow()
		}
		switch {
		case errors.Is(err, crowdsec.ErrDisabled):
			return nil, crowdsecDisabled()
		case errors.Is(err, crowdsec.ErrRateLimited):
			return nil, huma.ErrorWithHeaders(
				Err(http.StatusTooManyRequests, "rate_limited", "At most 6 syncs per minute can be started.", "Wait a minute and try again."),
				http.Header{"Retry-After": {"60"}})
		case err != nil:
			d.Log.Error("sync crowdsec", "error", err)
			return nil, internalError()
		}
		if !in.DryRun {
			p, _ := authz.FromContext(ctx)
			d.record(ctx, p, in.ip, "crowdsec.sync_requested", "crowdsec", "", nil)
		}
		out := &syncCrowdSecOutput{}
		out.Body.CrowdSecStatusBody, out.Body.DryRun = crowdsecStatusOf(d.CrowdSec.Status()), in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-crowdsec-decision", Method: http.MethodDelete, Path: "/api/v1/crowdsec/decisions/{id}",
		Summary: "Remove a CrowdSec block", Tags: []string{tag},
		Description: "Deletes the decision at the CrowdSec Local API with the machine login (DELETE /v1/decisions/{id}, like cscli decisions " +
			"delete --id), so every bouncer of that Local API lets the address through again; npme drops its block at once. " +
			"409 crowdsec_disabled while CrowdSec is off, 409 crowdsec_machine_required without machine_id and machine_password, " +
			"404 not_found for a decision that is not in the current list or that the Local API does not know (npme then reloads the full list), 502 crowdsec_unreachable " +
			"when the Local API fails or rejects the machine login. Recorded in the audit log as crowdsec.decision_deleted. " +
			"Needs scanner:write on all resources.",
	}, OpMeta{Scope: authz.ScopeScannerWrite}, func(ctx context.Context, in *deleteCrowdSecDecisionInput) (*deleteCrowdSecDecisionOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeScannerWrite); err != nil {
			return nil, err
		}
		if d.CrowdSec == nil {
			return nil, noCrowdSec()
		}
		x, err := d.CrowdSec.DeleteDecision(ctx, in.ID, in.DryRun)
		switch {
		case errors.Is(err, crowdsec.ErrDisabled):
			return nil, crowdsecDisabled()
		case errors.Is(err, crowdsec.ErrMachineRequired):
			return nil, crowdsecMachineRequired()
		case errors.Is(err, crowdsec.ErrDecisionNotFound):
			return nil, Err(http.StatusNotFound, "not_found", "The decision is not in the current CrowdSec list.",
				"List the current decisions with list-crowdsec-decisions to find the ID.")
		case errors.Is(err, crowdsec.ErrDecisionUnknown):
			return nil, Err(http.StatusNotFound, "not_found", "CrowdSec does not know this decision (any more). npme reloads the list.",
				"List the decisions again in a few seconds; if it is still listed, check the Local API (cscli decisions list).")
		case err != nil:
			return nil, crowdsecLAPIError(err)
		}
		if !in.DryRun {
			p, _ := authz.FromContext(ctx)
			d.record(ctx, p, in.ip, "crowdsec.decision_deleted", "crowdsec_decision", strconv.FormatInt(x.ID, 10),
				map[string]any{"id": x.ID, "value": x.Value, "scope": x.Scope, "scenario": x.Scenario, "origin": x.Origin})
		}
		out := &deleteCrowdSecDecisionOutput{}
		out.Body.Decision, out.Body.DryRun = crowdsecDecisionOf(x), in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-crowdsec-decisions", Method: http.MethodGet, Path: "/api/v1/crowdsec/decisions",
		Summary: "List the current CrowdSec decisions, newest first", Tags: []string{tag},
		Description: "The decisions of the last sync (kept in memory) with whether each applies and why not. Filter by an address " +
			"(ip), scope and type; page with cursor. Needs logs:read on all resources.",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *listCrowdSecDecisionsInput) (*listCrowdSecDecisionsOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		if d.CrowdSec == nil {
			return nil, noCrowdSec()
		}
		ip := strings.TrimSpace(in.IP)
		if ip != "" {
			a, err := netip.ParseAddr(ip)
			if err != nil {
				return nil, invalidAnalyticsInput("ip", "must be an IP address")
			}
			ip = a.WithZone("").Unmap().String()
		}
		f := crowdsec.DecisionFilter{IP: ip, Scope: in.Scope, Type: in.Type, Limit: in.Limit}
		if in.Cursor != "" {
			n, err := strconv.ParseInt(in.Cursor, 10, 64)
			if err != nil || n < 1 {
				return nil, invalidAnalyticsInput("cursor", "must be next_cursor of the previous page")
			}
			f.Before = n
		}
		list, truncated := d.CrowdSec.List(f)
		out := &listCrowdSecDecisionsOutput{}
		out.Body.Decisions = make([]crowdsecDecisionBody, len(list))
		for i, x := range list {
			out.Body.Decisions[i] = crowdsecDecisionOf(x)
		}
		out.Body.Truncated = truncated
		if truncated && len(list) > 0 {
			out.Body.NextCursor = strconv.FormatInt(list[len(list)-1].ID, 10)
		}
		return out, nil
	})

	registerCrowdSecHistory(h, d)
}

type crowdsecAnalyticsInput struct {
	Range string `query:"range" enum:"24h,7d,30d" default:"24h" doc:"Range ending now: 24h and 7d in hour buckets, 30d in day buckets (UTC)"`
}

type crowdsecKPIsBody struct {
	ActiveBans    int64 `json:"active_bans" doc:"Ban episodes open now"`
	NewBans       int64 `json:"new_bans" doc:"Ban episodes that started in the range"`
	Refused       int64 `json:"refused" doc:"Requests refused by CrowdSec blocks (444)"`
	AppSecBlocks  int64 `json:"appsec_blocks" doc:"Requests the CrowdSec AppSec component blocked (403)"`
	CaptchaSolved int64 `json:"captcha_solved" doc:"Captchas solved"`
	CaptchaFailed int64 `json:"captcha_failed" doc:"Captcha answers the provider rejected"`
}

type crowdsecPointBody struct {
	T     int64 `json:"t" doc:"Bucket start (unix ms)"`
	Count int64 `json:"count"`
}

type crowdsecSeriesBody struct {
	OriginClass string              `json:"origin_class" example:"capi" doc:"npme (scenario npme/…), capi, lists:<list>, cscli, console, crowdsec or other"`
	Points      []crowdsecPointBody `json:"points" doc:"Every bucket of the range, also empty ones"`
}

type crowdsecCountryBody struct {
	Country string `json:"country" example:"DE" doc:"ISO 3166-1 alpha-2 code of the decision's address (GeoIP)"`
	Count   int64  `json:"count" doc:"Decision episodes active in the range"`
}

type crowdsecScenarioBody struct {
	Scenario string `json:"scenario" example:"crowdsecurity/http-probing"`
	Count    int64  `json:"count" doc:"Decision episodes active in the range"`
}

type crowdsecOriginBody struct {
	OriginClass string `json:"origin_class" example:"capi" doc:"capi, crowdsec, cscli, console, npme, lists:<name> or other"`
	Count       int64  `json:"count" doc:"Decision episodes active in the range"`
}

type crowdsecASNBody struct {
	ASN   int64  `json:"asn" example:"64500"`
	Org   string `json:"org" doc:"Name of the autonomous system; empty when unknown"`
	Count int64  `json:"count" doc:"Decision episodes active in the range"`
}

type crowdsecHostBody struct {
	HostID string `json:"host_id" doc:"Host ID; _ is the default server"`
	Count  int64  `json:"count" doc:"Requests refused by CrowdSec blocks"`
}

type crowdsecAnalyticsOutput struct {
	Body struct {
		LAPI         string                 `json:"lapi" doc:"The Local API of the current settings (normalized URL)"`
		LAPIKey      string                 `json:"lapi_key" doc:"History key of that Local API and origin filter"`
		From         int64                  `json:"from" doc:"Start of the range (unix ms)"`
		To           int64                  `json:"to" doc:"End of the range (unix ms, exclusive)"`
		Step         string                 `json:"step" enum:"hour,day" doc:"Bucket size of bans_over_time"`
		KPIs         crowdsecKPIsBody       `json:"kpis"`
		BansOverTime []crowdsecSeriesBody   `json:"bans_over_time" doc:"New ban episodes per bucket by origin class"`
		Countries    []crowdsecCountryBody  `json:"countries" doc:"Top 10 countries"`
		Scenarios    []crowdsecScenarioBody `json:"scenarios" doc:"Top 10 scenarios"`
		Origins      []crowdsecOriginBody   `json:"origins" doc:"Top 10 origin classes (who made the decisions)"`
		ASNs         []crowdsecASNBody      `json:"asns" doc:"Top 10 autonomous systems"`
		Hosts        []crowdsecHostBody     `json:"hosts" doc:"Top 10 hosts by requests refused by CrowdSec blocks"`
	}
}

type listCrowdSecHistoryInput struct {
	Country     string `query:"country" maxLength:"8" example:"DE" doc:"Only decisions of addresses in this country"`
	Scenario    string `query:"scenario" maxLength:"512" doc:"Only this scenario"`
	OriginClass string `query:"origin_class" maxLength:"512" example:"capi" doc:"Only this origin class (npme, capi, lists:<list>, cscli, console, crowdsec, other)"`
	Type        string `query:"type" maxLength:"64" example:"ban" doc:"Only this decision type"`
	Q           string `query:"q" maxLength:"128" example:"203.0.113" doc:"Only values (address, range, …) that contain this text"`
	Active      string `query:"active" enum:"true,false" doc:"true: only episodes open now; false: only ended ones"`
	Cursor      string `query:"cursor" maxLength:"64" doc:"next_cursor of the previous page"`
	Limit       int    `query:"limit" default:"100" minimum:"1" maximum:"500" doc:"Maximum number of entries"`
}

type crowdsecHistoryItemBody struct {
	ID          int64  `json:"id" doc:"History row ID"`
	DecisionID  int64  `json:"decision_id" doc:"ID of the latest LAPI decision of this episode"`
	LAPIKey     string `json:"lapi_key"`
	Origin      string `json:"origin" example:"CAPI"`
	OriginClass string `json:"origin_class" example:"capi"`
	Scenario    string `json:"scenario" example:"crowdsecurity/ssh-bf"`
	Scope       string `json:"scope" example:"Ip"`
	Value       string `json:"value" example:"203.0.113.9"`
	Type        string `json:"type" example:"ban"`
	Country     string `json:"country" doc:"GeoIP country of the value (a range: of its first address); empty when unknown"`
	ASN         int64  `json:"asn" doc:"GeoIP autonomous system of the value; 0 when unknown"`
	ASNOrg      string `json:"asn_org"`
	FirstSeen   int64  `json:"first_seen" doc:"When npme first saw the episode (unix ms)"`
	LastSeen    int64  `json:"last_seen" doc:"When the LAPI last listed one of its decisions (unix ms)"`
	Until       int64  `json:"until" doc:"End of its latest decision (unix ms)"`
	EndedAt     int64  `json:"ended_at" doc:"When it ended (unix ms); 0 while active"`
	EndReason   string `json:"end_reason" doc:"deleted (by the LAPI), removed (by npme), gone (no longer listed), stopped (CrowdSec off or another Local API), expired; empty while active"`
	Applied     bool   `json:"applied" doc:"True when its latest decision blocked at least one address"`
	SkipReason  string `json:"skip_reason" doc:"Why its latest decision blocked nothing (see the status's skipped); empty when applied"`
	Active      bool   `json:"active"`
}

type listCrowdSecHistoryOutput struct {
	Body struct {
		Items      []crowdsecHistoryItemBody `json:"items" doc:"Newest first (first_seen)"`
		NextCursor string                    `json:"next_cursor" doc:"Pass as cursor to get the next page; empty on the last page"`
	}
}

// crowdsecHistory returns the history after the common checks: logs:read on all resources, CrowdSec set up and on,
// analytics storage running.
func crowdsecHistory(ctx context.Context, d Deps) (*analytics.CSHistory, error) {
	if err := requireGlobal(ctx, authz.ScopeLogsRead); err != nil {
		return nil, err
	}
	if d.CrowdSec == nil {
		return nil, noCrowdSec()
	}
	if !d.CrowdSec.Enabled() {
		return nil, crowdsecDisabled()
	}
	if d.Analytics == nil || d.Analytics.CSHistory() == nil {
		return nil, analyticsUnavailable()
	}
	return d.Analytics.CSHistory(), nil
}

func registerCrowdSecHistory(h huma.API, d Deps) {
	const tag = "crowdsec"
	Register(h, huma.Operation{
		OperationID: "get-crowdsec-analytics", Method: http.MethodGet, Path: "/api/v1/crowdsec/analytics",
		Summary: "Get the CrowdSec analytics", Tags: []string{tag},
		Description: "KPIs, new ban episodes over time by origin class, and the top countries, scenarios, autonomous systems and hosts " +
			"of the range (24h, 7d or 30d ending now), from the decision history npme keeps for 30 days and its own counters. " +
			"An episode is one row per scope, value, type, origin class and scenario: a decision that comes back within an hour " +
			"(a community list refresh with new IDs) continues it. Counters are stored every minute. 409 crowdsec_disabled while " +
			"CrowdSec is off, 503 analytics_unavailable without analytics storage. Needs logs:read on all resources.",
	}, OpMeta{Scope: authz.ScopeLogsRead}, func(ctx context.Context, in *crowdsecAnalyticsInput) (*crowdsecAnalyticsOutput, error) {
		hist, err := crowdsecHistory(ctx, d)
		if err != nil {
			return nil, err
		}
		to := d.Now()
		span, step := 24*time.Hour, "hour"
		switch in.Range {
		case "7d":
			span = 7 * 24 * time.Hour
		case "30d":
			span, step = 30*24*time.Hour, "day"
		}
		sum, err := hist.Summary(ctx, to.Add(-span), to, step)
		if err != nil {
			return nil, crowdsecHistoryError(ctx, d, err)
		}
		set, _, err := d.CrowdSec.Settings(ctx)
		if err != nil {
			d.Log.Error("read crowdsec settings", "error", err)
			return nil, internalError()
		}
		out := &crowdsecAnalyticsOutput{}
		b := &out.Body
		b.LAPIKey, b.LAPI = analytics.CSLAPIKey(set.LAPIURL, set.Origins)
		b.From, b.To, b.Step = sum.From, sum.To, sum.Step
		k := sum.KPIs
		b.KPIs = crowdsecKPIsBody{ActiveBans: k.ActiveBans, NewBans: k.NewBans, Refused: k.Refused, AppSecBlocks: k.AppSecBlocks,
			CaptchaSolved: k.CaptchaSolved, CaptchaFailed: k.CaptchaFailed}
		b.BansOverTime = make([]crowdsecSeriesBody, len(sum.BansOverTime))
		for i, s := range sum.BansOverTime {
			pts := make([]crowdsecPointBody, len(s.Points))
			for j, p := range s.Points {
				pts[j] = crowdsecPointBody{T: p.T, Count: p.Count}
			}
			b.BansOverTime[i] = crowdsecSeriesBody{OriginClass: s.OriginClass, Points: pts}
		}
		b.Countries = make([]crowdsecCountryBody, len(sum.Countries))
		for i, c := range sum.Countries {
			b.Countries[i] = crowdsecCountryBody{Country: c.Key, Count: c.Count}
		}
		b.Scenarios = make([]crowdsecScenarioBody, len(sum.Scenarios))
		for i, c := range sum.Scenarios {
			b.Scenarios[i] = crowdsecScenarioBody{Scenario: c.Key, Count: c.Count}
		}
		b.Origins = make([]crowdsecOriginBody, len(sum.Origins))
		for i, c := range sum.Origins {
			b.Origins[i] = crowdsecOriginBody{OriginClass: c.Key, Count: c.Count}
		}
		b.ASNs = make([]crowdsecASNBody, len(sum.ASNs))
		for i, a := range sum.ASNs {
			b.ASNs[i] = crowdsecASNBody{ASN: a.ASN, Org: a.Org, Count: a.Count}
		}
		b.Hosts = make([]crowdsecHostBody, len(sum.Hosts))
		for i, c := range sum.Hosts {
			b.Hosts[i] = crowdsecHostBody{HostID: c.Key, Count: c.Count}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-crowdsec-history", Method: http.MethodGet, Path: "/api/v1/crowdsec/history",
		Summary: "List the CrowdSec decision history, newest first", Tags: []string{tag},
		Description: "The decision episodes npme saw in the last 30 days (at most 1 000 000 rows) with country and autonomous system " +
			"from npme's GeoIP data, first and last seen, end and why it ended. Filter by country, scenario, origin_class, type, " +
			"q (value contains) and active; page with cursor. 409 crowdsec_disabled while CrowdSec is off, 503 analytics_unavailable " +
			"without analytics storage. Needs logs:read on all resources.",
	}, OpMeta{Scope: authz.ScopeLogsRead}, func(ctx context.Context, in *listCrowdSecHistoryInput) (*listCrowdSecHistoryOutput, error) {
		hist, err := crowdsecHistory(ctx, d)
		if err != nil {
			return nil, err
		}
		f := analytics.CSFilter{Country: strings.TrimSpace(in.Country), Scenario: in.Scenario, OriginClass: in.OriginClass,
			Type: in.Type, Q: strings.TrimSpace(in.Q), Cursor: in.Cursor, Limit: in.Limit}
		if in.Active != "" {
			active := in.Active == "true"
			f.Active = &active
		}
		page, err := hist.List(ctx, f)
		if err != nil {
			return nil, crowdsecHistoryError(ctx, d, err)
		}
		out := &listCrowdSecHistoryOutput{}
		out.Body.Items = make([]crowdsecHistoryItemBody, len(page.Items))
		for i, x := range page.Items {
			out.Body.Items[i] = crowdsecHistoryItemBody{ID: x.ID, DecisionID: x.DecisionID, LAPIKey: x.LAPIKey, Origin: x.Origin,
				OriginClass: x.OriginClass, Scenario: x.Scenario, Scope: x.Scope, Value: x.Value, Type: x.Type, Country: x.Country,
				ASN: x.ASN, ASNOrg: x.ASNOrg, FirstSeen: x.FirstSeen, LastSeen: x.LastSeen, Until: x.Until, EndedAt: x.EndedAt,
				EndReason: x.EndReason, Applied: x.Applied, SkipReason: x.SkipReason, Active: x.Active}
		}
		out.Body.NextCursor = page.NextCursor
		return out, nil
	})
}

// crowdsecHistoryError maps an error of the history queries to an API problem. Unknown errors are logged and become a 500.
func crowdsecHistoryError(ctx context.Context, d Deps, err error) error {
	var verr *hosts.ValidationError
	switch {
	case errors.As(err, &verr):
		return invalidAnalyticsInput(verr.Field, verr.Reason)
	case errors.Is(err, analytics.ErrQueryTimeout):
		return Err(http.StatusServiceUnavailable, "analytics_query_timeout", "The CrowdSec history query took longer than 15 seconds.",
			"Choose a shorter range or add filters, then try again.")
	}
	if ctx.Err() == nil {
		d.Log.Error("crowdsec history query", "error", err)
	}
	return internalError()
}
