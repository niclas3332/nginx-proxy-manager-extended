package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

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
	}
}

type updateCrowdSecSettingsOutput struct {
	Body struct {
		CrowdSecSettingsBody
		DryRun bool `json:"dry_run" doc:"true when the settings were only validated and checked, not saved"`
	}
}

type CrowdSecStatusBody struct {
	State         string         `json:"state" doc:"off, starting (no sync yet), ok or failing (the current blocks stay)"`
	LastSyncAt    time.Time      `json:"last_sync_at,omitzero" doc:"Last sync attempt; absent before the first"`
	LastSuccessAt time.Time      `json:"last_success_at,omitzero" doc:"Last successful sync; absent before the first"`
	LastError     string         `json:"last_error" doc:"Reason of the last failed sync: timeout, connection failed, TLS error, redirect not followed, HTTP <status>, invalid response, bouncer key rejected bouncer key unreadable; save the key again, or response too large; empty after a success"`
	Decisions     int            `json:"decisions" doc:"Current decisions"`
	Addresses     int            `json:"addresses" doc:"Blocked addresses (at most 100000)"`
	Skipped       map[string]int `json:"skipped" doc:"Current decisions that block nothing, by reason: unsupported_type (not ban), unsupported_scope (not ip or range), invalid_value, range_too_large (IPv4 shorter than /24, IPv6 shorter than /120), protected (never blocked: loopback, trusted proxy, allow list, private network), limit (100000 addresses reached)"`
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
	IP    string `query:"ip" maxLength:"64" example:"203.0.113.9" doc:"Only decisions that cover this address"`
	Limit int    `query:"limit" default:"200" minimum:"1" maximum:"1000" doc:"Maximum number of decisions"`
}

type crowdsecDecisionBody struct {
	ID         int64     `json:"id" doc:"Decision ID at the LAPI"`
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
		Decisions []crowdsecDecisionBody `json:"decisions" doc:"Newest (highest ID) first"`
		Truncated bool                   `json:"truncated" doc:"True when more decisions match than limit"`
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

func crowdsecStatusOf(s crowdsec.Status) CrowdSecStatusBody {
	b := CrowdSecStatusBody{State: s.State, LastError: s.LastError, Decisions: s.Decisions, Addresses: s.Addresses, Skipped: s.Skipped}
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

func crowdsecSettingsOf(s crowdsec.Settings, keySet, storedInvalid bool) CrowdSecSettingsBody {
	return CrowdSecSettingsBody{Enabled: s.Enabled, LAPIURL: s.LAPIURL, PollSeconds: s.PollSeconds, Origins: orEmpty(s.Origins),
		KeySet: keySet, InsecureTransport: crowdsec.InsecureTransport(s.LAPIURL), StoredInvalid: storedInvalid}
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
		s, keySet, storedInvalid, err := d.CrowdSec.SettingsState(ctx)
		if err != nil {
			d.Log.Error("read crowdsec settings", "error", err)
			return nil, internalError()
		}
		return &crowdsecSettingsOutput{Body: crowdsecSettingsOf(s, keySet, storedInvalid)}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-crowdsec-settings", Method: http.MethodPut, Path: "/api/v1/settings/crowdsec",
		Summary: "Change the CrowdSec bouncer settings", Tags: []string{tag},
		Description: "Replaces the settings. With enabled=true npme first calls GET <lapi_url>/v1/decisions?ip=192.0.2.1 with the key " +
			"(422 crowdsec_unreachable with the reason). A saved change starts a full sync; turning CrowdSec off removes its blocks. " +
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
		before, after, keyChanged, err := d.CrowdSec.SaveSettings(ctx, crowdsec.Settings{Enabled: b.Enabled, LAPIURL: b.LAPIURL,
			PollSeconds: b.PollSeconds, Origins: b.Origins}, b.Key, true, in.DryRun)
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
			return nil, Err(http.StatusUnprocessableEntity, "crowdsec_unreachable",
				"The CrowdSec Local API check failed ("+cerr.Class+").", hint)
		case err != nil:
			if ctx.Err() == nil {
				d.Log.Error("update crowdsec settings", "error", err)
			}
			return nil, internalError()
		}
		_, keySet, err := d.CrowdSec.Settings(ctx)
		if err != nil {
			d.Log.Error("update crowdsec settings: read back", "error", err)
			return nil, internalError()
		}
		if in.DryRun && b.Key != nil {
			keySet = strings.TrimSpace(*b.Key) != ""
		}
		if !in.DryRun {
			p, _ := authz.FromContext(ctx)
			d.record(ctx, p, in.ip, "settings.crowdsec_updated", "settings", "crowdsec",
				map[string]any{"before": before, "after": after, "key_changed": keyChanged})
		}
		out := &updateCrowdSecSettingsOutput{}
		out.Body.CrowdSecSettingsBody, out.Body.DryRun = crowdsecSettingsOf(after, keySet, false), in.DryRun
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
		OperationID: "list-crowdsec-decisions", Method: http.MethodGet, Path: "/api/v1/crowdsec/decisions",
		Summary: "List the current CrowdSec decisions, newest first", Tags: []string{tag},
		Description: "The decisions of the last sync with whether each blocks an address and why not. Filter by an address with ip. " +
			"Needs logs:read on all resources.",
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
		list, truncated := d.CrowdSec.Decisions(ip, in.Limit)
		out := &listCrowdSecDecisionsOutput{}
		out.Body.Decisions = make([]crowdsecDecisionBody, len(list))
		for i, x := range list {
			out.Body.Decisions[i] = crowdsecDecisionBody{ID: x.ID, Origin: x.Origin, Scenario: x.Scenario, Scope: x.Scope, Value: x.Value,
				Until: time.UnixMilli(x.Until).UTC(), Applied: x.Applied, SkipReason: x.SkipReason}
		}
		out.Body.Truncated = truncated
		return out, nil
	})
}
