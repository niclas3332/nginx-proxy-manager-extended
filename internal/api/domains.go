package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/domainexp"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

const domainsPrivacy = "Privacy: the check sends only the registrable domain name (for example example.com) of your hosts, " +
	"to the public RDAP server of its registry (found through data.iana.org) and to the registrar server the registry refers to. " +
	"Nothing else is sent. Turn it off in the settings to stop all requests."

type domainHostBody struct {
	ID      string   `json:"id" doc:"Host ID"`
	Domains []string `json:"domains" doc:"The domains of this host under the registrable domain"`
}

type domainItemBody struct {
	Domain    string           `json:"domain" doc:"Registrable domain (example.com)"`
	Hosts     []domainHostBody `json:"hosts" doc:"The hosts you may read that use this domain"`
	ExpiresAt string           `json:"expires_at,omitempty" doc:"Registration expiry (RFC 3339); empty when the registry does not publish it"`
	DaysLeft  *int             `json:"days_left,omitempty" doc:"Whole days until the expiry; negative when it has passed"`
	State     string           `json:"state" enum:"ok,unknown,not_found,error,pending" doc:"ok = expiry known; unknown = no RDAP server or no expiry event (see note); not_found = the registry does not know the domain; error = the last check failed (the previous expiry is kept); pending = not checked yet"`
	Note      string           `json:"note,omitempty" doc:"Why the state is not ok"`
	Registrar string           `json:"registrar,omitempty"`
	CheckedAt string           `json:"checked_at,omitempty" doc:"Last check (RFC 3339)"`
}

type listDomainExpiryOutput struct {
	Body struct {
		Enabled  bool             `json:"enabled"`
		WarnDays int              `json:"warn_days"`
		Items    []domainItemBody `json:"items"`
	}
}

type domainSettingsBody struct {
	Enabled  bool `json:"enabled" doc:"Check the expiry of the domains through RDAP. Off = no requests and no events"`
	WarnDays int  `json:"warn_days" minimum:"1" maximum:"180" doc:"Raise domain.expiring this many days before the expiry"`
}

type domainSettingsOutput struct {
	Body domainSettingsBody
}

type updateDomainSettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the settings without saving them"`
	Body   domainSettingsBody
}

type updateDomainSettingsOutput struct {
	Body struct {
		domainSettingsBody
		DryRun bool `json:"dry_run"`
	}
}

type checkDomainExpiryInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Only check the permissions: nothing is started"`
}

type checkDomainExpiryOutput struct {
	Body struct {
		Started bool `json:"started" doc:"The check of all domains runs in the background"`
		DryRun  bool `json:"dry_run"`
	}
}

// domainCheckLimiter allows 2 manual checks per minute.
type domainCheckLimiter struct {
	mu sync.Mutex
	at []time.Time
}

func (l *domainCheckLimiter) take(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	keep := l.at[:0]
	for _, t := range l.at {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	l.at = keep
	if len(l.at) >= 2 {
		return false
	}
	l.at = append(l.at, now)
	return true
}

func domainsError(ctx context.Context, log *slog.Logger, err error) error {
	var verr *hosts.ValidationError
	if errors.As(err, &verr) {
		return Err(http.StatusUnprocessableEntity, "invalid_input", verr.Field+": "+verr.Reason,
			"Fix the field named in the detail and send the request again.")
	}
	log.ErrorContext(ctx, "domain expiry request failed", "error", err)
	return Err(http.StatusInternalServerError, "internal_error", "Internal error.", "Try again later.")
}

func registerDomains(h huma.API, d Deps) {
	limiter := &domainCheckLimiter{}
	Register(h, huma.Operation{
		OperationID: "list-domain-expiry", Method: http.MethodGet, Path: "/api/v1/domains/expiry",
		Summary: "List the registration expiry of the domains of your hosts", Tags: []string{"domains"},
		Description: "One row per registrable domain of the hosts you may read, the soonest expiry first. " + domainsPrivacy +
			" Registries without an RDAP server or without an expiry date (for example .de) have state unknown.",
	}, OpMeta{Scope: authz.ScopeHostsRead}, func(ctx context.Context, _ *struct{}) (*listDomainExpiryOutput, error) {
		p, _ := authz.FromContext(ctx)
		st, items, err := d.Domains.List(ctx)
		if err != nil {
			return nil, domainsError(ctx, d.Log, err)
		}
		out := &listDomainExpiryOutput{}
		out.Body.Enabled, out.Body.WarnDays = st.Enabled, st.WarnDays
		out.Body.Items = []domainItemBody{}
		for _, it := range items {
			b := domainItemBody{Domain: it.Domain, Hosts: []domainHostBody{}, DaysLeft: it.DaysLeft, State: it.State,
				Note: it.Note, Registrar: it.Registrar}
			for _, hr := range it.Hosts {
				if p.Can(authz.ScopeHostsRead, authz.KindHost, hr.ID) {
					b.Hosts = append(b.Hosts, domainHostBody{ID: hr.ID, Domains: hr.Domains})
				}
			}
			if len(b.Hosts) == 0 {
				continue
			}
			if !it.ExpiresAt.IsZero() {
				b.ExpiresAt = it.ExpiresAt.Format(time.RFC3339)
			}
			if !it.CheckedAt.IsZero() && it.CheckedAt.UnixMilli() > 0 {
				b.CheckedAt = it.CheckedAt.Format(time.RFC3339)
			}
			out.Body.Items = append(out.Body.Items, b)
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-domain-expiry-settings", Method: http.MethodGet, Path: "/api/v1/settings/domains",
		Summary: "Get the domain expiry settings", Tags: []string{"settings"},
		Description: "Needs hosts:read on all hosts. " + domainsPrivacy,
	}, OpMeta{Scope: authz.ScopeHostsRead}, func(ctx context.Context, _ *struct{}) (*domainSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeHostsRead); err != nil {
			return nil, err
		}
		st, err := d.Domains.Settings(ctx)
		if err != nil {
			return nil, domainsError(ctx, d.Log, err)
		}
		return &domainSettingsOutput{Body: domainSettingsBody{Enabled: st.Enabled, WarnDays: st.WarnDays}}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-domain-expiry-settings", Method: http.MethodPut, Path: "/api/v1/settings/domains",
		Summary: "Change the domain expiry settings", Tags: []string{"settings"},
		Description: "Replaces the settings. Turning the check off stops all requests and resolves open domain.expiring events. " +
			"Recorded in the audit log as settings.domains_updated. " + domainsPrivacy,
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateDomainSettingsInput) (*updateDomainSettingsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		p, _ := authz.FromContext(ctx)
		st, err := d.Domains.UpdateSettings(ctx, p, in.ip, domainexp.Settings{Enabled: in.Body.Enabled, WarnDays: in.Body.WarnDays}, in.DryRun)
		if err != nil {
			return nil, domainsError(ctx, d.Log, err)
		}
		out := &updateDomainSettingsOutput{}
		out.Body.Enabled, out.Body.WarnDays, out.Body.DryRun = st.Enabled, st.WarnDays, in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "check-domain-expiry", Method: http.MethodPost, Path: "/api/v1/domains/expiry/check",
		Summary: "Check the domain expiry now", Tags: []string{"domains"}, DefaultStatus: http.StatusAccepted,
		Description: "Starts a check of every domain in the background and answers 202 at once; read the result with " +
			"list-domain-expiry. At most 2 per minute (429 rate_limited). Needs hosts:write on all hosts. " + domainsPrivacy,
	}, OpMeta{Scope: authz.ScopeHostsWrite}, func(ctx context.Context, in *checkDomainExpiryInput) (*checkDomainExpiryOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeHostsWrite); err != nil {
			return nil, err
		}
		out := &checkDomainExpiryOutput{}
		out.Body.DryRun = in.DryRun
		if in.DryRun {
			return out, nil
		}
		if st, err := d.Domains.Settings(ctx); err == nil && !st.Enabled {
			return nil, Err(http.StatusConflict, "domain_expiry_disabled", "The domain expiry check is turned off.",
				"Turn it on in the settings first.")
		}
		if !limiter.take(d.Now()) {
			return nil, huma.ErrorWithHeaders(
				Err(http.StatusTooManyRequests, "rate_limited", "Too many checks: at most 2 per minute.", "Wait a minute and try again."),
				http.Header{"Retry-After": {"60"}})
		}
		d.Domains.Trigger()
		out.Body.Started = true
		return out, nil
	})
}
