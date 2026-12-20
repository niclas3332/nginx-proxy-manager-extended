package api

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/notify"
)

// notifyError maps an error of the notify service to an API problem. Unknown errors are logged and become a 500.
func notifyError(ctx context.Context, log *slog.Logger, err error) error {
	var verr *hosts.ValidationError
	switch {
	case errors.Is(err, notify.ErrFleetManaged):
		return Err(http.StatusConflict, "fleet_managed", "Shared by the fleet controller.", "Change it on the controller.")
	case errors.Is(err, notify.ErrInvalidTemplate):
		return Err(http.StatusUnprocessableEntity, "invalid_template", err.Error(),
			"Check the template against the data fields listed in the README.")
	case errors.Is(err, hosts.ErrInvalid), errors.As(err, &verr):
		return Err(http.StatusUnprocessableEntity, "invalid_input", err.Error(),
			"Fix the field named in the detail and send the request again.")
	case errors.Is(err, hosts.ErrNotFound):
		return Err(http.StatusNotFound, "not_found", "Not found.",
			"List the objects with the matching GET endpoint to find the ID.")
	case errors.Is(err, hosts.ErrNameTaken):
		return Err(http.StatusConflict, "name_taken", "The name is already taken.", "Choose another name.")
	case errors.Is(err, notify.ErrInUse):
		return Err(http.StatusConflict, "in_use", "A rule uses this channel.", "Remove it from the rules that use it first.")
	case errors.Is(err, notify.ErrRateLimited):
		return huma.ErrorWithHeaders(
			Err(http.StatusTooManyRequests, "rate_limited", "Too many test messages: at most 10 per minute.",
				"Wait a minute and send the test again."),
			http.Header{"Retry-After": {"60"}})
	}
	if p, ok := contextProblem(log, "notify service", err); ok {
		return p
	}
	log.Error("notify service", "error", err)
	return internalError()
}

// ---- bodies ----

type notificationEventTypeBody struct {
	ID          string   `json:"id" example:"cert.expiring"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Severity    string   `json:"severity" doc:"Default severity: info, warning or critical"`
	HostScoped  bool     `json:"host_scoped" doc:"Events of this type name hosts; only these types match a rule with host_ids"`
	Fields      []string `json:"fields" doc:"Keys of the event fields (template data)"`
}

type notificationChannelFieldBody struct {
	Name      string   `json:"name"`
	Label     string   `json:"label"`
	Help      string   `json:"help"`
	Kind      string   `json:"kind" doc:"text, number, select, textarea or emails"`
	Secret    bool     `json:"secret" doc:"Sent in secrets, stored encrypted and never returned"`
	Required  bool     `json:"required"`
	Default   string   `json:"default"`
	Options   []string `json:"options" doc:"Allowed values of a select field"`
	MaxLength int      `json:"max_length"`
}

type notificationChannelTypeBody struct {
	ID            string                         `json:"id" example:"telegram"`
	Name          string                         `json:"name"`
	Description   string                         `json:"description"`
	Subscriptions bool                           `json:"subscriptions" doc:"true for webpush: browsers subscribe on the admin domain instead of fields"`
	Fields        []notificationChannelFieldBody `json:"fields"`
}

type notificationSubscriptionBody struct {
	ID            string    `json:"id"`
	Label         string    `json:"label" doc:"The given name, or browser and OS from the User-Agent"`
	EndpointHost  string    `json:"endpoint_host" example:"push.example.test" doc:"Host of the push service; the endpoint itself is never returned"`
	EndpointHash  string    `json:"endpoint_hash" doc:"Hex SHA-256 of the endpoint, so a browser can recognise its own subscription"`
	CreatedAt     time.Time `json:"created_at"`
	LastSuccessAt time.Time `json:"last_success_at,omitzero"`
}

type notificationChannelBody struct {
	ID            string                         `json:"id"`
	Name          string                         `json:"name"`
	Type          string                         `json:"type"`
	Enabled       bool                           `json:"enabled"`
	Config        map[string]string              `json:"config" doc:"Non-secret settings"`
	SecretFields  []string                       `json:"secret_fields" doc:"Names of the secret settings that are set; the values are never returned"`
	Subscriptions []notificationSubscriptionBody `json:"subscriptions,omitzero" doc:"Subscribed browsers (webpush channels only)"`
	LastSuccessAt time.Time                      `json:"last_success_at,omitzero"`
	LastError     string                         `json:"last_error" doc:"Error of the last failed send, without secrets"`
	LastErrorAt   time.Time                      `json:"last_error_at,omitzero"`
	CreatedAt     time.Time                      `json:"created_at"`
	UpdatedAt     time.Time                      `json:"updated_at"`
	FleetManaged  bool                           `json:"fleet_managed,omitempty" doc:"true for a copy shared by the fleet controller: change it there (else 409 fleet_managed)"`
}

type notificationChannelInputBody struct {
	Name    string            `json:"name" minLength:"1" maxLength:"100" example:"Phone"`
	Type    string            `json:"type" enum:"smtp,pushover,webpush,webhook,ntfy,gotify,telegram" doc:"Channel type from GET /api/v1/notifications/channel-types"`
	Enabled *bool             `json:"enabled,omitempty" doc:"Default true"`
	Config  map[string]string `json:"config,omitempty" doc:"Non-secret settings by field name (see the channel type)"`
	Secrets map[string]string `json:"secrets,omitempty" doc:"Secret settings by field name; empty values are ignored. Stored encrypted and never returned. On update: secrets replace all stored secrets (send every secret again, also to change one); omit them to keep the stored ones, which works only while type and server stay the same."`
}

type notificationRuleBody struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Enabled       bool      `json:"enabled"`
	EventTypes    []string  `json:"event_types" doc:"Event type IDs, or [\"*\"] for every type"`
	HostIDs       []string  `json:"host_ids" doc:"Empty: no host filter. Else only host-scoped events of these hosts match."`
	ChannelIDs    []string  `json:"channel_ids"`
	RepeatMinutes int       `json:"repeat_minutes" doc:"0: an event with the same key notifies only once; else again after this many minutes"`
	QuietStart    string    `json:"quiet_start" example:"22:00"`
	QuietEnd      string    `json:"quiet_end" example:"07:00"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	FleetManaged  bool      `json:"fleet_managed,omitempty" doc:"true for a copy shared by the fleet controller: change it there (else 409 fleet_managed)"`
}

type notificationRuleInputBody struct {
	Name          string   `json:"name" minLength:"1" maxLength:"100" example:"Certificates"`
	Enabled       *bool    `json:"enabled,omitempty" doc:"Default true"`
	EventTypes    []string `json:"event_types" minItems:"1" maxItems:"100" doc:"Event type IDs from GET /api/v1/notifications/event-types, or [\"*\"] for every type"`
	HostIDs       []string `json:"host_ids,omitempty" maxItems:"500" doc:"Only events of these hosts (host-scoped types only; other events never match a rule with hosts). Empty: no host filter."`
	ChannelIDs    []string `json:"channel_ids" minItems:"1" maxItems:"20" doc:"Channels that get the notification"`
	RepeatMinutes int      `json:"repeat_minutes,omitempty" minimum:"0" maximum:"43200" doc:"0 (default): notify once per event key; 15..43200: notify again after this many minutes"`
	QuietStart    string   `json:"quiet_start,omitempty" maxLength:"5" example:"22:00" doc:"HH:MM in the instance time zone; non-critical notifications wait until quiet_end. Both or neither."`
	QuietEnd      string   `json:"quiet_end,omitempty" maxLength:"5" example:"07:00"`
}

type notificationDeliveryBody struct {
	ID          string    `json:"id"`
	RuleID      string    `json:"rule_id" doc:"Empty for a test message"`
	RuleName    string    `json:"rule_name"`
	ChannelID   string    `json:"channel_id"`
	ChannelName string    `json:"channel_name"`
	ChannelType string    `json:"channel_type"`
	Status      string    `json:"status" doc:"pending, sent, failed or suppressed"`
	Reason      string    `json:"reason" doc:"duplicate, quiet_hours, channel_disabled, channel_deleted, expired, permanent_error, resolved (a fleet outage ended before the retry) or empty"`
	Attempts    int       `json:"attempts"`
	LastError   string    `json:"last_error"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type notificationEventBody struct {
	ID         string                     `json:"id"`
	Time       time.Time                  `json:"time"`
	Type       string                     `json:"type"`
	TypeName   string                     `json:"type_name"`
	Severity   string                     `json:"severity"`
	Title      string                     `json:"title"`
	Message    string                     `json:"message"`
	HostIDs    []string                   `json:"host_ids"`
	Fields     map[string]string          `json:"fields"`
	Path       string                     `json:"path" doc:"Admin UI path of the event, or empty"`
	Deliveries []notificationDeliveryBody `json:"deliveries"`
}

type notificationSettingsBody struct {
	UpdateCheck          bool   `json:"update_check" doc:"Check GitHub once a day for a new npme release"`
	UpdateCheckForcedOff bool   `json:"update_check_forced_off" doc:"true when NPME_UPDATE_CHECK=off turns the update check off regardless of update_check"`
	HistoryDays          int    `json:"history_days" doc:"Days the notification history is kept"`
	CertExpiryDays       int    `json:"cert_expiry_days" doc:"Warn when a certificate expires within this many days"`
	WebPushContact       string `json:"web_push_contact" doc:"E-mail address sent to push services as the VAPID contact; empty: the project URL"`
}

type notificationSettingsInputBody struct {
	UpdateCheck    bool   `json:"update_check" doc:"Check GitHub once a day for a new npme release"`
	HistoryDays    int    `json:"history_days" minimum:"1" maximum:"365" example:"30" doc:"Days the notification history is kept"`
	CertExpiryDays int    `json:"cert_expiry_days" minimum:"1" maximum:"60" example:"14" doc:"Warn when a certificate expires within this many days"`
	WebPushContact string `json:"web_push_contact" maxLength:"254" doc:"E-mail address sent to push services as the VAPID contact, or empty"`
}

// ---- inputs and outputs ----

type pushSubscriptionKeys struct {
	P256DH string `json:"p256dh" maxLength:"256" doc:"base64url, from PushSubscription.toJSON()"`
	Auth   string `json:"auth" maxLength:"64" doc:"base64url, from PushSubscription.toJSON()"`
}

type listNotificationEventTypesOutput struct {
	Body struct {
		EventTypes []notificationEventTypeBody `json:"event_types"`
	}
}

type listNotificationChannelTypesOutput struct {
	Body struct {
		ChannelTypes []notificationChannelTypeBody `json:"channel_types"`
	}
}

type listNotificationChannelsOutput struct {
	Body struct {
		Channels []notificationChannelBody `json:"channels"`
	}
}

type getNotificationChannelOutput struct {
	Body struct {
		Channel notificationChannelBody `json:"channel"`
	}
}

type listNotificationRulesOutput struct {
	Body struct {
		Rules []notificationRuleBody `json:"rules"`
	}
}

type getNotificationRuleOutput struct {
	Body struct {
		Rule notificationRuleBody `json:"rule"`
	}
}

type webPushInfoOutput struct {
	Body struct {
		Available bool   `json:"available" doc:"true when this request came through the admin host"`
		PublicKey string `json:"public_key" doc:"VAPID applicationServerKey (base64url); empty when available is false"`
	}
}

type notificationSettingsOutput struct {
	Body notificationSettingsBody
}

type notificationChannelChangeOutput struct {
	Status int
	Body   struct {
		Channel notificationChannelBody `json:"channel"`
		DryRun  bool                    `json:"dry_run"`
	}
}

type notificationRuleChangeOutput struct {
	Status int
	Body   struct {
		Rule   notificationRuleBody `json:"rule"`
		DryRun bool                 `json:"dry_run"`
	}
}

type createNotificationChannelInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the channel without saving it"`
	Body   notificationChannelInputBody
}

type updateNotificationChannelInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate the channel without saving it"`
	Body   notificationChannelInputBody
}

type testNotificationChannelInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate the channel without sending anything"`
}

type testNotificationChannelOutput struct {
	Body struct {
		OK     bool   `json:"ok" doc:"true when the message was sent (always true for a dry run)"`
		Detail string `json:"detail" doc:"\"Sent.\" or the error, without secrets"`
		DryRun bool   `json:"dry_run"`
	}
}

type addPushSubscriptionInput struct {
	clientInfo
	ID   string `path:"id"`
	Body struct {
		Endpoint string               `json:"endpoint" maxLength:"2048" doc:"PushSubscription.endpoint (https)"`
		Keys     pushSubscriptionKeys `json:"keys"`
		Name     string               `json:"name,omitempty" maxLength:"64" doc:"Label of this browser; default: browser and OS from the User-Agent"`
	}
}

type addPushSubscriptionOutput struct {
	Body notificationSubscriptionBody
}

type deletePushSubscriptionInput struct {
	clientInfo
	ID             string `path:"id"`
	SubscriptionID string `path:"subscription_id"`
}

type createNotificationRuleInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the rule without saving it"`
	Body   notificationRuleInputBody
}

type updateNotificationRuleInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate the rule without saving it"`
	Body   notificationRuleInputBody
}

type listNotificationEventsInput struct {
	Limit  int    `query:"limit" default:"50" minimum:"1" maximum:"200" doc:"Maximum number of events"`
	Cursor string `query:"cursor" maxLength:"100" doc:"next_cursor of the previous page"`
	Type   string `query:"type" maxLength:"64" example:"cert.expiring" doc:"Only events of this type"`
}

type listNotificationEventsOutput struct {
	Body struct {
		Events     []notificationEventBody `json:"events" doc:"Newest first"`
		NextCursor string                  `json:"next_cursor" doc:"Pass as cursor to get the next page; empty when this page has fewer events than limit"`
	}
}

type updateNotificationSettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the settings without saving them"`
	Body   notificationSettingsInputBody
}

type updateNotificationSettingsOutput struct {
	Body struct {
		notificationSettingsBody
		DryRun bool `json:"dry_run" doc:"true when the settings were only validated and not saved"`
	}
}

// ---- conversions ----

func orEmpty(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func subscriptionResponse(s notify.Subscription) notificationSubscriptionBody {
	return notificationSubscriptionBody{ID: s.ID, Label: s.Label, EndpointHost: s.EndpointHost, EndpointHash: s.EndpointHash,
		CreatedAt: s.CreatedAt, LastSuccessAt: s.LastSuccessAt}
}

// channelResponse builds the body; subs are listed only for webpush channels.
func channelResponse(c notify.Channel, subs []notify.Subscription, fleetManaged bool) notificationChannelBody {
	cfg := c.Config
	if cfg == nil {
		cfg = map[string]string{}
	}
	b := notificationChannelBody{
		ID: c.ID, Name: c.Name, Type: c.Type, Enabled: c.Enabled, Config: cfg,
		SecretFields:  orEmpty(slices.Sorted(maps.Keys(c.Secrets))),
		LastSuccessAt: c.LastSuccessAt, LastError: c.LastError, LastErrorAt: c.LastErrorAt,
		CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt, FleetManaged: fleetManaged,
	}
	if c.Type == "webpush" {
		b.Subscriptions = make([]notificationSubscriptionBody, 0, len(subs))
		for _, s := range subs {
			b.Subscriptions = append(b.Subscriptions, subscriptionResponse(s))
		}
	}
	return b
}

func channelModel(b notificationChannelInputBody) notify.Channel {
	return notify.Channel{Name: b.Name, Type: b.Type, Enabled: b.Enabled == nil || *b.Enabled,
		Config: maps.Clone(b.Config), Secrets: maps.Clone(b.Secrets)}
}

func ruleResponse(r notify.Rule, fleetManaged bool) notificationRuleBody {
	return notificationRuleBody{
		ID: r.ID, Name: r.Name, Enabled: r.Enabled, EventTypes: orEmpty(r.EventTypes), HostIDs: orEmpty(r.HostIDs),
		ChannelIDs: orEmpty(r.ChannelIDs), RepeatMinutes: r.RepeatMinutes, QuietStart: r.QuietStart, QuietEnd: r.QuietEnd,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, FleetManaged: fleetManaged,
	}
}

func ruleModel(b notificationRuleInputBody) notify.Rule {
	return notify.Rule{Name: b.Name, Enabled: b.Enabled == nil || *b.Enabled, EventTypes: slices.Clone(b.EventTypes),
		HostIDs: slices.Clone(b.HostIDs), ChannelIDs: slices.Clone(b.ChannelIDs), RepeatMinutes: b.RepeatMinutes,
		QuietStart: b.QuietStart, QuietEnd: b.QuietEnd}
}

func eventResponse(e notify.EventRecord) notificationEventBody {
	name := e.Type
	if t, ok := events.Lookup(e.Type); ok {
		name = t.Name
	}
	fields := e.Fields
	if fields == nil {
		fields = map[string]string{}
	}
	b := notificationEventBody{
		ID: e.ID, Time: e.Time, Type: e.Type, TypeName: name, Severity: string(e.Severity), Title: e.Title,
		Message: e.Message, HostIDs: orEmpty(e.HostIDs), Fields: fields, Path: e.Path,
		Deliveries: make([]notificationDeliveryBody, 0, len(e.Deliveries)),
	}
	for _, d := range e.Deliveries {
		b.Deliveries = append(b.Deliveries, notificationDeliveryBody{
			ID: d.ID, RuleID: d.RuleID, RuleName: d.RuleName, ChannelID: d.ChannelID, ChannelName: d.ChannelName,
			ChannelType: d.ChannelType, Status: d.Status, Reason: d.Reason, Attempts: d.Attempts, LastError: d.LastError,
			UpdatedAt: d.UpdatedAt,
		})
	}
	return b
}

func settingsResponse(s notify.Settings, forcedOff bool) notificationSettingsBody {
	return notificationSettingsBody{UpdateCheck: s.UpdateCheck, UpdateCheckForcedOff: forcedOff, HistoryDays: s.HistoryDays,
		CertExpiryDays: s.CertExpiryDays, WebPushContact: s.WebPushContact}
}

func webPushUnavailable() error {
	return Err(http.StatusConflict, "web_push_unavailable", "Web Push works only on your admin domain.",
		"Open npme on https://<your admin domain>/notifications and subscribe there.")
}

func registerNotifications(h huma.API, d Deps) {
	const tag = "notifications"
	read, write, del := authz.ScopeNotificationsRead, authz.ScopeNotificationsWrite, authz.ScopeNotificationsDelete

	// channelOut builds a channel change response; webpush channels list their subscriptions.
	channelOut := func(ctx context.Context, status int, c notify.Channel, dryRun bool) (*notificationChannelChangeOutput, error) {
		var subs []notify.Subscription
		if c.Type == "webpush" && c.ID != "" {
			var err error
			if subs, err = d.Notify.ListSubscriptions(ctx, c.ID); err != nil {
				return nil, notifyError(ctx, d.Log, err)
			}
		}
		out := &notificationChannelChangeOutput{Status: status}
		managed := c.ID != "" && d.Notify.FleetManaged(ctx, notify.FleetKindChannel, c.ID)
		out.Body.Channel, out.Body.DryRun = channelResponse(c, subs, managed), dryRun
		return out, nil
	}
	ruleOut := func(ctx context.Context, status int, r notify.Rule, dryRun bool) *notificationRuleChangeOutput {
		out := &notificationRuleChangeOutput{Status: status}
		managed := r.ID != "" && d.Notify.FleetManaged(ctx, notify.FleetKindRule, r.ID)
		out.Body.Rule, out.Body.DryRun = ruleResponse(r, managed), dryRun
		return out
	}
	createdStatus := func(dryRun bool) int {
		if dryRun {
			return http.StatusOK
		}
		return http.StatusCreated
	}

	Register(h, huma.Operation{
		OperationID: "list-notification-event-types", Method: http.MethodGet, Path: "/api/v1/notifications/event-types",
		Summary: "List notification event types", Tags: []string{tag},
		Description: "The event types that rules can select, with the field names available to webhook templates.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*listNotificationEventTypesOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		out := &listNotificationEventTypesOutput{}
		out.Body.EventTypes = []notificationEventTypeBody{}
		for _, t := range events.All() {
			if t.Internal {
				continue
			}
			out.Body.EventTypes = append(out.Body.EventTypes, notificationEventTypeBody{
				ID: t.ID, Name: t.Name, Description: t.Description, Severity: string(t.Severity), HostScoped: t.HostScoped,
				Fields: orEmpty(slices.Clone(t.Fields)),
			})
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-notification-channel-types", Method: http.MethodGet, Path: "/api/v1/notifications/channel-types",
		Summary: "List notification channel types", Tags: []string{tag},
		Description: "Every channel type with its fields. Secret fields go into secrets, all others into config.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*listNotificationChannelTypesOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		out := &listNotificationChannelTypesOutput{}
		types := notify.ChannelTypes()
		out.Body.ChannelTypes = make([]notificationChannelTypeBody, 0, len(types))
		for _, t := range types {
			b := notificationChannelTypeBody{ID: t.ID, Name: t.Name, Description: t.Description, Subscriptions: t.Subscriptions,
				Fields: make([]notificationChannelFieldBody, 0, len(t.Fields))}
			for _, f := range t.Fields {
				b.Fields = append(b.Fields, notificationChannelFieldBody{
					Name: f.Name, Label: f.Label, Help: f.Help, Kind: string(f.Kind), Secret: f.Secret, Required: f.Required,
					Default: f.Default, Options: orEmpty(slices.Clone(f.Options)), MaxLength: f.MaxLength(),
				})
			}
			out.Body.ChannelTypes = append(out.Body.ChannelTypes, b)
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-notification-channels", Method: http.MethodGet, Path: "/api/v1/notifications/channels",
		Summary: "List notification channels", Tags: []string{tag},
		Description: "Secret values are never returned; secret_fields names the secrets that are set.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*listNotificationChannelsOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		list, err := d.Notify.ListChannels(ctx)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		out := &listNotificationChannelsOutput{}
		out.Body.Channels = make([]notificationChannelBody, 0, len(list))
		for _, c := range list {
			var subs []notify.Subscription
			if c.Type == "webpush" {
				if subs, err = d.Notify.ListSubscriptions(ctx, c.ID); err != nil {
					return nil, notifyError(ctx, d.Log, err)
				}
			}
			out.Body.Channels = append(out.Body.Channels, channelResponse(c, subs, d.Notify.FleetManaged(ctx, notify.FleetKindChannel, c.ID)))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-notification-channel", Method: http.MethodGet, Path: "/api/v1/notifications/channels/{id}",
		Summary: "Get a notification channel", Tags: []string{tag},
	}, OpMeta{Scope: read}, func(ctx context.Context, in *objectIDInput) (*getNotificationChannelOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		c, subs, err := d.Notify.GetChannel(ctx, in.ID)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		out := &getNotificationChannelOutput{}
		out.Body.Channel = channelResponse(c, subs, d.Notify.FleetManaged(ctx, notify.FleetKindChannel, c.ID))
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-notification-channel", Method: http.MethodPost, Path: "/api/v1/notifications/channels",
		Summary:       "Create a notification channel",
		Description:   "Answers 201, or 200 with dry_run=true (nothing is saved). Saving does not test the connection: use test-notification-channel. Errors: 422 invalid_input, 422 invalid_template (custom webhook template), 409 name_taken.",
		Tags:          []string{tag},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: write}, func(ctx context.Context, in *createNotificationChannelInput) (*notificationChannelChangeOutput, error) {
		if err := requireGlobal(ctx, write); err != nil {
			return nil, err
		}
		c, err := d.Notify.CreateChannel(ctx, actorOf(ctx, in.ip), channelModel(in.Body), in.DryRun)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		return channelOut(ctx, createdStatus(in.DryRun), c, in.DryRun)
	})

	Register(h, huma.Operation{
		OperationID: "update-notification-channel", Method: http.MethodPut, Path: "/api/v1/notifications/channels/{id}",
		Summary:     "Update a notification channel",
		Description: "Replaces name, type, enabled and config. Secrets sent replace all stored secrets (they are not merged). Without secrets the stored ones stay, but only while the type and the server (SMTP host, port and encryption; ntfy and Gotify server URL) stay the same; else 422.",
		Tags:        []string{tag},
	}, OpMeta{Scope: write}, func(ctx context.Context, in *updateNotificationChannelInput) (*notificationChannelChangeOutput, error) {
		if err := requireGlobal(ctx, write); err != nil {
			return nil, err
		}
		c, err := d.Notify.UpdateChannel(ctx, actorOf(ctx, in.ip), in.ID, channelModel(in.Body), in.DryRun)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		return channelOut(ctx, http.StatusOK, c, in.DryRun)
	})

	Register(h, huma.Operation{
		OperationID: "delete-notification-channel", Method: http.MethodDelete, Path: "/api/v1/notifications/channels/{id}",
		Summary: "Delete a notification channel", Description: "Also deletes its browser subscriptions. Answers 409 in_use while a rule uses it.",
		Tags: []string{tag},
	}, OpMeta{Scope: del}, func(ctx context.Context, in *mutateObjectIDInput) (*notificationChannelChangeOutput, error) {
		if err := requireGlobal(ctx, del); err != nil {
			return nil, err
		}
		c, err := d.Notify.DeleteChannel(ctx, actorOf(ctx, in.ip), in.ID, in.DryRun)
		forgetShare(ctx, d, notify.FleetKindChannel, in.ID, in.DryRun, err)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		return channelOut(ctx, http.StatusOK, c, in.DryRun)
	})

	Register(h, huma.Operation{
		OperationID: "test-notification-channel", Method: http.MethodPost, Path: "/api/v1/notifications/channels/{id}/test",
		Summary:     "Send a test message",
		Description: "Sends a test message now (up to 20 s), without rules, deduplication or quiet hours, and stores it in the history. Answers 200 also when sending failed: see ok and detail. At most 10 tests per minute (429 rate_limited). With dry_run=true the channel is only validated and nothing is sent.",
		Tags:        []string{tag},
	}, OpMeta{Scope: write}, func(ctx context.Context, in *testNotificationChannelInput) (*testNotificationChannelOutput, error) {
		if err := requireGlobal(ctx, write); err != nil {
			return nil, err
		}
		res, err := d.Notify.TestChannel(ctx, actorOf(ctx, in.ip), in.ID, in.DryRun)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		out := &testNotificationChannelOutput{}
		out.Body.OK, out.Body.Detail, out.Body.DryRun = res.OK, res.Detail, in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-web-push-info", Method: http.MethodGet, Path: "/api/v1/notifications/web-push",
		Summary: "Get the Web Push key", Tags: []string{tag},
		Description: "available is true when this request came through the admin host, the only place where browsers can subscribe. public_key is the VAPID applicationServerKey (base64url); empty when available is false.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*webPushInfoOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		out := &webPushInfoOutput{}
		if _, ok := adminRequestFrom(ctx); ok {
			key, err := d.Notify.VAPIDPublicKey(ctx)
			if err != nil {
				return nil, notifyError(ctx, d.Log, err)
			}
			out.Body.Available, out.Body.PublicKey = true, key
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "add-push-subscription", Method: http.MethodPost, Path: "/api/v1/notifications/channels/{id}/push-subscriptions",
		Summary:       "Subscribe this browser to a Web Push channel",
		Description:   "Send the result of PushSubscription.toJSON(). Works only through the admin host (else 409 web_push_unavailable). A browser that subscribes again replaces its old subscription; at most 20 per channel. The endpoint and keys are stored encrypted and never returned.",
		Tags:          []string{tag},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: write, SessionOnly: true}, func(ctx context.Context, in *addPushSubscriptionInput) (*addPushSubscriptionOutput, error) {
		if err := requireGlobal(ctx, write); err != nil {
			return nil, err
		}
		if _, ok := adminRequestFrom(ctx); !ok {
			return nil, webPushUnavailable()
		}
		sub, err := d.Notify.AddSubscription(ctx, actorOf(ctx, in.ip), in.ID, notify.SubscriptionInput{
			Endpoint: in.Body.Endpoint, P256DH: in.Body.Keys.P256DH, Auth: in.Body.Keys.Auth, Name: in.Body.Name, UserAgent: in.ua,
		})
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		return &addPushSubscriptionOutput{Body: subscriptionResponse(sub)}, nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-push-subscription", Method: http.MethodDelete,
		Path:          "/api/v1/notifications/channels/{id}/push-subscriptions/{subscription_id}",
		Summary:       "Remove a browser from a Web Push channel",
		Description:   "Works from anywhere (also with a token), so lost devices can be removed.",
		Tags:          []string{tag},
		DefaultStatus: http.StatusNoContent,
	}, OpMeta{Scope: write}, func(ctx context.Context, in *deletePushSubscriptionInput) (*struct{}, error) {
		if err := requireGlobal(ctx, write); err != nil {
			return nil, err
		}
		if _, err := d.Notify.DeleteSubscription(ctx, actorOf(ctx, in.ip), in.ID, in.SubscriptionID); err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		return nil, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-notification-rules", Method: http.MethodGet, Path: "/api/v1/notifications/rules",
		Summary: "List notification rules", Tags: []string{tag},
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*listNotificationRulesOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		list, err := d.Notify.ListRules(ctx)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		out := &listNotificationRulesOutput{}
		out.Body.Rules = make([]notificationRuleBody, 0, len(list))
		for _, r := range list {
			out.Body.Rules = append(out.Body.Rules, ruleResponse(r, d.Notify.FleetManaged(ctx, notify.FleetKindRule, r.ID)))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-notification-rule", Method: http.MethodGet, Path: "/api/v1/notifications/rules/{id}",
		Summary: "Get a notification rule", Tags: []string{tag},
	}, OpMeta{Scope: read}, func(ctx context.Context, in *objectIDInput) (*getNotificationRuleOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		r, err := d.Notify.GetRule(ctx, in.ID)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		out := &getNotificationRuleOutput{}
		out.Body.Rule = ruleResponse(r, d.Notify.FleetManaged(ctx, notify.FleetKindRule, r.ID))
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-notification-rule", Method: http.MethodPost, Path: "/api/v1/notifications/rules",
		Summary:       "Create a notification rule",
		Description:   "Answers 201, or 200 with dry_run=true (nothing is saved). Unknown event types, hosts or channels answer 422 invalid_input.",
		Tags:          []string{tag},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: write}, func(ctx context.Context, in *createNotificationRuleInput) (*notificationRuleChangeOutput, error) {
		if err := requireGlobal(ctx, write); err != nil {
			return nil, err
		}
		r, err := d.Notify.CreateRule(ctx, actorOf(ctx, in.ip), ruleModel(in.Body), in.DryRun)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		return ruleOut(ctx, createdStatus(in.DryRun), r, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "update-notification-rule", Method: http.MethodPut, Path: "/api/v1/notifications/rules/{id}",
		Summary: "Update a notification rule", Tags: []string{tag},
	}, OpMeta{Scope: write}, func(ctx context.Context, in *updateNotificationRuleInput) (*notificationRuleChangeOutput, error) {
		if err := requireGlobal(ctx, write); err != nil {
			return nil, err
		}
		r, err := d.Notify.UpdateRule(ctx, actorOf(ctx, in.ip), in.ID, ruleModel(in.Body), in.DryRun)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		return ruleOut(ctx, http.StatusOK, r, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-notification-rule", Method: http.MethodDelete, Path: "/api/v1/notifications/rules/{id}",
		Summary: "Delete a notification rule", Tags: []string{tag},
	}, OpMeta{Scope: del}, func(ctx context.Context, in *mutateObjectIDInput) (*notificationRuleChangeOutput, error) {
		if err := requireGlobal(ctx, del); err != nil {
			return nil, err
		}
		r, err := d.Notify.DeleteRule(ctx, actorOf(ctx, in.ip), in.ID, in.DryRun)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		return ruleOut(ctx, http.StatusOK, r, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "list-notification-events", Method: http.MethodGet, Path: "/api/v1/notifications/events",
		Summary: "List the notification history, newest first", Tags: []string{tag},
		Description: "Every event is stored, also when no rule matched, with its deliveries per rule and channel.",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *listNotificationEventsInput) (*listNotificationEventsOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		var after *audit.Cursor
		if in.Cursor != "" {
			c, err := audit.ParseCursor(in.Cursor)
			if err != nil {
				return nil, invalidAnalyticsInput("cursor", "must be next_cursor of the previous page")
			}
			after = &c
		}
		if err := checkText("type", in.Type); err != nil {
			return nil, err
		}
		list, err := d.Notify.ListEvents(ctx, in.Limit, after, in.Type)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		out := &listNotificationEventsOutput{}
		out.Body.Events = make([]notificationEventBody, 0, len(list))
		for _, e := range list {
			out.Body.Events = append(out.Body.Events, eventResponse(e))
		}
		if len(list) > 0 && len(list) >= in.Limit {
			last := list[len(list)-1]
			out.Body.NextCursor = audit.Cursor{TS: last.Time.UnixMilli(), ID: last.ID}.String()
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-notification-settings", Method: http.MethodGet, Path: "/api/v1/settings/notifications",
		Summary: "Get the notification settings", Tags: []string{tag},
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*notificationSettingsOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		st, err := d.Notify.Settings(ctx)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		u, err := d.Notify.UpdateStatus(ctx)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		return &notificationSettingsOutput{Body: settingsResponse(st, u.ForcedOff)}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-notification-settings", Method: http.MethodPut, Path: "/api/v1/settings/notifications",
		Summary: "Change the notification settings", Tags: []string{tag},
		Description: "Replaces all settings and returns the saved settings; with dry_run=true it only validates them and saves nothing. Recorded in the audit log as settings.notifications_updated.",
	}, OpMeta{Scope: write}, func(ctx context.Context, in *updateNotificationSettingsInput) (*updateNotificationSettingsOutput, error) {
		if err := requireGlobal(ctx, write); err != nil {
			return nil, err
		}
		saved, err := d.Notify.UpdateSettings(ctx, actorOf(ctx, in.ip), notify.Settings{
			UpdateCheck: in.Body.UpdateCheck, HistoryDays: in.Body.HistoryDays, CertExpiryDays: in.Body.CertExpiryDays,
			WebPushContact: in.Body.WebPushContact,
		}, in.DryRun)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		u, err := d.Notify.UpdateStatus(ctx)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		out := &updateNotificationSettingsOutput{}
		out.Body.notificationSettingsBody, out.Body.DryRun = settingsResponse(saved, u.ForcedOff), in.DryRun
		return out, nil
	})
}
