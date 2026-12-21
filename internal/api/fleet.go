package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/transport"
)

type fleetSettingsBody struct {
	Name                string `json:"name" doc:"Display name of this instance in the fleet (sent to controllers). Empty = npme"`
	OfflineDelayMinutes int    `json:"offline_delay_minutes" minimum:"1" maximum:"60" doc:"Minutes an instance or the controller must be unreachable before the offline alert"`
}

type fleetInstanceBody struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	URL         string        `json:"url" doc:"Connect URL of the instance"`
	Priority    int           `json:"priority" doc:"Lower = takes the alert duty first"`
	State       string        `json:"state" enum:"online,offline,connecting,version_mismatch"`
	Since       *time.Time    `json:"since,omitempty" doc:"When the current state began"`
	Version     string        `json:"version"`
	LastSeenAt  *time.Time    `json:"last_seen_at,omitempty"`
	RTTMs       int64         `json:"rtt_ms" doc:"Round-trip time of the last keepalive"`
	Health      *fleet.Health `json:"health,omitempty"`
	Skipped     []string      `json:"skipped,omitempty" doc:"Shared objects the instance could not take at the last sync"`
	Fingerprint string        `json:"host_key_fp"`
}

type fleetPeerBody struct {
	Name     string     `json:"name"`
	Alive    bool       `json:"alive"`
	Priority int        `json:"priority"`
	LastSeen *time.Time `json:"last_heard,omitempty"`
}

type fleetManagedBody struct {
	ControllerName    string          `json:"controller_name"`
	ControllerFP      string          `json:"controller_fp"`
	Connected         bool            `json:"connected"`
	Since             time.Time       `json:"since" doc:"When the controller was paired"`
	LastSeen          *time.Time      `json:"last_seen,omitempty"`
	Preset            string          `json:"preset" doc:"Rights of the controller"`
	ControllerOffline bool            `json:"controller_offline"`
	Duty              bool            `json:"duty" doc:"This instance sends the controller-offline alert"`
	OnlySelfCut       bool            `json:"only_self_cut"`
	Peers             []fleetPeerBody `json:"peers"`
	ControllerAddr    string          `json:"controller_addr" doc:"The controller's address as this instance saw it at the last connection; never blocked here. Empty when unknown"`
}

type fleetOutput struct {
	Body struct {
		Role       string            `json:"role" enum:"off,controller,managed"`
		Name       string            `json:"name"`
		Controller *fleetController  `json:"controller,omitempty"`
		Managed    *fleetManagedBody `json:"managed,omitempty"`
		Settings   fleetSettingsBody `json:"settings"`
	}
}

type fleetController struct {
	Instances           []fleetInstanceBody       `json:"instances"`
	ControllerAddresses []fleetControllerAddrBody `json:"controller_addresses" doc:"The addresses the instances see this controller connect from, with how many instances report each"`
}

type fleetControllerAddrBody struct {
	Addr      string `json:"addr"`
	Instances int    `json:"instances" doc:"How many instances report this address"`
}

type updateFleetSettingsInput struct {
	DryRun bool `query:"dry_run" doc:"Validate without saving"`
	Body   struct {
		Name                *string `json:"name,omitempty" doc:"Display name; omitted keeps it, empty resets it"`
		OfflineDelayMinutes int     `json:"offline_delay_minutes" minimum:"1" maximum:"60"`
	}
}

type fleetSettingsOutput struct {
	Body struct {
		Settings fleetSettingsBody `json:"settings"`
		DryRun   bool              `json:"dry_run"`
	}
}

type setFleetRoleInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate without saving"`
	Body   struct {
		Role string `json:"role" enum:"off,controller" doc:"controller turns this instance into a controller; off leaves the fleet (409 fleet_role_in_use while instances or a controller are attached). managed cannot be set: a pairing makes an instance managed"`
	}
}

type fleetRoleOutput struct {
	Body struct {
		Role   string `json:"role"`
		DryRun bool   `json:"dry_run"`
	}
}

type createFleetConnTextInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate without creating a text"`
	Body   struct {
		Preset string `json:"preset,omitempty" example:"full-admin" doc:"Rights the controller gets on this instance: a preset that needs no resource (default full-admin)"`
	}
}

type fleetConnTextOutput struct {
	Body struct {
		Text      string    `json:"text,omitempty" doc:"Copy this into the controller (Fleet → Add instance). Shown once"`
		ExpiresAt time.Time `json:"expires_at,omitempty"`
		DryRun    bool      `json:"dry_run"`
	}
}

type addFleetInstanceInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the text and name without pairing"`
	Body   struct {
		Text string `json:"text" minLength:"1" maxLength:"4096" doc:"Connection text created on the instance"`
		Name string `json:"name,omitempty" maxLength:"100" doc:"Display name; empty = the instance's own name"`
	}
}

type fleetInstanceOutput struct {
	Body struct {
		Instance *fleetInstanceBody `json:"instance,omitempty"`
		DryRun   bool               `json:"dry_run"`
	}
}

type fleetInstanceIDInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate without changing anything"`
}

type updateFleetInstanceInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate without changing anything"`
	Body   struct {
		Name     *string `json:"name,omitempty" maxLength:"100"`
		Priority *int    `json:"priority,omitempty" minimum:"1"`
	}
}

type fleetOKOutput struct {
	Body struct {
		DryRun bool `json:"dry_run"`
	}
}

type updateFleetControllerInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate without changing the rights"`
	Body   struct {
		Preset string `json:"preset" doc:"New rights of the controller: a preset that needs no resource"`
	}
}

type removeFleetControllerInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Check without removing"`
}

func fleetUnavailable() error {
	return Err(http.StatusServiceUnavailable, "fleet_unavailable", "The fleet service is not running.", "Restart npme and try again.")
}

// fleetError maps an error of the fleet service to a problem.
func fleetError(ctx context.Context, d Deps, err error) error {
	var vm *fleet.VersionMismatchError
	if p, ok := shareInUseProblem(err); ok {
		return p
	}
	switch {
	case errors.Is(err, fleet.ErrNotShareable):
		return Err(http.StatusUnprocessableEntity, "invalid_input", "This certificate cannot be shared.",
			"Only DNS-01 or uploaded certificates can be shared: HTTP-01 renewal on the controller fails for domains that point to another instance.")
	case errors.Is(err, fleet.ErrShareInvalid):
		return Err(http.StatusUnprocessableEntity, "invalid_input", err.Error(), "Check the values and try again.")
	case errors.As(err, &vm):
		return Err(http.StatusConflict, "fleet_version_mismatch",
			fmt.Sprintf("%s runs npme %s; this controller runs %s. It is read-only from here until both run the same version.",
				vm.Instance, vm.InstanceVersion, vm.ControllerVersion), vm.Hint())
	case errors.Is(err, fleet.ErrRoleInUse):
		return Err(http.StatusConflict, "fleet_role_in_use", err.Error(), "Remove all instances (controller) or the controller (managed instance) first.")
	case errors.Is(err, fleet.ErrWrongRole):
		return Err(http.StatusConflict, "fleet_wrong_role", "This operation needs another fleet role.", "Set the role first (Fleet page).")
	case errors.Is(err, fleet.ErrNotManaged):
		return Err(http.StatusConflict, "fleet_wrong_role", "This instance is not managed by a controller.", "Only a managed instance has a controller.")
	case errors.Is(err, fleet.ErrAdminHostRequired):
		return Err(http.StatusConflict, "admin_host_required", "A connection text needs an admin host with a valid certificate.",
			"Create an admin host with a valid certificate first (Hosts), then create the text.")
	case errors.Is(err, fleet.ErrPresetInvalid), errors.Is(err, fleet.ErrRoleInvalid), errors.Is(err, fleet.ErrSettingsInvalid),
		errors.Is(err, fleet.ErrNameInvalid), errors.Is(err, fleet.ErrPriorityInvalid):
		return Err(http.StatusUnprocessableEntity, "invalid_input", err.Error(), "Check the values and try again.")
	case errors.Is(err, fleet.ErrConnTextInvalid):
		return Err(http.StatusUnprocessableEntity, "fleet_conn_text_invalid", "This is not a valid fleet connection text.",
			"Copy the whole text again from the instance (Fleet → Create connection text).")
	case errors.Is(err, fleet.ErrPairingInvalid):
		return Err(http.StatusUnprocessableEntity, "fleet_pairing_invalid", "The instance refused the connection text: it is used, expired or replaced.",
			"Create a new connection text on the instance and use it within an hour.")
	case errors.Is(err, transport.ErrHostKeyMismatch):
		return Err(http.StatusUnprocessableEntity, "fleet_host_key_mismatch", "The instance answered with another identity than the connection text names.",
			"Check the address; if it moved or was reinstalled, create a new connection text.")
	case errors.Is(err, fleet.ErrAlreadyManaged):
		return Err(http.StatusConflict, "fleet_already_managed", err.Error(), "Remove the controller on that instance first, or open it in this fleet.")
	case errors.Is(err, fleet.ErrNameTaken):
		return Err(http.StatusConflict, "name_taken", "Another instance has this name.", "Choose another name.")
	case errors.Is(err, fleet.ErrUnreachable):
		return Err(http.StatusBadGateway, "fleet_unreachable", err.Error(), "Check that the instance is online and its admin host is reachable from here.")
	case errors.Is(err, fleet.ErrInstanceOffline):
		return Err(http.StatusBadGateway, "fleet_unreachable", "The instance is offline.", "Wait until it is online again.")
	case errors.Is(err, fleetstore.ErrNotFound):
		return Err(http.StatusNotFound, "not_found", "There is no such fleet instance.", "Reload the list.")
	}
	if p, ok := contextProblem(d.Log, "fleet", err); ok {
		return p
	}
	d.Log.Error("fleet", "error", err)
	return internalError()
}

// shareInUseProblem maps a *fleet.ShareInUseError (a host on an instance uses the copy) to 409 in_use.
func shareInUseProblem(err error) (error, bool) {
	var iu *fleet.ShareInUseError
	if !errors.As(err, &iu) {
		return nil, false
	}
	return Err(http.StatusConflict, "in_use", iu.Error(),
		"Remove it from that host on the instance first, or keep sharing it with that instance."), true
}

func fleetInstance(st fleet.InstanceStatus) fleetInstanceBody {
	b := fleetInstanceBody{
		ID: st.ID, Name: st.Name, URL: st.URL, Priority: st.Priority, State: st.State, Version: st.Version,
		RTTMs: st.RTT.Milliseconds(), Health: st.Health, Skipped: st.Skipped, Fingerprint: st.HostKey,
	}
	if !st.Since.IsZero() {
		t := st.Since
		b.Since = &t
	}
	if !st.LastSeenAt.IsZero() {
		t := st.LastSeenAt
		b.LastSeenAt = &t
	}
	return b
}

func fleetSettingsOut(s fleet.Settings) fleetSettingsBody {
	return fleetSettingsBody{Name: s.Name, OfflineDelayMinutes: s.OfflineDelayMinutes}
}

func registerFleet(h huma.API, d Deps, root *rootHandler) {
	fl := func() (*fleet.Service, error) {
		if d.Fleet == nil {
			return nil, fleetUnavailable()
		}
		return d.Fleet, nil
	}
	// begin returns the service and the audit context of one request.
	begin := func(ctx context.Context, ip string) (*fleet.Service, authz.Principal, context.Context, error) {
		s, err := fl()
		if err != nil {
			return nil, authz.Principal{}, ctx, err
		}
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, authz.Principal{}, ctx, err
		}
		p, _ := authz.FromContext(ctx)
		if p.Kind == authz.PrincipalFleet { // a controller must never manage fleet settings or its own rights
			return nil, authz.Principal{}, ctx, Err(http.StatusForbidden, "session_required",
				"This operation is only available to a logged-in user.", "Open the instance's own UI; a controller cannot use it.")
		}
		return s, p, fleet.WithAuditIP(ctx, ip), nil
	}
	meta := OpMeta{Scope: authz.ScopeSettingsWrite}
	sessionMeta := OpMeta{Scope: authz.ScopeSettingsWrite, SessionOnly: true}

	Register(h, huma.Operation{
		OperationID: "get-fleet", Method: http.MethodGet, Path: "/api/v1/fleet",
		Summary: "Get the fleet state", Tags: []string{"fleet"},
		Description: "The role of this instance (off, controller or managed), the fleet settings and, by role, the instances with their live state (controller) or the controller card with the peers (managed).",
	}, meta, func(ctx context.Context, _ *struct{}) (*fleetOutput, error) {
		s, _, ctx, err := begin(ctx, "")
		if err != nil {
			return nil, err
		}
		ov, err := s.Overview(ctx)
		if err != nil {
			return nil, fleetError(ctx, d, err)
		}
		out := &fleetOutput{}
		out.Body.Role, out.Body.Name, out.Body.Settings = ov.Role, s.Name(ctx), fleetSettingsOut(ov.Settings)
		if ov.Controller != nil {
			c := &fleetController{Instances: make([]fleetInstanceBody, 0, len(ov.Controller.Instances)),
				ControllerAddresses: make([]fleetControllerAddrBody, 0, len(ov.Controller.ControllerAddresses))}
			for _, st := range ov.Controller.Instances {
				c.Instances = append(c.Instances, fleetInstance(st))
			}
			for _, a := range ov.Controller.ControllerAddresses {
				c.ControllerAddresses = append(c.ControllerAddresses, fleetControllerAddrBody{Addr: a.Addr, Instances: a.Instances})
			}
			out.Body.Controller = c
		}
		if m := ov.Managed; m != nil {
			mb := &fleetManagedBody{
				ControllerName: m.ControllerName, ControllerFP: m.ControllerFP, Connected: m.Connected, Since: m.Since,
				LastSeen: timePtr(m.LastSeen), Preset: m.Preset, ControllerOffline: m.Offline, Duty: m.Duty,
				OnlySelfCut: m.OnlySelfCut, Peers: []fleetPeerBody{}, ControllerAddr: m.ControllerAddr,
			}
			for _, p := range m.Peers {
				mb.Peers = append(mb.Peers, fleetPeerBody{Name: p.Name, Alive: p.Alive, Priority: p.Priority, LastSeen: timePtr(p.LastHeard)})
			}
			out.Body.Managed = mb
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-fleet-settings", Method: http.MethodPut, Path: "/api/v1/fleet/settings",
		Summary: "Change the fleet settings", Tags: []string{"fleet"},
		Description: "Display name and the minutes before an offline alert. Recorded in the audit log as settings.fleet_updated.",
	}, meta, func(ctx context.Context, in *updateFleetSettingsInput) (*fleetSettingsOutput, error) {
		s, p, ctx, err := begin(ctx, "")
		if err != nil {
			return nil, err
		}
		st, err := s.UpdateSettings(ctx, p, in.Body.Name, in.Body.OfflineDelayMinutes, in.DryRun)
		if err != nil {
			return nil, fleetError(ctx, d, err)
		}
		out := &fleetSettingsOutput{}
		out.Body.Settings, out.Body.DryRun = fleetSettingsOut(st), in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "set-fleet-role", Method: http.MethodPut, Path: "/api/v1/fleet/role",
		Summary: "Set the fleet role", Tags: []string{"fleet"},
		Description: "Turns this instance into a controller or back to off. Leaving the controller role with instances, or the managed role with a controller, is 409 fleet_role_in_use. Session only.",
	}, sessionMeta, func(ctx context.Context, in *setFleetRoleInput) (*fleetRoleOutput, error) {
		s, p, ctx, err := begin(ctx, in.ip)
		if err != nil {
			return nil, err
		}
		if err := s.SetRole(ctx, p, in.Body.Role, in.DryRun); err != nil {
			return nil, fleetError(ctx, d, err)
		}
		out := &fleetRoleOutput{}
		out.Body.Role, out.Body.DryRun = in.Body.Role, in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-fleet-connection-text", Method: http.MethodPost, Path: "/api/v1/fleet/connection-text",
		Summary: "Create a fleet connection text", Tags: []string{"fleet"},
		Description: "Creates the one-time text a controller pastes to manage this instance: valid 1 hour, single use, shown once, replaces an open one. " +
			"Needs an enabled admin host with a valid certificate (409 admin_host_required). The preset sets the rights the controller gets. Session only.",
	}, sessionMeta, func(ctx context.Context, in *createFleetConnTextInput) (*fleetConnTextOutput, error) {
		s, p, ctx, err := begin(ctx, in.ip)
		if err != nil {
			return nil, err
		}
		text, exp, err := s.CreateConnText(ctx, p, in.Body.Preset, in.DryRun)
		if err != nil {
			return nil, fleetError(ctx, d, err)
		}
		out := &fleetConnTextOutput{}
		out.Body.Text, out.Body.ExpiresAt, out.Body.DryRun = text, exp, in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "add-fleet-instance", Method: http.MethodPost, Path: "/api/v1/fleet/instances", DefaultStatus: http.StatusCreated,
		Summary: "Add an instance to the fleet", Tags: []string{"fleet"},
		Description: "Pairs the instance of the connection text and starts managing it. This instance must be a controller.",
	}, meta, func(ctx context.Context, in *addFleetInstanceInput) (*fleetInstanceOutput, error) {
		s, p, ctx, err := begin(ctx, in.ip)
		if err != nil {
			return nil, err
		}
		inst, err := s.AddInstance(ctx, p, in.Body.Text, in.Body.Name, in.DryRun)
		if err != nil {
			return nil, fleetError(ctx, d, err)
		}
		out := &fleetInstanceOutput{}
		out.Body.DryRun = in.DryRun
		if !in.DryRun {
			b := fleetInstance(fleet.InstanceStatus{Instance: inst, State: fleet.StateConnecting})
			out.Body.Instance = &b
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-fleet-instance", Method: http.MethodPatch, Path: "/api/v1/fleet/instances/{id}",
		Summary: "Rename an instance or change its priority", Tags: []string{"fleet"},
	}, meta, func(ctx context.Context, in *updateFleetInstanceInput) (*fleetOKOutput, error) {
		s, p, ctx, err := begin(ctx, in.ip)
		if err != nil {
			return nil, err
		}
		if err := s.UpdateInstance(ctx, p, in.ID, in.Body.Name, in.Body.Priority, in.DryRun); err != nil {
			return nil, fleetError(ctx, d, err)
		}
		out := &fleetOKOutput{}
		out.Body.DryRun = in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-fleet-instance", Method: http.MethodDelete, Path: "/api/v1/fleet/instances/{id}",
		Summary: "Remove an instance from the fleet", Tags: []string{"fleet"},
		Description: "Asks the instance to drop its membership when it is online, then forgets it.",
	}, meta, func(ctx context.Context, in *fleetInstanceIDInput) (*fleetOKOutput, error) {
		s, p, ctx, err := begin(ctx, in.ip)
		if err != nil {
			return nil, err
		}
		if err := s.RemoveInstance(ctx, p, in.ID, in.DryRun); err != nil {
			return nil, fleetError(ctx, d, err)
		}
		out := &fleetOKOutput{}
		out.Body.DryRun = in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "reconnect-fleet-instance", Method: http.MethodPost, Path: "/api/v1/fleet/instances/{id}/reconnect",
		Summary: "Reconnect an instance now", Tags: []string{"fleet"},
	}, meta, func(ctx context.Context, in *fleetInstanceIDInput) (*fleetOKOutput, error) {
		s, _, ctx, err := begin(ctx, in.ip)
		if err != nil {
			return nil, err
		}
		if !in.DryRun {
			if err := s.Reconnect(ctx, in.ID); err != nil {
				return nil, fleetError(ctx, d, err)
			}
		}
		out := &fleetOKOutput{}
		out.Body.DryRun = in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "remove-fleet-controller", Method: http.MethodDelete, Path: "/api/v1/fleet/controller",
		Summary: "Remove the controller of this instance", Tags: []string{"fleet"},
		Description: "Ends the membership of a managed instance: the controller loses all access and shared objects become normal local ones.",
	}, sessionMeta, func(ctx context.Context, in *removeFleetControllerInput) (*fleetOKOutput, error) {
		s, p, ctx, err := begin(ctx, in.ip)
		if err != nil {
			return nil, err
		}
		if !in.DryRun {
			if err := s.RemoveController(ctx, p); err != nil {
				return nil, fleetError(ctx, d, err)
			}
		}
		out := &fleetOKOutput{}
		out.Body.DryRun = in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-fleet-controller", Method: http.MethodPut, Path: "/api/v1/fleet/controller",
		Summary: "Change the rights of the controller", Tags: []string{"fleet"},
		Description: "Replaces the grants of the controller's token with the grants of the preset. Managed instances only.",
	}, sessionMeta, func(ctx context.Context, in *updateFleetControllerInput) (*fleetOKOutput, error) {
		s, p, ctx, err := begin(ctx, in.ip)
		if err != nil {
			return nil, err
		}
		if err := s.UpdateController(ctx, p, in.Body.Preset, in.DryRun); err != nil {
			return nil, fleetError(ctx, d, err)
		}
		out := &fleetOKOutput{}
		out.Body.DryRun = in.DryRun
		return out, nil
	})

	registerFleetShares(h, d, begin)
	registerFleetDNSUse(h, d, begin, root)
	registerFleetCaptcha(h, d, begin, root)
}
