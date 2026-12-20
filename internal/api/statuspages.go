package api

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
)

// ---- bodies ----

type statusPageMonitorBody struct {
	MonitorID    string     `json:"monitor_id" doc:"Monitor of this instance, or of the instance of a remote entry (empty until the fleet controller resolved it)"`
	Label        string     `json:"label" doc:"Name shown to visitors"`
	Instance     string     `json:"instance,omitempty" doc:"Remote entry: the fleet controller's ID of the instance with the monitor, or controller"`
	InstanceName string     `json:"instance_name,omitempty" doc:"Remote entry: name of the instance with the monitor"`
	MonitorName  string     `json:"monitor_name,omitempty" doc:"Remote entry: name of the monitor on its instance"`
	FetchedAt    *time.Time `json:"fetched_at,omitempty" doc:"Remote entry: when the fleet controller last fetched the monitor's public data; absent = never"`
	Error        string     `json:"error,omitempty" doc:"Remote entry: the last problem of the fleet controller with it (instance_offline, instance_outdated, missing_scope, monitor_not_found, ambiguous_name, same_instance); the page keeps the last data"`
}

type statusPageMonitorInputBody struct {
	MonitorID    string `json:"monitor_id,omitempty" maxLength:"64" doc:"A monitor of this instance; with instance: the monitor on that instance"`
	Label        string `json:"label,omitempty" maxLength:"100" doc:"Name shown to visitors. Default: the monitor name at save time (monitor_name for a remote entry)."`
	Instance     string `json:"instance,omitempty" maxLength:"64" doc:"A monitor of another instance of the fleet (remote entry): the fleet controller's ID of the instance, or controller for a monitor on the controller (on the controller itself that is a monitor of this instance). Needs monitor_id."`
	InstanceName string `json:"instance_name,omitempty" maxLength:"100" doc:"Remote entry by names: the instance name; needs monitor_name. The fleet controller resolves names to IDs at its next status sync."`
	MonitorName  string `json:"monitor_name,omitempty" maxLength:"100" doc:"Remote entry by names: the monitor name on that instance"`
}

type statusPageBody struct {
	ID          string                  `json:"id"`
	Name        string                  `json:"name"`
	HostID      string                  `json:"host_id" doc:"Status host that serves the page; empty for a draft"`
	Title       string                  `json:"title"`
	Description string                  `json:"description"`
	HistoryDays int                     `json:"history_days" enum:"30,60,90"`
	HidePaused  bool                    `json:"hide_paused" doc:"The public page leaves out monitors that are paused when it is built"`
	Monitors    []statusPageMonitorBody `json:"monitors" doc:"In display order"`
	CreatedAt   time.Time               `json:"created_at"`
	UpdatedAt   time.Time               `json:"updated_at"`
}

type statusPageInputBody struct {
	Name        string                       `json:"name" minLength:"1" maxLength:"100" example:"Public status"`
	HostID      string                       `json:"host_id,omitempty" maxLength:"64" doc:"A host of kind status that serves the page (one page per host). Empty: a draft that is not served."`
	Title       string                       `json:"title" minLength:"1" maxLength:"100" example:"Example status" doc:"Heading of the public page"`
	Description string                       `json:"description,omitempty" maxLength:"1000" doc:"Plain text under the title"`
	HistoryDays int                          `json:"history_days,omitempty" enum:"30,60,90" doc:"Days of history on the page. Default 90."`
	HidePaused  bool                         `json:"hide_paused,omitempty" doc:"Leave out monitors that are paused (also by a disabled host) when the public page is built, with their incidents. Default false."`
	Monitors    []statusPageMonitorInputBody `json:"monitors" minItems:"1" maxItems:"50" doc:"Monitors shown, in display order (at most 50, remote entries included). Visitors only see the label, the state and the uptime, never targets, instances or errors. A remote entry (instance or instance_name) lists a monitor of another instance of the fleet; the fleet controller feeds its public data, and outside a fleet it is refused (422 invalid_input)."`
}

type publicMonitorBody struct {
	Label    string          `json:"label"`
	State    string          `json:"state" enum:"up,down,unknown,paused"`
	Uptime   *float64        `json:"uptime" nullable:"true" doc:"Percent over history_days; null without checks"`
	Days     []publicDayBody `json:"days" doc:"One per day of the instance time zone, oldest first"`
	DataFrom *time.Time      `json:"data_from,omitempty" doc:"A monitor of another instance whose data is older than 180 s: when it was fetched"`
}

type publicDayBody struct {
	Date   string   `json:"date" example:"2026-12-17"`
	Uptime *float64 `json:"uptime" nullable:"true" doc:"null without checks"`
}

type publicIncidentBody struct {
	Label     string     `json:"label"`
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at" nullable:"true" doc:"null while ongoing"`
}

type publicPageBody struct {
	Title       string               `json:"title"`
	Description string               `json:"description"`
	Overall     string               `json:"overall" enum:"operational,degraded,down"`
	UpdatedAt   time.Time            `json:"updated_at"`
	HistoryDays int                  `json:"history_days"`
	Monitors    []publicMonitorBody  `json:"monitors"`
	Incidents   []publicIncidentBody `json:"incidents" doc:"Last 14 days, newest first"`
}

// ---- inputs and outputs ----

type listStatusPagesOutput struct {
	Body struct {
		StatusPages []statusPageBody `json:"status_pages"`
	}
}

type getStatusPageOutput struct {
	Body struct {
		StatusPage statusPageBody `json:"status_page"`
		Public     publicPageBody `json:"public" doc:"What visitors of the page see now"`
	}
}

type createStatusPageInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the page without saving it"`
	Body   statusPageInputBody
}

type updateStatusPageInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate the page without saving it"`
	Body   statusPageInputBody
}

type statusPageChangeOutput struct {
	Status int
	Body   struct {
		StatusPage statusPageBody `json:"status_page"`
		DryRun     bool           `json:"dry_run"`
	}
}

// ---- conversions ----

func statusPageResponse(p uptime.StatusPage) statusPageBody {
	b := statusPageBody{ID: p.ID, Name: p.Name, HostID: p.HostID, Title: p.Title, Description: p.Description,
		HistoryDays: p.HistoryDays, HidePaused: p.HidePaused, Monitors: make([]statusPageMonitorBody, 0, len(p.Monitors)),
		CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt}
	for _, m := range p.Monitors {
		mb := statusPageMonitorBody{MonitorID: m.MonitorID, Label: m.Label, Instance: m.Instance, InstanceName: m.InstanceName,
			MonitorName: m.MonitorName, Error: m.Error}
		if !m.FetchedAt.IsZero() {
			mb.FetchedAt = &m.FetchedAt
		}
		b.Monitors = append(b.Monitors, mb)
	}
	return b
}

func statusPageModel(b statusPageInputBody) uptime.StatusPage {
	p := uptime.StatusPage{Name: b.Name, HostID: b.HostID, Title: b.Title, Description: b.Description, HistoryDays: b.HistoryDays,
		HidePaused: b.HidePaused, Monitors: make([]uptime.StatusPageMonitor, 0, len(b.Monitors))}
	for _, m := range b.Monitors {
		p.Monitors = append(p.Monitors, uptime.StatusPageMonitor{MonitorID: m.MonitorID, Label: m.Label, Instance: m.Instance,
			InstanceName: m.InstanceName, MonitorName: m.MonitorName})
	}
	return p
}

// localControllerEntries turns remote entries with instance controller into entries of this instance when this
// instance is the fleet controller (a status page on the controller lists its own monitors directly).
func localControllerEntries(ctx context.Context, d Deps, p *uptime.StatusPage) error {
	if d.Fleet == nil || !slices.ContainsFunc(p.Monitors, func(m uptime.StatusPageMonitor) bool { return m.Instance == "controller" }) {
		return nil
	}
	role, err := d.Fleet.Role(ctx)
	if err != nil {
		return fleetError(ctx, d, err)
	}
	if role != fleet.RoleController {
		return nil
	}
	for i, m := range p.Monitors {
		if m.Instance == "controller" {
			p.Monitors[i].Instance, p.Monitors[i].InstanceName, p.Monitors[i].MonitorName = "", "", ""
		}
	}
	return nil
}

func publicPageResponse(p uptime.PublicPage) publicPageBody {
	b := publicPageBody{Title: p.Title, Description: p.Description, Overall: p.Overall, UpdatedAt: p.UpdatedAt,
		HistoryDays: p.HistoryDays, Monitors: make([]publicMonitorBody, 0, len(p.Monitors)),
		Incidents: make([]publicIncidentBody, 0, len(p.Incidents))}
	for _, m := range p.Monitors {
		mb := publicMonitorBody{Label: m.Label, State: m.State, Uptime: m.Uptime, Days: make([]publicDayBody, 0, len(m.Days)), DataFrom: m.DataFrom}
		for _, d := range m.Days {
			mb.Days = append(mb.Days, publicDayBody{Date: d.Date, Uptime: d.Uptime})
		}
		b.Monitors = append(b.Monitors, mb)
	}
	for _, i := range p.Incidents {
		b.Incidents = append(b.Incidents, publicIncidentBody{Label: i.Label, StartedAt: i.StartedAt, EndedAt: i.EndedAt})
	}
	return b
}

func registerStatusPages(h huma.API, d Deps) {
	const tag = "uptime"
	read, write, del := authz.ScopeUptimeRead, authz.ScopeUptimeWrite, authz.ScopeUptimeDelete

	changeOut := func(status int, p uptime.StatusPage, dryRun bool) *statusPageChangeOutput {
		out := &statusPageChangeOutput{Status: status}
		out.Body.StatusPage, out.Body.DryRun = statusPageResponse(p), dryRun
		return out
	}

	Register(h, huma.Operation{
		OperationID: "list-status-pages", Method: http.MethodGet, Path: "/api/v1/status-pages",
		Summary: "List status pages", Tags: []string{tag},
		Description: "Public status pages. Each is served by a host of kind status; a page without host is a draft.",
	}, OpMeta{Scope: read}, func(ctx context.Context, _ *struct{}) (*listStatusPagesOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		list, err := d.Uptime.ListStatusPages(ctx)
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		out := &listStatusPagesOutput{}
		out.Body.StatusPages = make([]statusPageBody, 0, len(list))
		for _, p := range list {
			out.Body.StatusPages = append(out.Body.StatusPages, statusPageResponse(p))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-status-page", Method: http.MethodGet, Path: "/api/v1/status-pages/{id}",
		Summary: "Get a status page", Tags: []string{tag},
		Description: "The page and public, what its visitors see now (also for a draft).",
	}, OpMeta{Scope: read}, func(ctx context.Context, in *objectIDInput) (*getStatusPageOutput, error) {
		if err := requireGlobal(ctx, read); err != nil {
			return nil, err
		}
		p, err := d.Uptime.GetStatusPage(ctx, in.ID)
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		pub, err := d.Uptime.PublicView(ctx, in.ID)
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		out := &getStatusPageOutput{}
		out.Body.StatusPage, out.Body.Public = statusPageResponse(p), publicPageResponse(pub)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-status-page", Method: http.MethodPost, Path: "/api/v1/status-pages",
		Summary:       "Create a status page",
		Description:   "Answers 201, or 200 with dry_run=true (nothing is saved). host_id must be a host of kind status without a page (else 422 invalid_input or 409 conflict); create that host first with create-host.",
		Tags:          []string{tag},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: write}, func(ctx context.Context, in *createStatusPageInput) (*statusPageChangeOutput, error) {
		if err := requireGlobal(ctx, write); err != nil {
			return nil, err
		}
		page := statusPageModel(in.Body)
		if err := localControllerEntries(ctx, d, &page); err != nil {
			return nil, err
		}
		p, err := d.Uptime.CreateStatusPage(ctx, actorOf(ctx, in.ip), page, in.DryRun)
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		status := http.StatusCreated
		if in.DryRun {
			status = http.StatusOK
		}
		return changeOut(status, p, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "update-status-page", Method: http.MethodPut, Path: "/api/v1/status-pages/{id}",
		Summary: "Update a status page", Tags: []string{tag},
		Description: "Replaces the page. Visitors see the change within a minute.",
	}, OpMeta{Scope: write}, func(ctx context.Context, in *updateStatusPageInput) (*statusPageChangeOutput, error) {
		if err := requireGlobal(ctx, write); err != nil {
			return nil, err
		}
		page := statusPageModel(in.Body)
		if err := localControllerEntries(ctx, d, &page); err != nil {
			return nil, err
		}
		p, err := d.Uptime.UpdateStatusPage(ctx, actorOf(ctx, in.ip), in.ID, page, in.DryRun)
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		return changeOut(http.StatusOK, p, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-status-page", Method: http.MethodDelete, Path: "/api/v1/status-pages/{id}",
		Summary: "Delete a status page", Tags: []string{tag},
		Description: "The status host stays and answers 404 until it gets another page.",
	}, OpMeta{Scope: del}, func(ctx context.Context, in *uptimeMutateInput) (*statusPageChangeOutput, error) {
		if err := requireGlobal(ctx, del); err != nil {
			return nil, err
		}
		p, err := d.Uptime.DeleteStatusPage(ctx, actorOf(ctx, in.ip), in.ID, in.DryRun)
		if err != nil {
			return nil, uptimeError(ctx, d.Log, err)
		}
		return changeOut(http.StatusOK, p, in.DryRun), nil
	})
}
