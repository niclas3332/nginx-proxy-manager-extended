package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/segments"
)

// SegmentAlertBody is the alert of a saved filter.
type SegmentAlertBody struct {
	Enabled       bool    `json:"enabled" doc:"Evaluate the alert every 5 minutes and raise analytics.segment_alert"`
	Metric        string  `json:"metric" example:"share_403" doc:"requests, share_2xx, share_4xx, share_403, share_404 or share_5xx (a share is the percent of the requests)"`
	Op            string  `json:"op" example:"above" doc:"above or below"`
	Threshold     float64 `json:"threshold" example:"20" doc:"Requests (0 or more) or percent (0 to 100)"`
	WindowMinutes int     `json:"window_minutes,omitempty" example:"60" doc:"The window the alert reads: the last 15 to 1440 minutes (default 60)"`
	MinRequests   int     `json:"min_requests,omitempty" example:"20" doc:"Shares only: a window with fewer requests is not evaluated (1 to 1000000, default 20)"`
}

// SegmentBody is the input of create-analytics-segment and update-analytics-segment.
type SegmentBody struct {
	Name    string            `json:"name" maxLength:"100" example:"Retro plugin" doc:"1 to 100 characters, unique (case-insensitive)"`
	Filters []string          `json:"filters,omitempty" maxItems:"20" example:"[\"domain:is:example.com\",\"browser:is:Java\"]" doc:"Filter conditions in the form of the filter parameter of the analytics queries (field:op:values), at most 20"`
	Host    string            `json:"host,omitempty" maxLength:"512" doc:"Only this host: a host ID, or _ for the default server. A fleet saved filter names a host of one instance as <instance ID>:<host ID> (local:<host ID> for the controller), or _ for the default servers of all instances."`
	Bots    string            `json:"bots,omitempty" doc:"include (default), exclude or only"`
	Traffic string            `json:"traffic,omitempty" doc:"Traffic classes as for the traffic parameter: empty (the analytics settings decide), all, remote or local"`
	Range   string            `json:"range,omitempty" doc:"Default range: 24h, 7d (default), 30d or 90d"`
	Pinned  bool              `json:"pinned,omitempty" doc:"Show a card on the dashboard"`
	Compare bool              `json:"compare,omitempty" doc:"The card compares with the previous range of the same length"`
	Fleet   bool              `json:"fleet,omitempty" doc:"Fleet controller only (else 409 fleet_wrong_role): the saved filter runs on every instance under All and its alert sums the instances"`
	Alert   *SegmentAlertBody `json:"alert,omitempty" doc:"Optional alert (event analytics.segment_alert)"`
}

// segmentOutBody is a stored saved filter: the fields of SegmentBody (every one present) plus its ID and times.
type segmentOutBody struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Filters   []string          `json:"filters"`
	Host      string            `json:"host"`
	Bots      string            `json:"bots"`
	Traffic   string            `json:"traffic"`
	Range     string            `json:"range"`
	Pinned    bool              `json:"pinned"`
	Compare   bool              `json:"compare"`
	Fleet     bool              `json:"fleet" doc:"A fleet saved filter (kept on the fleet controller, runs on every instance under All)"`
	Alert     *SegmentAlertBody `json:"alert,omitempty" doc:"Absent without an alert"`
	CreatedAt int64             `json:"created_at" doc:"Unix ms"`
	UpdatedAt int64             `json:"updated_at" doc:"Unix ms"`
	UpdatedBy string            `json:"updated_by" doc:"Who saved it last"`
}

func segmentBody(s segments.Segment) segmentOutBody {
	out := segmentOutBody{ID: s.ID, CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt, UpdatedBy: s.UpdatedBy,
		Name: s.Name, Filters: s.Filters, Host: s.Host, Bots: s.Bots, Traffic: s.Traffic, Range: s.Range,
		Pinned: s.Pinned, Compare: s.Compare, Fleet: s.Fleet}
	if out.Filters == nil {
		out.Filters = []string{}
	}
	if a := s.Alert; a != nil {
		out.Alert = &SegmentAlertBody{Enabled: a.Enabled, Metric: a.Metric, Op: a.Op, Threshold: a.Threshold, WindowMinutes: a.WindowMinutes,
			MinRequests: a.MinRequests}
	}
	return out
}

func segmentFromBody(b SegmentBody) segments.Segment {
	s := segments.Segment{Name: b.Name, Filters: b.Filters, Host: b.Host, Bots: b.Bots, Traffic: b.Traffic, Range: b.Range,
		Pinned: b.Pinned, Compare: b.Compare, Fleet: b.Fleet}
	if a := b.Alert; a != nil {
		s.Alert = &segments.SegmentAlert{Enabled: a.Enabled, Metric: a.Metric, Op: a.Op, Threshold: a.Threshold, WindowMinutes: a.WindowMinutes,
			MinRequests: a.MinRequests}
	}
	return s
}

type listSegmentsOutput struct {
	Body struct {
		Segments []segmentOutBody `json:"segments" doc:"Oldest first; local and (on a fleet controller) fleet saved filters"`
	}
}

type createSegmentInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the saved filter without saving it"`
	Body   SegmentBody
}

type updateSegmentInput struct {
	clientInfo
	ID     string `path:"id"`
	DryRun bool   `query:"dry_run" doc:"Validate the saved filter without saving it"`
	Body   SegmentBody
}

type segmentOutput struct {
	Body struct {
		Segment segmentOutBody `json:"segment"`
		DryRun  bool           `json:"dry_run"`
	}
}

func segmentOut(s segments.Segment, dryRun bool) *segmentOutput {
	out := &segmentOutput{}
	out.Body.Segment, out.Body.DryRun = segmentBody(s), dryRun
	return out
}

func segmentsError(ctx context.Context, d Deps, err error) error {
	var verr *hosts.ValidationError
	switch {
	case errors.As(err, &verr):
		return invalidAnalyticsInput(verr.Field, verr.Reason)
	case errors.Is(err, segments.ErrNotFound):
		return Err(http.StatusNotFound, "segment_not_found", "No saved filter has this ID.", "List the saved filters to get their IDs.")
	case errors.Is(err, segments.ErrExists):
		return Err(http.StatusConflict, "segment_exists", "A saved filter with this name exists.", "Choose another name or update the existing saved filter.")
	case errors.Is(err, segments.ErrWrongRole):
		return Err(http.StatusConflict, "fleet_wrong_role", "A fleet saved filter is kept on the fleet controller.",
			"Save it without fleet, or save it on the fleet controller.")
	}
	d.Log.ErrorContext(ctx, "saved filter request failed", "error", err)
	return internalError()
}

func registerSegments(h huma.API, d Deps) {
	const who = " Saved filters are shared by all admins of the instance."
	unavailable := func() error {
		return Err(http.StatusServiceUnavailable, "segments_unavailable", "Saved filters are not available.", "Try again later.")
	}
	Register(h, huma.Operation{
		OperationID: "list-analytics-segments", Method: http.MethodGet, Path: "/api/v1/analytics/segments",
		Summary: "List the saved analytics filters", Tags: []string{"analytics"},
		Description: "Every saved filter (segment): its conditions, host, bots, traffic, default range, dashboard pin, comparison and alert. " +
			"Needs analytics:read on all resources. On a fleet controller the list also holds the fleet saved filters (fleet: true), which the UI applies " +
			"to every instance under All through the live operations." + who,
	}, OpMeta{Scope: authz.ScopeAnalyticsRead}, func(ctx context.Context, _ *struct{}) (*listSegmentsOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeAnalyticsRead); err != nil {
			return nil, err
		}
		if d.Segments == nil {
			return nil, unavailable()
		}
		list, err := d.Segments.List(ctx)
		if err != nil {
			return nil, segmentsError(ctx, d, err)
		}
		out := &listSegmentsOutput{}
		out.Body.Segments = make([]segmentOutBody, len(list))
		for i, s := range list {
			out.Body.Segments[i] = segmentBody(s)
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-analytics-segment", Method: http.MethodPost, Path: "/api/v1/analytics/segments",
		Summary: "Save an analytics filter", Tags: []string{"analytics"}, DefaultStatus: http.StatusCreated,
		Description: "At most 100 saved filters (422 invalid_input). A name another saved filter has is 409 segment_exists; a bad condition is 422 " +
			"invalid_input naming filters[i]; fleet: true outside a fleet controller is 409 fleet_wrong_role. Needs settings:write on all resources. " +
			"Recorded in the audit log as analytics_segment.created." + who,
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *createSegmentInput) (*segmentOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		if d.Segments == nil {
			return nil, unavailable()
		}
		p, _ := authz.FromContext(ctx)
		s, err := d.Segments.Create(ctx, p, in.ip, segmentFromBody(in.Body), in.DryRun)
		if err != nil {
			return nil, segmentsError(ctx, d, err)
		}
		return segmentOut(s, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "update-analytics-segment", Method: http.MethodPut, Path: "/api/v1/analytics/segments/{id}",
		Summary: "Change a saved analytics filter", Tags: []string{"analytics"},
		Description: "Replaces the saved filter (404 segment_not_found). Same checks as create-analytics-segment. Needs settings:write on all resources. " +
			"Recorded in the audit log as analytics_segment.updated." + who,
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateSegmentInput) (*segmentOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		if d.Segments == nil {
			return nil, unavailable()
		}
		p, _ := authz.FromContext(ctx)
		s, err := d.Segments.Update(ctx, p, in.ip, in.ID, segmentFromBody(in.Body), in.DryRun)
		if err != nil {
			return nil, segmentsError(ctx, d, err)
		}
		return segmentOut(s, in.DryRun), nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-analytics-segment", Method: http.MethodDelete, Path: "/api/v1/analytics/segments/{id}",
		Summary: "Delete a saved analytics filter", Tags: []string{"analytics"},
		Description: "Deletes the saved filter (404 segment_not_found) and resolves its open alert. Needs settings:write on all resources. " +
			"Recorded in the audit log as analytics_segment.deleted.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *mutateObjectIDInput) (*segmentOutput, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		if d.Segments == nil {
			return nil, unavailable()
		}
		p, _ := authz.FromContext(ctx)
		s, err := d.Segments.Delete(ctx, p, in.ip, in.ID, in.DryRun)
		if err != nil {
			return nil, segmentsError(ctx, d, err)
		}
		return segmentOut(s, in.DryRun), nil
	})
}
