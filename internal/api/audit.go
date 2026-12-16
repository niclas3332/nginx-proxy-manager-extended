package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

type auditInput struct {
	Limit      int    `query:"limit" default:"50" minimum:"1" maximum:"500" doc:"Maximum number of entries"`
	Before     string `query:"before" example:"2026-12-15T10:00:00Z" doc:"Only entries older than this RFC 3339 timestamp. To page, use cursor instead: entries in the same millisecond are never skipped."`
	Cursor     string `query:"cursor" maxLength:"100" doc:"next_cursor of the previous page"`
	Action     string `query:"action" maxLength:"100" example:"host." doc:"Only entries whose action starts with this text"`
	TargetKind string `query:"target_kind" maxLength:"100" example:"host" doc:"Only entries for this target kind"`
	TargetID   string `query:"target_id" maxLength:"100" doc:"Only entries for this target ID"`
}

type auditEntryBody struct {
	ID         string         `json:"id"`
	Time       time.Time      `json:"time"`
	ActorKind  string         `json:"actor_kind"`
	ActorID    string         `json:"actor_id"`
	ActorLabel string         `json:"actor_label"`
	IP         string         `json:"ip"`
	Action     string         `json:"action" example:"token.created"`
	TargetKind string         `json:"target_kind"`
	TargetID   string         `json:"target_id"`
	Details    map[string]any `json:"details"`
}

type auditOutput struct {
	Body struct {
		Entries    []auditEntryBody `json:"entries" doc:"Newest first"`
		NextCursor string           `json:"next_cursor" doc:"Pass as cursor to get the next page; empty when this page has fewer entries than limit"`
	}
}

func registerAudit(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "list-audit",
		Method:      http.MethodGet,
		Path:        "/api/v1/audit",
		Summary:     "List audit log entries, newest first",
		Tags:        []string{"audit"},
	}, OpMeta{Scope: authz.ScopeAuditRead}, func(ctx context.Context, in *auditInput) (*auditOutput, error) {
		var before *time.Time
		if in.Before != "" {
			t, err := time.Parse(time.RFC3339, in.Before)
			if err != nil {
				return nil, Err(http.StatusUnprocessableEntity, "invalid_before",
					"\"before\" is not an RFC 3339 timestamp.", "Use a timestamp like 2026-12-15T10:00:00Z.")
			}
			before = &t
		}
		var after *audit.Cursor
		if in.Cursor != "" {
			c, err := audit.ParseCursor(in.Cursor)
			if err != nil {
				return nil, invalidAnalyticsInput("cursor", "must be next_cursor of the previous page")
			}
			after = &c
		}
		if err := checkText("action", in.Action, "target_kind", in.TargetKind, "target_id", in.TargetID); err != nil {
			return nil, err
		}
		entries, err := d.Audit.Find(ctx, audit.ListOptions{
			Limit: in.Limit, Before: before, After: after, ActionPrefix: in.Action, TargetKind: in.TargetKind, TargetID: in.TargetID,
		})
		if err != nil {
			d.Log.Error("list audit", "error", err)
			return nil, internalError()
		}
		p, _ := authz.FromContext(ctx)
		hide := !p.Can(authz.ScopeHostsSnippets, authz.KindHost, "*")
		out := &auditOutput{}
		out.Body.Entries = make([]auditEntryBody, 0, len(entries))
		for _, e := range entries {
			details := e.Details
			if details == nil {
				details = map[string]any{}
			}
			if hide {
				hideSnippets(details)
			}
			out.Body.Entries = append(out.Body.Entries, auditEntryBody{
				ID: e.ID, Time: e.Time, ActorKind: e.ActorKind, ActorID: e.ActorID, ActorLabel: e.ActorLabel,
				IP: e.IP, Action: e.Action, TargetKind: e.TargetKind, TargetID: e.TargetID, Details: details,
			})
		}
		if len(entries) > 0 && len(entries) >= in.Limit {
			out.Body.NextCursor = audit.CursorOf(entries[len(entries)-1]).String()
		}
		return out, nil
	})
}

// hideSnippets replaces every non-empty value of a key named "snippet" (any case, any depth) with "(hidden)".
func hideSnippets(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if str, ok := val.(string); ok && strings.EqualFold(k, "snippet") {
				if str != "" {
					x[k] = "(hidden)"
				}
				continue
			}
			hideSnippets(val)
		}
	case []any:
		for _, val := range x {
			hideSnippets(val)
		}
	}
}
