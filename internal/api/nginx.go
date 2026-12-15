package api

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
)

type nginxStatusBody struct {
	Running         bool       `json:"running"`
	PID             int        `json:"pid,omitempty"`
	StartedAt       *time.Time `json:"started_at,omitempty"`
	LastReload      *time.Time `json:"last_reload,omitempty"`
	Restarts        int        `json:"restarts"`
	LastExit        string     `json:"last_exit,omitempty"`
	LastReloadError string     `json:"last_reload_error,omitempty" doc:"nginx error line of the last failed reload; empty after a successful reload"`
	Generation      string     `json:"generation" doc:"Name of the active config generation; empty if none"`
}

type nginxStatusOutput struct {
	Body nginxStatusBody
}

type nginxConfigOutput struct {
	Body struct {
		Generation string            `json:"generation"`
		Files      map[string]string `json:"files" doc:"nginx.conf, http/* and stream/* of the active generation. The generation directory is shown as <gen>. Password files are never included."`
	}
}

func nginxUnavailable() error {
	return Err(http.StatusServiceUnavailable, "nginx_unavailable", "nginx is not managed by this process.",
		"Start npme with nginx enabled.")
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func registerNginx(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "nginx-status", Method: http.MethodGet, Path: "/api/v1/nginx/status",
		Summary: "nginx process status and active config generation", Tags: []string{"nginx"},
	}, OpMeta{Scope: authz.ScopeHostsRead}, func(ctx context.Context, _ *struct{}) (*nginxStatusOutput, error) {
		if d.Nginx == nil || d.Nginx.Manager == nil {
			return nil, nginxUnavailable()
		}
		out := &nginxStatusOutput{}
		out.Body.Generation = d.Nginx.Manager.ActiveName()
		if sup := d.Nginx.Supervisor; sup != nil {
			st := sup.Status()
			out.Body.Running, out.Body.PID, out.Body.Restarts, out.Body.LastExit = st.Running, st.PID, st.Restarts, st.LastExit
			out.Body.StartedAt, out.Body.LastReload = timePtr(st.StartedAt), timePtr(st.LastReload)
			out.Body.LastReloadError = st.LastReloadError
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "nginx-config", Method: http.MethodGet, Path: "/api/v1/nginx/config",
		Summary:     "Active nginx config",
		Description: "Needs hosts:snippets: the config contains the raw snippets of all hosts.",
		Tags:        []string{"nginx"},
	}, OpMeta{Scope: authz.ScopeHostsSnippets}, func(ctx context.Context, _ *struct{}) (*nginxConfigOutput, error) {
		p, _ := authz.FromContext(ctx)
		if !p.Can(authz.ScopeHostsSnippets, authz.KindHost, "*") {
			return nil, missingScope(authz.ScopeHostsSnippets)
		}
		if d.Nginx == nil || d.Nginx.Manager == nil {
			return nil, nginxUnavailable()
		}
		name, files, err := d.Nginx.Manager.ActiveFiles()
		if err != nil {
			d.Log.Error("read active nginx generation", "error", err)
			return nil, internalError()
		}
		out := &nginxConfigOutput{}
		out.Body.Generation = name
		out.Body.Files = make(map[string]string, len(files))
		for n, b := range files {
			out.Body.Files[n] = string(b)
		}
		return out, nil
	})
}
