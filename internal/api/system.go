package api

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sysstats"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/version"
)

// systemHistoryTimeout bounds the history query on the analytics reader.
const systemHistoryTimeout = 15 * time.Second

// systemRanges are the history ranges: the window and the step of one point.
var systemRanges = map[string]struct{ window, step time.Duration }{
	"1h":  {time.Hour, time.Minute},
	"24h": {24 * time.Hour, 5 * time.Minute},
	"7d":  {7 * 24 * time.Hour, time.Hour},
}

type systemStatusOutput struct {
	Body struct {
		Version              string          `json:"version" doc:"Server version"`
		StartedAt            time.Time       `json:"started_at" doc:"Start time of this npme process"`
		UptimeSeconds        int64           `json:"uptime_seconds" doc:"Seconds since StartedAt"`
		Current              sysstats.Sample `json:"current" doc:"The last sample (every 10 s); dropped = the drops of the last minute"`
		Sizes                sysstats.Sizes  `json:"sizes" doc:"Sizes of the data folders, measured every 15 minutes"`
		HistoryAvailable     bool            `json:"history_available" doc:"Minute samples are stored (needs analytics storage)"`
		NginxStatusAvailable bool            `json:"nginx_status_available" doc:"nginx has the stub_status module, so the nginx values are real"`
	}
}

type systemHistoryInput struct {
	Range string `query:"range" enum:"1h,24h,7d" default:"1h" doc:"Window: 1h = 1 minute steps, 24h = 5 minute steps, 7d = 1 hour steps"`
}

type systemHistoryOutput struct {
	Body struct {
		Range       string            `json:"range" doc:"The window"`
		StepSeconds int               `json:"step_seconds" doc:"Seconds between two samples"`
		Samples     []sysstats.Sample `json:"samples" doc:"Averaged samples, oldest first; steps without data are left out. dropped = the total of the step"`
	}
}

// allMetrics checks metrics:read on all resources and that the sampler runs.
func allMetrics(ctx context.Context, d Deps) error {
	p, _ := authz.FromContext(ctx)
	if !p.Can(authz.ScopeMetricsRead, authz.KindAll, "*") {
		return missingScope(authz.ScopeMetricsRead)
	}
	if d.System == nil {
		return Err(http.StatusServiceUnavailable, "system_unavailable", "System statistics are not available.",
			"The resource sampler is not running. Check the server logs.")
	}
	return nil
}

type versionOutput struct {
	Body struct {
		Version string `json:"version" example:"1.0.0" doc:"Server version"`
		Commit  string `json:"commit" example:"abc1234" doc:"Git commit of the build"`
	}
}

type updateStatusOutput struct {
	Body struct {
		Enabled   bool      `json:"enabled" doc:"The daily update check is on"`
		ForcedOff bool      `json:"forced_off" doc:"NPME_UPDATE_CHECK=off turns the check off regardless of the setting"`
		Current   string    `json:"current" example:"0.1.0" doc:"Running version"`
		Latest    string    `json:"latest" example:"v0.2.0" doc:"Tag of the latest release; empty before the first successful check"`
		URL       string    `json:"url" doc:"Release page of the latest release"`
		Available bool      `json:"available" doc:"latest is newer than current (never for dev and main builds)"`
		CheckedAt time.Time `json:"checked_at,omitzero" doc:"Time of the last check"`
		Error     string    `json:"error" doc:"Error of the last check, or empty"`
	}
}

func registerSystem(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "get-version",
		Method:      http.MethodGet,
		Path:        "/api/v1/system/version",
		Summary:     "Get server version",
		Tags:        []string{"system"},
	}, OpMeta{Public: true}, func(ctx context.Context, _ *struct{}) (*versionOutput, error) {
		out := &versionOutput{}
		out.Body.Version = version.Version
		out.Body.Commit = version.Commit
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-update-status",
		Method:      http.MethodGet,
		Path:        "/api/v1/system/update",
		Summary:     "Get the result of the update check",
		Description: "The result of the last daily check for a new npme release on GitHub.",
		Tags:        []string{"system"},
	}, OpMeta{}, func(ctx context.Context, _ *struct{}) (*updateStatusOutput, error) {
		u, err := d.Notify.UpdateStatus(ctx)
		if err != nil {
			return nil, notifyError(ctx, d.Log, err)
		}
		out := &updateStatusOutput{}
		b := &out.Body
		b.Enabled, b.ForcedOff, b.Current, b.Latest, b.URL = u.Enabled, u.ForcedOff, u.Current, u.Latest, u.URL
		b.Available, b.CheckedAt, b.Error = u.Available, u.CheckedAt, u.Error
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-system-status",
		Method:      http.MethodGet,
		Path:        "/api/v1/system/status",
		Summary:     "Get the resource use of this instance",
		Description: "CPU and memory of the npme container (host values without a cgroup), the data disk, load, nginx connections, requests per second and workers " +
			"(-1 when nginx has no stub_status module), the fill of the internal queues, the drops of the last minute and the folder sizes. " +
			"Needs metrics:read on all resources.",
		Tags: []string{"system"},
	}, OpMeta{Scope: authz.ScopeMetricsRead}, func(ctx context.Context, _ *struct{}) (*systemStatusOutput, error) {
		if err := allMetrics(ctx, d); err != nil {
			return nil, err
		}
		out := &systemStatusOutput{}
		b := &out.Body
		b.Version = version.Version
		b.StartedAt = d.System.StartedAt()
		b.UptimeSeconds = int64(d.Now().Sub(b.StartedAt).Seconds())
		b.Current, b.Sizes = d.System.Current()
		b.HistoryAvailable = d.SystemStore != nil
		b.NginxStatusAvailable = d.System.NginxStatusAvailable()
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-system-history",
		Method:      http.MethodGet,
		Path:        "/api/v1/system/history",
		Summary:     "Get the resource history of this instance",
		Description: "Minute samples of the last 7 days, averaged per step (1h: 1 minute, 24h: 5 minutes, 7d: 1 hour). " +
			"503 analytics_unavailable when analytics storage is off. Needs metrics:read on all resources.",
		Tags: []string{"system"},
	}, OpMeta{Scope: authz.ScopeMetricsRead}, func(ctx context.Context, in *systemHistoryInput) (*systemHistoryOutput, error) {
		if err := allMetrics(ctx, d); err != nil {
			return nil, err
		}
		if d.SystemStore == nil {
			return nil, analyticsUnavailable()
		}
		r, ok := systemRanges[in.Range]
		if !ok {
			return nil, Err(http.StatusUnprocessableEntity, "invalid_input", "Unknown range.", "Use 1h, 24h or 7d.")
		}
		ctx, cancel := context.WithTimeout(ctx, systemHistoryTimeout)
		defer cancel()
		now := d.Now()
		samples, err := d.SystemStore.Range(ctx, now.Add(-r.window), now.Add(time.Minute), r.step)
		if err != nil {
			d.Log.Error("system history", "error", err)
			return nil, Err(http.StatusServiceUnavailable, "analytics_query_timeout", "The history could not be read.",
				"Try again later; if it persists, check the server logs.")
		}
		out := &systemHistoryOutput{}
		out.Body.Range, out.Body.StepSeconds, out.Body.Samples = in.Range, int(r.step.Seconds()), samples
		if out.Body.Samples == nil {
			out.Body.Samples = []sysstats.Sample{}
		}
		return out, nil
	})
}

// OpenAPIYAML returns the OpenAPI document of h as YAML.
func OpenAPIYAML(h huma.API) ([]byte, error) {
	return h.OpenAPI().YAML()
}
