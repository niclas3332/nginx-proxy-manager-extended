package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/histimport"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// accesslogOpenDeadline replaces the server's 60 s write timeout of open-accesslog-import: reading the collector's
// hosts may take up to 120 s.
const accesslogOpenDeadline = 150 * time.Second

type accesslogHostBody struct {
	Host            string `json:"host" doc:"http_host of the collector's documents"`
	ServerName      string `json:"server_name"`
	Requests        int64  `json:"requests"`
	FirstSeen       string `json:"first_seen" doc:"Timestamp text of the collector"`
	LastSeen        string `json:"last_seen" doc:"Timestamp text of the collector"`
	SuggestedHostID string `json:"suggested_host_id" doc:"npme host with this domain (exact match, else wildcard); empty when none matches"`
}

type accesslogSessionBody struct {
	ID          string              `json:"id"`
	Source      string              `json:"source" example:"http://collector.example.test:3200" doc:"scheme://host:port of the collector"`
	Hosts       []accesslogHostBody `json:"hosts"`
	NativeStart time.Time           `json:"native_start" doc:"Start of the first UTC day with npme analytics data: requests from then on are counted by npme and are not imported"`
	From        time.Time           `json:"from" doc:"Start of the UTC day of the earliest request (not before days another collector address imported)"`
	To          time.Time           `json:"to" doc:"Same as native_start"`
	DoneUntil   string              `json:"done_until" doc:"End of the last imported day of this collector (RFC 3339); empty when none. Earlier days are not imported again"`
	Notes       []string            `json:"notes" doc:"Limits of the range, for example days imported from another collector address"`
	ExpiresAt   time.Time           `json:"expires_at"`
}

type accesslogJobBody struct {
	State           string     `json:"state" enum:"running,done,failed,cancelled"`
	WindowsDone     int        `json:"windows_done"`
	WindowsTotal    int        `json:"windows_total" doc:"One-hour windows of the collector: 50 per UTC day"`
	Queued          int64      `json:"queued" doc:"Rows handed to the analytics writer; a failed write drops rows (npme_ingest_dropped_total)"`
	Skipped         int64      `json:"skipped" doc:"Documents not stored: privacy level off, dropped bots or unreadable documents"`
	Unmapped        int64      `json:"unmapped" doc:"Documents of collector hosts without an npme host"`
	AlreadyImported int64      `json:"already_imported" doc:"Windows of days that were imported before"`
	DaysClosed      int        `json:"days_closed" doc:"UTC days whose visitors and top lists were computed"`
	Error           string     `json:"error" doc:"Why the job failed; empty otherwise"`
	StartedAt       time.Time  `json:"started_at"`
	FinishedAt      *time.Time `json:"finished_at,omitempty"`
}

type accesslogSessionOutput struct {
	Body struct {
		Session accesslogSessionBody `json:"session"`
	}
}

type getAccesslogImportOutput struct {
	Body struct {
		Session orNull[accesslogSessionBody] `json:"session" doc:"The current session; null when there is none"`
		Job     orNull[accesslogJobBody]     `json:"job" doc:"The running or last job; null before the first"`
	}
}

type openAccesslogImportInput struct {
	w    http.ResponseWriter
	Body struct {
		URL string `json:"url" minLength:"1" maxLength:"2048" example:"http://collector.example.test:3200" doc:"Address of the accesslog-collector API"`
	}
}

// Resolve keeps the ResponseWriter for the write deadline.
func (in *openAccesslogImportInput) Resolve(ctx huma.Context) []error {
	_, in.w = humago.Unwrap(ctx)
	return nil
}

type accesslogMappingBody struct {
	SourceHost string `json:"source_host" maxLength:"1024" doc:"host of a collector host (its server_name when host is empty)"`
	HostID     string `json:"host_id" maxLength:"64" doc:"npme host (not a stream); empty = not imported"`
}

type runAccesslogImportInput struct {
	clientInfo
	Body struct {
		SessionID string                 `json:"session_id"`
		Mappings  []accesslogMappingBody `json:"mappings" maxItems:"10000"`
		From      time.Time              `json:"from,omitempty" doc:"Cut to the start of its UTC day; default: the session's from"`
		To        time.Time              `json:"to,omitempty" doc:"End of the range, exclusive: a time inside a day counts to the end of that day, a midnight is the end itself; the same day as from imports that one day. Capped at native_start; default: native_start"`
	}
}

type accesslogJobOutput struct {
	Body struct {
		Job accesslogJobBody `json:"job"`
	}
}

func accesslogSessionResponse(s histimport.Session) accesslogSessionBody {
	b := accesslogSessionBody{ID: s.ID, Source: s.Source, Hosts: make([]accesslogHostBody, 0, len(s.Hosts)), NativeStart: s.NativeStart,
		From: s.From, To: s.To, DoneUntil: s.DoneUntil, Notes: append([]string{}, s.Notes...), ExpiresAt: s.ExpiresAt}
	for _, h := range s.Hosts {
		b.Hosts = append(b.Hosts, accesslogHostBody{Host: h.Host, ServerName: h.ServerName, Requests: h.Requests,
			FirstSeen: h.FirstSeen, LastSeen: h.LastSeen, SuggestedHostID: h.SuggestedHostID})
	}
	return b
}

func accesslogJobResponse(j histimport.Job) accesslogJobBody {
	b := accesslogJobBody{State: j.State, WindowsDone: j.WindowsDone, WindowsTotal: j.WindowsTotal, Queued: j.Queued, Skipped: j.Skipped,
		Unmapped: j.Unmapped, AlreadyImported: j.AlreadyImported, DaysClosed: j.DaysClosed, Error: j.Error, StartedAt: j.StartedAt}
	if !j.FinishedAt.IsZero() {
		b.FinishedAt = &j.FinishedAt
	}
	return b
}

// accesslogError maps an error of the history import to an API problem. Unknown errors are logged and become a 500.
func accesslogError(log *slog.Logger, err error) error {
	var verr *hosts.ValidationError
	switch {
	case errors.Is(err, histimport.ErrUnreachable):
		return Err(http.StatusUnprocessableEntity, "accesslog_unreachable", err.Error(),
			"Check the URL of the accesslog-collector API (for example http://collector.example.test:3200).")
	case errors.Is(err, histimport.ErrRunning):
		return Err(http.StatusConflict, "accesslog_import_running", "An access log import is running.",
			"Wait for it to finish, or cancel it with DELETE /api/v1/import/accesslog.")
	case errors.Is(err, histimport.ErrNoSession):
		return Err(http.StatusNotFound, "import_session_missing", "There is no access log import session with this ID.",
			"Open the accesslog-collector first; a session ends after one hour.")
	case errors.Is(err, histimport.ErrStopped):
		return Err(http.StatusServiceUnavailable, "analytics_unavailable", "The server is stopping.", "Try again after npme started.")
	case errors.As(err, &verr):
		return Err(http.StatusUnprocessableEntity, "invalid_input", err.Error(), "Fix the field named in the detail and send the request again.")
	}
	log.Error("accesslog import", "error", err)
	return internalError()
}

func registerHistoryImport(h huma.API, d Deps) {
	const tag = "import"
	const scopeNote = " Needs settings:write on all resources."
	// check returns the service, or the problem when the caller lacks settings:write or analytics storage is off.
	check := func(ctx context.Context) (*histimport.Service, error) {
		if err := requireGlobal(ctx, authz.ScopeSettingsWrite); err != nil {
			return nil, err
		}
		if d.History == nil {
			return nil, analyticsUnavailable()
		}
		return d.History, nil
	}

	Register(h, huma.Operation{
		OperationID: "get-accesslog-import", Method: http.MethodGet, Path: "/api/v1/import/accesslog",
		Summary:     "Get the access log history import",
		Description: "Returns the current session and the running or last job (each null when there is none)." + scopeNote,
		Tags:        []string{tag},
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, _ *struct{}) (*getAccesslogImportOutput, error) {
		svc, err := check(ctx)
		if err != nil {
			return nil, err
		}
		out := &getAccesslogImportOutput{}
		sess, job := svc.Status()
		if sess != nil {
			b := accesslogSessionResponse(*sess)
			out.Body.Session = orNull[accesslogSessionBody]{&b}
		}
		if job != nil {
			b := accesslogJobResponse(*job)
			out.Body.Job = orNull[accesslogJobBody]{&b}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "open-accesslog-import", Method: http.MethodPost, Path: "/api/v1/import/accesslog",
		Summary: "Open an accesslog-collector",
		Description: "Reads the hosts of an accesslog-collector API and replaces the session. Only requests before native_start " +
			"(the first day with npme analytics data) can be imported." + scopeNote,
		Tags:          []string{tag},
		DefaultStatus: http.StatusCreated,
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *openAccesslogImportInput) (*accesslogSessionOutput, error) {
		svc, err := check(ctx)
		if err != nil {
			return nil, err
		}
		extendWriteDeadline(d.Log, in.w, accesslogOpenDeadline)
		sess, err := svc.Open(ctx, in.Body.URL)
		if err != nil {
			return nil, accesslogError(d.Log, err)
		}
		out := &accesslogSessionOutput{}
		out.Body.Session = accesslogSessionResponse(sess)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "run-accesslog-import", Method: http.MethodPost, Path: "/api/v1/import/accesslog/run",
		Summary: "Import access log history",
		Description: "Starts a job in the background that imports the mapped collector hosts day by day (poll get-accesslog-import). " +
			"Rows pass the target host's privacy level. Days imported before are skipped; a cancelled or interrupted job resumes " +
			"with its unfinished day." + scopeNote,
		Tags:          []string{tag},
		DefaultStatus: http.StatusAccepted,
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *runAccesslogImportInput) (*accesslogJobOutput, error) {
		svc, err := check(ctx)
		if err != nil {
			return nil, err
		}
		mappings := make(map[string]string, len(in.Body.Mappings))
		for _, m := range in.Body.Mappings {
			mappings[m.SourceHost] = m.HostID
		}
		p, _ := authz.FromContext(ctx)
		job, err := svc.Start(ctx, histimport.Actor{Principal: p, IP: in.ip},
			histimport.RunInput{SessionID: in.Body.SessionID, Mappings: mappings, From: in.Body.From, To: in.Body.To})
		if err != nil {
			return nil, accesslogError(d.Log, err)
		}
		out := &accesslogJobOutput{}
		out.Body.Job = accesslogJobResponse(job)
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-accesslog-import", Method: http.MethodDelete, Path: "/api/v1/import/accesslog",
		Summary:       "Cancel the access log import",
		Description:   "Cancels the running job (its unfinished day is removed; a later job imports it again) and drops the session." + scopeNote,
		Tags:          []string{tag},
		DefaultStatus: http.StatusNoContent,
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, _ *struct{}) (*struct{}, error) {
		svc, err := check(ctx)
		if err != nil {
			return nil, err
		}
		svc.Cancel()
		return nil, nil
	})
}
