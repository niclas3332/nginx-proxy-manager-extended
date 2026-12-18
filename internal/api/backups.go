package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/backup"
)

// backupTransferDeadline is the read and write deadline of a backup upload and the write deadline of a download
// (the server's own timeouts are 30 s and 60 s).
const backupTransferDeadline = 60 * time.Minute

// maxBackupUpload is the largest accepted backup upload.
const maxBackupUpload = 8 << 30

func backupActor(ctx context.Context, ip string) backup.Actor {
	p, _ := authz.FromContext(ctx)
	return backup.Actor{Principal: p, IP: ip}
}

// noBackups answers when the API runs without the backup service (only the OpenAPI export does).
func noBackups() error {
	return Err(http.StatusServiceUnavailable, "internal_error", "Backups are not set up on this instance.",
		"Restart npme; if it persists, check the server logs.")
}

// backupUploadBody remembers the first read error of an upload body (an aborted upload is the client's error).
type backupUploadBody struct {
	r   io.Reader
	err error
}

func (b *backupUploadBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err != nil && err != io.EOF && b.err == nil {
		b.err = err
	}
	return n, err
}

// backupError maps an error of the backup service to an API problem. Unknown errors are logged and become a 500.
func backupError(ctx context.Context, d Deps, err error) error {
	var tooBig *http.MaxBytesError
	switch {
	case errors.Is(err, backup.ErrNotFound):
		return Err(http.StatusNotFound, "backup_not_found", "There is no backup with this name.",
			"List the backups with list-backups and use a name from the list.")
	case errors.Is(err, backup.ErrBusy):
		return Err(http.StatusConflict, "backup_busy", "Another backup or restore is running.",
			"Wait until it has finished and try again.")
	case errors.Is(err, backup.ErrStorageFull):
		return Err(http.StatusInsufficientStorage, "storage_full", "There is not enough free disk space.",
			"Free space on the volume of the backup folder or delete old backups.")
	case errors.Is(err, backup.ErrKeyMismatch):
		return Err(http.StatusUnprocessableEntity, "backup_key_mismatch", "The master key of this instance does not open the backup.",
			"Start npme with the master key of the instance that made the backup.")
	case errors.Is(err, backup.ErrVersionUnsupported):
		return Err(http.StatusUnprocessableEntity, "backup_version_unsupported", "The backup was made by a newer npme.",
			"Update npme to the version that made the backup or newer.")
	case errors.Is(err, backup.ErrInvalid):
		// fixed text: the error tail can name paths of the restore stage
		return Err(http.StatusUnprocessableEntity, "backup_invalid", "The file is not a valid npme backup.", "The file is damaged or not an npme backup.")
	case errors.Is(err, backup.ErrNotPrepared):
		return Err(http.StatusConflict, "restore_not_prepared", "This backup is not prepared for a restore, or the preparation expired.",
			"Prepare the restore (prepare-restore), wait until it is ready and confirm within an hour.")
	case errors.Is(err, backup.ErrNoAnalytics):
		return invalidAnalyticsInput("include_analytics", "this backup has no analytics data")
	case errors.Is(err, backup.ErrInvalidSettings):
		return invalidAnalyticsInput("settings", strings.TrimPrefix(err.Error(), backup.ErrInvalidSettings.Error()+": "))
	case errors.As(err, &tooBig):
		return Err(http.StatusRequestEntityTooLarge, "body_too_large", "The backup is larger than 8 GiB.",
			"Copy the file into the backup folder on the server instead.")
	}
	if ctx.Err() == nil {
		d.Log.Error("backup service", "error", err)
	}
	return internalError()
}

// ---- bodies ----

type backupSitesBody struct {
	Sites int   `json:"sites" doc:"Sites whose files are in the backup"`
	Files int   `json:"files"`
	Bytes int64 `json:"bytes" doc:"Uncompressed size of the site files"`
}

type backupBody struct {
	Name              string          `json:"name" example:"npme-20261217T033000Z-scheduled.npmebak"`
	Kind              string          `json:"kind" enum:"manual,scheduled,pre_restore,uploaded"`
	CreatedAt         time.Time       `json:"created_at"`
	SizeBytes         int64           `json:"size_bytes"`
	SHA256            string          `json:"sha256" doc:"SHA-256 of the file"`
	NPMEVersion       string          `json:"npme_version" doc:"The npme version that made the backup"`
	ConfigSchema      int64           `json:"config_schema" doc:"Version of the configuration database schema"`
	AnalyticsSchema   int64           `json:"analytics_schema" doc:"Version of the analytics schema; 0 without analytics"`
	IncludesAnalytics bool            `json:"includes_analytics"`
	Sites             backupSitesBody `json:"sites"`
	Valid             bool            `json:"valid" doc:"false when the listing file of the backup is missing or unreadable"`
}

func backupResponse(i backup.Info) backupBody {
	return backupBody{Name: i.Name, Kind: i.Kind, CreatedAt: i.CreatedAt, SizeBytes: i.SizeBytes, SHA256: i.SHA256,
		NPMEVersion: i.NPMEVersion, ConfigSchema: i.ConfigSchema, AnalyticsSchema: i.AnalyticsSchema,
		IncludesAnalytics: i.IncludesAnalytics, Sites: backupSitesBody(i.Sites), Valid: i.Valid}
}

type backupRunningBody struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type backupNameInput struct {
	clientInfo
	Name string `path:"name" pattern:"^npme-\\d{8}T\\d{6}Z-(manual|scheduled|pre_restore|uploaded)(-\\d{1,3})?\\.npmebak$" maxLength:"80" doc:"Name of the backup file" example:"npme-20261217T033000Z-scheduled.npmebak"`
}

type listBackupsOutput struct {
	Body struct {
		Backups    []backupBody              `json:"backups" doc:"Newest first"`
		Running    orNull[backupRunningBody] `json:"running" doc:"The backup that is being written; null when none"`
		Directory  string                    `json:"directory" doc:"The backup folder on the server"`
		TotalBytes int64                     `json:"total_bytes" doc:"Size of all backup files"`
		FreeBytes  int64                     `json:"free_bytes" doc:"Free space of the backup folder"`
	}
}

type getBackupOutput struct{ Body backupBody }

type createBackupInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Only check the free disk space"`
	Body   struct {
		IncludeAnalytics bool `json:"include_analytics" doc:"Include the analytics database (can be large); 503 analytics_unavailable when analytics storage is off"`
	}
}

type createBackupOutput struct {
	Status int
	Body   struct {
		Name          string `json:"name,omitempty" doc:"Name of the backup that is being written"`
		Status        string `json:"status,omitempty" enum:"running" doc:"The backup runs in the background: poll list-backups"`
		EstimateBytes int64  `json:"estimate_bytes,omitempty" doc:"Dry run: the space the backup needs"`
		FreeBytes     int64  `json:"free_bytes,omitempty" doc:"Dry run: free space of the backup folder"`
		DryRun        bool   `json:"dry_run"`
	}
}

type uploadBackupInput struct {
	clientInfo
	body io.Reader
	size int64
	w    http.ResponseWriter
}

// Resolve keeps the request body unread (huma does not read a binary body without a Body field), the
// Content-Length and the ResponseWriter for the deadlines and the size limit.
func (in *uploadBackupInput) Resolve(ctx huma.Context) []error {
	in.clientInfo.Resolve(ctx)
	in.body = ctx.BodyReader()
	var r *http.Request
	r, in.w = humago.Unwrap(ctx)
	in.size = r.ContentLength
	return nil
}

// deleteBackupInput repeats the name field: huma drops the path parameter of an embedded backupNameInput
// when the outer struct adds its own fields.
type deleteBackupInput struct {
	clientInfo
	Name   string `path:"name" pattern:"^npme-\\d{8}T\\d{6}Z-(manual|scheduled|pre_restore|uploaded)(-\\d{1,3})?\\.npmebak$" maxLength:"80" doc:"Name of the backup file" example:"npme-20261217T033000Z-scheduled.npmebak"`
	DryRun bool   `query:"dry_run" doc:"Check that the backup exists without deleting it"`
}

type deleteBackupOutput struct {
	Body struct {
		Backup backupBody `json:"backup" doc:"The deleted backup"`
		DryRun bool       `json:"dry_run"`
	}
}

type backupSettingsBody struct {
	Schedule         string `json:"schedule" example:"daily" doc:"off, daily or weekly"`
	Time             string `json:"time" example:"03:30" doc:"HH:MM in the server's time zone"`
	Weekday          int    `json:"weekday" doc:"0-6, Sunday = 0; used by the weekly schedule"`
	Keep             int    `json:"keep" doc:"1-365: scheduled backups to keep; older scheduled backups are deleted after a successful scheduled run"`
	IncludeAnalytics bool   `json:"include_analytics" doc:"Scheduled backups include the analytics database"`
}

type backupStateBody struct {
	LastSuccessAt time.Time `json:"last_success_at"`
	LastAttemptAt time.Time `json:"last_attempt_at"`
	LastName      string    `json:"last_name"`
	LastError     string    `json:"last_error" doc:"Why the last backup failed; empty after a success"`
	LastSizeBytes int64     `json:"last_size_bytes"`
}

type restoreAppBody struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path,omitempty" doc:"Where the restore moved the app's folder (with its data); empty when the app has no folder"`
}

func restoreApps(in []backup.OrphanedApp) []restoreAppBody {
	out := make([]restoreAppBody, 0, len(in))
	for _, a := range in {
		out = append(out, restoreAppBody(a))
	}
	return out
}

type backupResultBody struct {
	Status           string           `json:"status" enum:"ok,partial,failed" doc:"partial: the configuration is restored, the analytics are not"`
	Backup           string           `json:"backup"`
	PreRestore       string           `json:"pre_restore" doc:"The backup of the state before the restore"`
	Error            string           `json:"error"`
	At               time.Time        `json:"at"`
	IncludeAnalytics bool             `json:"include_analytics"`
	AppsMovedAside   []restoreAppBody `json:"apps_moved_aside" doc:"Apps the backup does not have: their folders were moved to path instead of being deleted. Delete the folder when you do not need it."`
	Warning          string           `json:"warning" doc:"nginx_config_invalid or nginx_reload_failed when nginx did not load the restored configuration at the first start after the restore, internal_error when npme could not apply it (for example a database error); nginx then runs with its last working configuration"`
	WarningDetail    string           `json:"warning_detail" doc:"nginx's output for the warning; empty without the hosts:snippets permission (it can quote snippets)"`
}

func backupResultResponse(ctx context.Context, r backup.Result) backupResultBody {
	b := backupResultBody{Status: r.Status, Backup: r.Backup, PreRestore: r.PreRestore, Error: r.Error, At: r.At,
		IncludeAnalytics: r.IncludeAnalytics, AppsMovedAside: restoreApps(r.AppsMovedAside), Warning: r.Warning}
	if p, _ := authz.FromContext(ctx); p.Can(authz.ScopeHostsSnippets, authz.KindHost, "*") {
		b.WarningDetail = r.WarningDetail
	}
	return b
}

type BackupSettingsOutputBody struct {
	Settings    backupSettingsBody       `json:"settings"`
	State       backupStateBody          `json:"state"`
	LastRestore orNull[backupResultBody] `json:"last_restore" doc:"The last restore that was applied; null when there was none"`
	NextRunAt   time.Time                `json:"next_run_at" doc:"The next scheduled backup; the zero time when the schedule is off"`
	Directory   string                   `json:"directory"`
}

type getBackupSettingsOutput struct{ Body BackupSettingsOutputBody }

type updateBackupSettingsInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Validate the settings without saving them"`
	Body   struct {
		Settings backupSettingsBody `json:"settings"`
	}
}

type updateBackupSettingsOutput struct {
	Body struct {
		BackupSettingsOutputBody
		DryRun bool `json:"dry_run" doc:"true when the settings were only validated and not saved"`
	}
}

func backupSettingsResponse(ctx context.Context, d Deps, set backup.Settings) (BackupSettingsOutputBody, error) {
	_, st, res, err := d.Backups.Settings(ctx)
	if err != nil {
		return BackupSettingsOutputBody{}, err
	}
	next, err := d.Backups.NextRun(ctx)
	if err != nil {
		return BackupSettingsOutputBody{}, err
	}
	b := BackupSettingsOutputBody{Settings: backupSettingsBody(set), State: backupStateBody(st), NextRunAt: next,
		Directory: d.Backups.Directory()}
	if !res.At.IsZero() {
		r := backupResultResponse(ctx, res)
		b.LastRestore = orNull[backupResultBody]{&r}
	}
	if set.Schedule == "off" {
		b.NextRunAt = time.Time{}
	}
	return b, nil
}

type restoreSummaryBody struct {
	Backup         string           `json:"backup"`
	CreatedAt      time.Time        `json:"created_at"`
	NPMEVersion    string           `json:"npme_version"`
	ConfigSchema   int64            `json:"config_schema"`
	CurrentSchema  int64            `json:"current_schema" doc:"The schema version of this npme; a smaller backup schema is migrated"`
	Counts         map[string]int64 `json:"counts" doc:"Rows per kind: hosts, certificates, users, api_tokens, sites, apps, notify_channels, uptime_monitors"`
	SitesBytes     int64            `json:"sites_bytes"`
	HasAnalytics   bool             `json:"has_analytics"`
	AnalyticsRows  int64            `json:"analytics_rows"`
	AppsMovedAside []restoreAppBody `json:"apps_moved_aside" doc:"Apps of this instance that the backup does not have: the restore moves their folders (with their data) to <data>/restore/orphaned-apps-<time> instead of deleting them"`
}

func restoreSummaryResponse(s backup.Summary) restoreSummaryBody {
	return restoreSummaryBody{Backup: s.Backup, CreatedAt: s.CreatedAt, NPMEVersion: s.NPMEVersion, ConfigSchema: s.ConfigSchema,
		CurrentSchema: s.CurrentSchema, Counts: s.Counts, SitesBytes: s.SitesBytes, HasAnalytics: s.HasAnalytics,
		AnalyticsRows: s.AnalyticsRows, AppsMovedAside: restoreApps(s.AppsMovedAside)}
}

type restoreStatusBody struct {
	State     string                     `json:"state" enum:"none,preparing,ready,restarting,failed"`
	Backup    string                     `json:"backup"`
	Error     string                     `json:"error"`
	Summary   orNull[restoreSummaryBody] `json:"summary" doc:"What the restore replaces; null until the preparation is ready"`
	ExpiresAt time.Time                  `json:"expires_at" doc:"A prepared restore expires after one hour"`
}

type restoreStatusOutput struct {
	Status int
	Body   restoreStatusBody
}

func restoreStatusResponse(rs backup.RestoreStatus, status int) *restoreStatusOutput {
	b := restoreStatusBody{State: rs.State, Backup: rs.Backup, Error: rs.Error, ExpiresAt: rs.ExpiresAt}
	if rs.Summary != nil {
		s := restoreSummaryResponse(*rs.Summary)
		b.Summary = orNull[restoreSummaryBody]{&s}
	}
	return &restoreStatusOutput{Status: status, Body: b}
}

type confirmRestoreInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Check that the restore can be confirmed without starting it"`
	Body   struct {
		Name             string `json:"name" pattern:"^npme-\\d{8}T\\d{6}Z-(manual|scheduled|pre_restore|uploaded)(-\\d{1,3})?\\.npmebak$" maxLength:"80" doc:"The backup that was prepared"`
		IncludeAnalytics bool   `json:"include_analytics" doc:"Also replace the analytics; needs a backup with analytics"`
	}
}

type confirmRestoreOutput struct {
	Status int
	Body   struct {
		State   string             `json:"state" enum:"ready,restarting" doc:"restarting: npme makes a backup of the current state, then restarts and applies the restore"`
		Summary restoreSummaryBody `json:"summary"`
		DryRun  bool               `json:"dry_run"`
	}
}

// ---- operations ----

func registerBackups(h huma.API, d Deps) {
	const tag = "backups"

	Register(h, huma.Operation{
		OperationID: "list-backups", Method: http.MethodGet, Path: "/api/v1/backups",
		Summary: "List backups", Tags: []string{tag},
		Description: "The backup files in the backup folder, newest first, the backup that is being written, the folder and its space. " +
			"A backup is one encrypted file with the configuration, optionally the analytics, and the static site files. " +
			"It is encrypted with the master key: restoring on another instance needs the same master key.",
	}, OpMeta{Scope: authz.ScopeConfigExport}, func(ctx context.Context, _ *struct{}) (*listBackupsOutput, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		list, err := d.Backups.List()
		if err != nil {
			return nil, backupError(ctx, d, err)
		}
		total, free, err := d.Backups.Space()
		if err != nil {
			return nil, backupError(ctx, d, err)
		}
		out := &listBackupsOutput{}
		b := &out.Body
		b.Backups, b.Directory, b.TotalBytes, b.FreeBytes = make([]backupBody, 0, len(list)), d.Backups.Directory(), total, free
		for _, i := range list {
			b.Backups = append(b.Backups, backupResponse(i))
		}
		if name, kind, ok := d.Backups.Running(); ok {
			b.Running = orNull[backupRunningBody]{&backupRunningBody{Name: name, Kind: kind}}
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-backup", Method: http.MethodGet, Path: "/api/v1/backups/{name}",
		Summary: "Get a backup", Tags: []string{tag},
		Description: "The listing data of one backup. 404 backup_not_found for an unknown name.",
	}, OpMeta{Scope: authz.ScopeConfigExport}, func(ctx context.Context, in *backupNameInput) (*getBackupOutput, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		info, err := d.Backups.Get(in.Name)
		if err != nil {
			return nil, backupError(ctx, d, err)
		}
		return &getBackupOutput{Body: backupResponse(info)}, nil
	})

	Register(h, huma.Operation{
		OperationID: "create-backup", Method: http.MethodPost, Path: "/api/v1/backups",
		Summary: "Create a backup", Tags: []string{tag}, DefaultStatus: http.StatusAccepted,
		Description: "Starts a manual backup in the background and answers 202 with the name; poll list-backups until the entry is valid. " +
			"One backup or restore preparation runs at a time (409 backup_busy). With dry_run=true it only checks the free disk space " +
			"and returns the estimate (507 storage_full when it does not fit). Recorded in the audit log as backup.created.",
	}, OpMeta{Scope: authz.ScopeConfigExport}, func(ctx context.Context, in *createBackupInput) (*createBackupOutput, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		if in.Body.IncludeAnalytics && !d.Backups.AnalyticsAvailable() {
			return nil, analyticsUnavailable()
		}
		o := backup.CreateOptions{Kind: "manual", IncludeAnalytics: in.Body.IncludeAnalytics, DryRun: in.DryRun}
		out := &createBackupOutput{}
		if in.DryRun {
			est, err := d.Backups.Estimate(ctx, in.Body.IncludeAnalytics)
			if err != nil {
				return nil, backupError(ctx, d, err)
			}
			if _, err := d.Backups.Start(ctx, backupActor(ctx, in.ip), o); err != nil {
				return nil, backupError(ctx, d, err)
			}
			out.Status = http.StatusOK
			out.Body.EstimateBytes, out.Body.FreeBytes, out.Body.DryRun = est.Bytes, est.FreeBytes, true
			return out, nil
		}
		info, err := d.Backups.Start(ctx, backupActor(ctx, in.ip), o)
		if err != nil {
			return nil, backupError(ctx, d, err)
		}
		out.Status = http.StatusAccepted
		out.Body.Name, out.Body.Status = info.Name, "running"
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "download-backup", Method: http.MethodGet, Path: "/api/v1/backups/{name}/download",
		Summary: "Download a backup", Tags: []string{tag},
		Description: "The backup file (application/octet-stream). It holds every secret of the instance, encrypted with the master key; " +
			"needs config:export-secrets. Recorded in the audit log as backup.downloaded.",
		Responses: map[string]*huma.Response{"200": {
			Description: "The backup file",
			Content:     map[string]*huma.MediaType{"application/octet-stream": {Schema: &huma.Schema{Type: "string", Format: "binary"}}},
		}},
	}, OpMeta{Scope: authz.ScopeConfigExportSecrets}, func(ctx context.Context, in *backupNameInput) (*huma.StreamResponse, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		f, info, err := d.Backups.Open(ctx, backupActor(ctx, in.ip), in.Name)
		if err != nil {
			return nil, backupError(ctx, d, err)
		}
		return &huma.StreamResponse{Body: func(hctx huma.Context) {
			defer f.Close()
			_, w := humago.Unwrap(hctx)
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(backupTransferDeadline)) // not supported by every writer (tests)
			hd := w.Header()
			hd.Set("Content-Type", "application/octet-stream")
			hd.Set("Content-Disposition", `attachment; filename="`+info.Name+`"`)
			hd.Set("Cache-Control", "no-store")
			hd.Set("X-Accel-Buffering", "no") // the admin host's nginx must not spool the file
			if fi, ok := f.(*os.File); ok {
				if st, err := fi.Stat(); err == nil {
					hd.Set("Content-Length", strconv.FormatInt(st.Size(), 10))
				}
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.Copy(w, f)
		}}, nil
	})

	Register(h, huma.Operation{
		OperationID: "upload-backup", Method: http.MethodPost, Path: BackupUploadPath,
		Summary: "Upload a backup", Tags: []string{tag}, DefaultStatus: http.StatusCreated,
		Description: "The body is a backup file (at most 8 GiB) from download-backup or the backup folder; Content-Length is required. " +
			"npme checks it with its master key: 422 backup_key_mismatch when the key differs, 422 backup_invalid for a damaged file or another " +
			"file type, 422 backup_version_unsupported for a backup of a newer npme, 507 storage_full without space. " +
			"The backup is stored as kind uploaded; restoring is a separate step. Recorded in the audit log as backup.uploaded.",
		RequestBody: &huma.RequestBody{
			Required: true,
			Content: map[string]*huma.MediaType{
				"application/octet-stream": {Schema: &huma.Schema{Type: "string", Format: "binary"}},
			},
		},
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *uploadBackupInput) (*getBackupOutput, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		if in.size <= 0 {
			return nil, invalidAnalyticsInput("Content-Length", "is required; send the file with its length, not chunked")
		}
		if in.size > maxBackupUpload {
			return nil, backupError(ctx, d, &http.MaxBytesError{Limit: maxBackupUpload})
		}
		rc := http.NewResponseController(in.w)
		deadline := time.Now().Add(backupTransferDeadline)
		_ = rc.SetReadDeadline(deadline) // not supported by every writer (tests)
		_ = rc.SetWriteDeadline(deadline)
		body := &backupUploadBody{r: http.MaxBytesReader(in.w, io.NopCloser(in.body), maxBackupUpload)}
		info, err := d.Backups.Upload(ctx, backupActor(ctx, in.ip), body, in.size)
		var tooBig *http.MaxBytesError
		if err != nil && body.err != nil && !errors.As(body.err, &tooBig) && ctx.Err() == nil {
			// the client stopped sending (connection lost, body shorter than Content-Length): not a server error
			return nil, Err(http.StatusBadRequest, "invalid_input", "The upload ended before the whole file arrived.",
				"Send the file again; check the connection and that Content-Length is the file size.")
		}
		if err != nil {
			return nil, backupError(ctx, d, err)
		}
		return &getBackupOutput{Body: backupResponse(info)}, nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-backup", Method: http.MethodDelete, Path: "/api/v1/backups/{name}",
		Summary: "Delete a backup", Tags: []string{tag},
		Description: "Deletes the backup file. With dry_run=true it only checks that the backup exists. Recorded in the audit log as backup.deleted.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *deleteBackupInput) (*deleteBackupOutput, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		info, err := d.Backups.Delete(ctx, backupActor(ctx, in.ip), in.Name, in.DryRun)
		if err != nil {
			return nil, backupError(ctx, d, err)
		}
		out := &deleteBackupOutput{}
		out.Body.Backup, out.Body.DryRun = backupResponse(info), in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-backup-settings", Method: http.MethodGet, Path: "/api/v1/settings/backups",
		Summary: "Get the backup settings", Tags: []string{tag},
		Description: "The backup schedule and retention, the result of the last backups, the last applied restore and the next scheduled run.",
	}, OpMeta{Scope: authz.ScopeConfigExport}, func(ctx context.Context, _ *struct{}) (*getBackupSettingsOutput, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		set, _, _, err := d.Backups.Settings(ctx)
		if err != nil {
			return nil, backupError(ctx, d, err)
		}
		b, err := backupSettingsResponse(ctx, d, set)
		if err != nil {
			return nil, backupError(ctx, d, err)
		}
		return &getBackupSettingsOutput{Body: b}, nil
	})

	Register(h, huma.Operation{
		OperationID: "update-backup-settings", Method: http.MethodPut, Path: "/api/v1/settings/backups",
		Summary: "Change the backup settings", Tags: []string{tag},
		Description: "Replaces all backup settings and returns the saved settings; with dry_run=true it only validates them. " +
			"Recorded in the audit log as settings.backups_updated.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *updateBackupSettingsInput) (*updateBackupSettingsOutput, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		saved, err := d.Backups.UpdateSettings(ctx, backupActor(ctx, in.ip), backup.Settings(in.Body.Settings), in.DryRun)
		if err != nil {
			return nil, backupError(ctx, d, err)
		}
		b, err := backupSettingsResponse(ctx, d, saved)
		if err != nil {
			return nil, backupError(ctx, d, err)
		}
		out := &updateBackupSettingsOutput{}
		out.Body.BackupSettingsOutputBody, out.Body.DryRun = b, in.DryRun
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "prepare-restore", Method: http.MethodPost, Path: "/api/v1/backups/{name}/restore-preparation",
		Summary: "Prepare a restore", Tags: []string{tag}, DefaultStatus: http.StatusAccepted,
		Description: "Unpacks the backup into a staging area and checks it (master key, schema version) in the background; nothing of the " +
			"running instance changes. Poll get-restore until the state is ready, then call confirm-restore within an hour. " +
			"Only a logged-in user can restore: a restore replaces users and tokens.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite, SessionOnly: true}, func(ctx context.Context, in *backupNameInput) (*restoreStatusOutput, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		if err := d.Backups.PrepareRestore(ctx, backupActor(ctx, in.ip), in.Name); err != nil {
			return nil, backupError(ctx, d, err)
		}
		return restoreStatusResponse(d.Backups.RestoreStatus(), http.StatusAccepted), nil
	})

	Register(h, huma.Operation{
		OperationID: "get-restore", Method: http.MethodGet, Path: "/api/v1/backups/restore",
		Summary: "Get the restore state", Tags: []string{tag},
		Description: "The progress of the prepared restore: none, preparing, ready (with the summary), restarting or failed. " +
			"While npme restarts to apply the restore, the API does not answer for a short time.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite, SessionOnly: true}, func(ctx context.Context, _ *struct{}) (*restoreStatusOutput, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		return restoreStatusResponse(d.Backups.RestoreStatus(), http.StatusOK), nil
	})

	Register(h, huma.Operation{
		OperationID: "confirm-restore", Method: http.MethodPost, Path: "/api/v1/backups/restore/confirm",
		Summary: "Confirm the restore", Tags: []string{tag}, DefaultStatus: http.StatusAccepted,
		Description: "Starts the restore of the prepared backup and answers 202 at once. In the background npme makes a backup of the current " +
			"state (kind pre_restore), restarts itself and replaces the configuration (and the analytics when requested) with the backup. " +
			"Everybody has to log in again afterwards. Poll get-restore until the state is restarting. 409 restore_not_prepared without " +
			"a ready preparation, 409 backup_busy while another job runs. With dry_run=true it only checks and returns the summary. " +
			"Recorded in the audit log as backup.restore_requested.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite, SessionOnly: true}, func(ctx context.Context, in *confirmRestoreInput) (*confirmRestoreOutput, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		if in.Body.IncludeAnalytics && !d.Backups.AnalyticsAvailable() {
			return nil, Err(http.StatusConflict, "analytics_unavailable", "Analytics storage is off, so the analytics cannot be restored.",
				"Restore without include_analytics, or turn analytics on (NPME_ANALYTICS) and restart npme first.")
		}
		sum, err := d.Backups.ConfirmRestore(ctx, backupActor(ctx, in.ip), in.Body.Name, in.Body.IncludeAnalytics, in.DryRun)
		if err != nil {
			return nil, backupError(ctx, d, err)
		}
		out := &confirmRestoreOutput{}
		out.Body.Summary, out.Body.DryRun = restoreSummaryResponse(sum), in.DryRun
		if in.DryRun {
			out.Status, out.Body.State = http.StatusOK, "ready"
		} else {
			out.Status, out.Body.State = http.StatusAccepted, "restarting"
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "cancel-restore", Method: http.MethodDelete, Path: "/api/v1/backups/restore",
		Summary: "Cancel the restore", Tags: []string{tag}, DefaultStatus: http.StatusNoContent,
		Description: "Discards a prepared or failed restore. 409 backup_busy while the preparation runs or npme is restarting.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite, SessionOnly: true}, func(ctx context.Context, _ *struct{}) (*struct{}, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		if err := d.Backups.CancelRestore(); err != nil {
			return nil, backupError(ctx, d, err)
		}
		return nil, nil
	})
}
