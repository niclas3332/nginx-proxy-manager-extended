package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/backup"
)

// ---- remote target (P18) ----

type testBackupRemoteInput struct {
	clientInfo
	Body struct {
		Remote backupRemoteInBody `json:"remote" doc:"The target to test; secrets absent: the stored ones (while the server is the same)"`
	}
}

type testBackupRemoteOutput struct {
	Body struct {
		OK      bool   `json:"ok" doc:"npme logged in and listed the backup folder"`
		Files   int    `json:"files" doc:"Backup files found on the target"`
		HostKey string `json:"host_key" doc:"SFTP: fingerprint of the host key the server presented; save it as remote.host_key to trust it"`
		Trusted bool   `json:"trusted" doc:"SFTP: the presented host key is the one in remote.host_key"`
		Error   string `json:"error" doc:"Why the test failed; empty when ok"`
	}
}

type remoteBackupBody struct {
	Name      string    `json:"name"`
	Kind      string    `json:"kind" enum:"manual,scheduled,pre_restore,uploaded"`
	SizeBytes int64     `json:"size_bytes"`
	ModTime   time.Time `json:"mod_time" doc:"When the file was written on the target"`
	Local     bool      `json:"local" doc:"A backup with this name is in the local backup folder"`
}

type fetchStatusBody struct {
	Name  string    `json:"name"`
	State string    `json:"state" enum:"none,running,done,failed"`
	Error string    `json:"error"`
	At    time.Time `json:"at"`
}

type listRemoteBackupsOutput struct {
	Body struct {
		Backups []remoteBackupBody `json:"backups" doc:"Newest first"`
		Fetch   fetchStatusBody    `json:"fetch" doc:"The last download of a remote backup"`
	}
}

type fetchRemoteBackupInput struct {
	clientInfo
	Name   string `path:"name" pattern:"^npme-\\d{8}T\\d{6}Z-(manual|scheduled|pre_restore|uploaded)(-\\d{1,3})?\\.npmebak$" maxLength:"80" doc:"Name of the remote backup file"`
	DryRun bool   `query:"dry_run" doc:"Only check that the download can start"`
}

type fetchRemoteBackupOutput struct {
	Status int
	Body   struct {
		Name   string `json:"name"`
		Status string `json:"status" enum:"running,ok" doc:"running: poll list-remote-backups (fetch) and list-backups"`
		DryRun bool   `json:"dry_run"`
	}
}

func registerBackupRemote(h huma.API, d Deps, tag string) {
	Register(h, huma.Operation{
		OperationID: "test-backup-remote", Method: http.MethodPost, Path: "/api/v1/settings/backups/remote-test",
		Summary: "Test the remote backup target", Tags: []string{tag},
		Description: "Connects to the given S3 or SFTP target, logs in and lists the backup folder; nothing is saved. Secrets that are " +
			"absent come from the stored settings while the server is the same. For SFTP the answer names the fingerprint of the server's " +
			"host key: compare it with the server and save it as remote.host_key. At most 10 tests per minute (429 rate_limited).",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *testBackupRemoteInput) (*testBackupRemoteOutput, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		r := in.Body.Remote
		files, err := d.Backups.TestRemote(ctx, r.settings(), r.secrets())
		out := &testBackupRemoteOutput{}
		var hk *backup.HostKeyError
		switch {
		case err == nil:
			out.Body.OK, out.Body.Files = true, files
			if r.Type == backup.RemoteSFTP {
				out.Body.HostKey, out.Body.Trusted = r.HostKey, true
			}
		case errors.As(err, &hk):
			out.Body.HostKey = hk.Presented
			out.Body.Error = "The server's host key is not trusted yet: compare the fingerprint with the server, then save it as the host key."
			if r.HostKey != "" {
				out.Body.Error = "The server presented another host key than the saved one. If the key changed on purpose, save the new fingerprint."
			}
		case errors.Is(err, backup.ErrRemote), errors.Is(err, backup.ErrRemoteOff):
			out.Body.Error = strings.TrimPrefix(err.Error(), backup.ErrRemote.Error()+": ")
		default:
			return nil, backupError(ctx, d, err)
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "list-remote-backups", Method: http.MethodGet, Path: "/api/v1/backups/remote",
		Summary: "List the remote backups", Tags: []string{tag},
		Description: "The backup files on the remote target, newest first, and the state of the last download. " +
			"409 backup_remote_off without a target, 502 backup_remote_failed when the target does not answer.",
	}, OpMeta{Scope: authz.ScopeConfigExport}, func(ctx context.Context, _ *struct{}) (*listRemoteBackupsOutput, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		list, fs, err := d.Backups.ListRemote(ctx)
		if err != nil {
			return nil, backupError(ctx, d, err)
		}
		out := &listRemoteBackupsOutput{}
		out.Body.Backups = make([]remoteBackupBody, 0, len(list))
		for _, f := range list {
			out.Body.Backups = append(out.Body.Backups, remoteBackupBody{Name: f.Name, Kind: f.Kind, SizeBytes: f.SizeBytes,
				ModTime: f.ModTime, Local: f.Local})
		}
		out.Body.Fetch = fetchStatusBody{Name: fs.Name, State: fs.State, Error: fs.Error, At: fs.At}
		if out.Body.Fetch.State == "" {
			out.Body.Fetch.State = "none"
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "fetch-remote-backup", Method: http.MethodPost, Path: "/api/v1/backups/remote/{name}/fetch",
		Summary: "Download a remote backup", Tags: []string{tag}, DefaultStatus: http.StatusAccepted,
		Description: "Downloads a backup from the remote target into the local backup folder in the background and checks it with the " +
			"master key; then it is restored like any local backup (prepare-restore). Poll list-remote-backups (fetch) until done. " +
			"409 backup_exists when a local backup has the name, 409 backup_busy while another job runs. " +
			"Recorded in the audit log as backup.downloaded_remote.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *fetchRemoteBackupInput) (*fetchRemoteBackupOutput, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		if err := d.Backups.FetchRemote(ctx, backupActor(ctx, in.ip), in.Name, in.DryRun); err != nil {
			return nil, backupError(ctx, d, err)
		}
		out := &fetchRemoteBackupOutput{Status: http.StatusAccepted}
		out.Body.Name, out.Body.Status, out.Body.DryRun = in.Name, "running", in.DryRun
		if in.DryRun {
			out.Status, out.Body.Status = http.StatusOK, "ok"
		}
		return out, nil
	})
}

// ---- folders of apps a restore moved aside (P18) ----

type orphanedAppsBody struct {
	Name         string    `json:"name" example:"orphaned-apps-20261218T101500Z"`
	Path         string    `json:"path" doc:"The folder on the server"`
	At           time.Time `json:"at" doc:"When the restore moved the folders"`
	Apps         []string  `json:"apps" doc:"IDs of the apps whose folders are in it"`
	SizeBytes    int64     `json:"size_bytes"`
	SizeComplete bool      `json:"size_complete" doc:"false when a part could not be measured (for example while apps mode is off)"`
}

func orphanedResponse(o backup.OrphanedDir) orphanedAppsBody {
	return orphanedAppsBody{Name: o.Name, Path: o.Path, At: o.At, Apps: o.Apps, SizeBytes: o.SizeBytes, SizeComplete: o.SizeComplete}
}

type listOrphanedAppsOutput struct {
	Body struct {
		Folders []orphanedAppsBody `json:"folders" doc:"Newest first"`
	}
}

type deleteOrphanedAppsInput struct {
	clientInfo
	Name   string `path:"name" pattern:"^orphaned-apps-\\d{8}T\\d{6}Z$" maxLength:"40" doc:"Name of the folder"`
	DryRun bool   `query:"dry_run" doc:"Check that the folder exists without deleting it"`
}

type deleteOrphanedAppsOutput struct {
	Body struct {
		Folder orphanedAppsBody `json:"folder" doc:"The deleted folder"`
		DryRun bool             `json:"dry_run"`
	}
}

func registerOrphanedApps(h huma.API, d Deps, tag string) {
	Register(h, huma.Operation{
		OperationID: "list-orphaned-apps", Method: http.MethodGet, Path: "/api/v1/backups/orphaned-apps",
		Summary: "List moved app folders", Tags: []string{tag},
		Description: "The folders <data>/restore/orphaned-apps-<time>: a restore moves the folders (with their data) of apps the backup " +
			"does not have there instead of deleting them. Each entry has its apps and its size.",
	}, OpMeta{Scope: authz.ScopeConfigExport}, func(ctx context.Context, _ *struct{}) (*listOrphanedAppsOutput, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		list, err := d.Backups.ListOrphaned(ctx)
		if err != nil {
			return nil, backupError(ctx, d, err)
		}
		out := &listOrphanedAppsOutput{}
		out.Body.Folders = make([]orphanedAppsBody, 0, len(list))
		for _, o := range list {
			out.Body.Folders = append(out.Body.Folders, orphanedResponse(o))
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "delete-orphaned-apps", Method: http.MethodDelete, Path: "/api/v1/backups/orphaned-apps/{name}",
		Summary: "Delete moved app folders", Tags: []string{tag},
		Description: "Deletes one orphaned-apps folder with everything in it; the app files are removed as the app users. " +
			"409 apps_disabled when it holds app files while apps mode is off, 404 backup_not_found for an unknown name. " +
			"Recorded in the audit log as backup.orphaned_apps_deleted.",
	}, OpMeta{Scope: authz.ScopeSettingsWrite}, func(ctx context.Context, in *deleteOrphanedAppsInput) (*deleteOrphanedAppsOutput, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		o, err := d.Backups.DeleteOrphaned(ctx, backupActor(ctx, in.ip), in.Name, in.DryRun)
		if errors.Is(err, backup.ErrNotFound) {
			return nil, Err(http.StatusNotFound, "backup_not_found", "There is no moved app folder with this name.",
				"List the folders with list-orphaned-apps and use a name from the list.")
		}
		if err != nil {
			return nil, backupError(ctx, d, err)
		}
		out := &deleteOrphanedAppsOutput{}
		out.Body.Folder, out.Body.DryRun = orphanedResponse(o), in.DryRun
		return out, nil
	})
}
