package api

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/auth"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/backup"
)

// Restore before the claim (P18): a new instance can restore a backup from its setup page instead of creating an
// admin. The setup code proves the caller can read the server log; the restore then runs the confirm-restore flow
// at once and npme restarts with the backup's admin.

// setupRestoreActor is the audit actor of the restore before the claim.
var setupRestoreActor = authz.Principal{Kind: authz.PrincipalSystem, Label: "setup restore"}

type setupRestoreInput struct {
	uploadBackupInput
	code             string
	includeAnalytics bool
}

// Resolve reads the setup code header and the query next to the upload.
func (in *setupRestoreInput) Resolve(ctx huma.Context) []error {
	errs := in.uploadBackupInput.Resolve(ctx)
	in.code = ctx.Header("X-NPME-Setup-Code")
	r, _ := humago.Unwrap(ctx)
	in.includeAnalytics = r.URL.Query().Get("include_analytics") == "true"
	return errs
}

type setupRestoreBody struct {
	Claimed bool   `json:"claimed" doc:"The instance has an admin: log in (after a restore, with the backup's admin)"`
	State   string `json:"state" enum:"none,preparing,ready,restarting,failed"`
	Backup  string `json:"backup"`
	Error   string `json:"error" doc:"Why the restore failed"`
}

type setupRestoreOutput struct {
	Status int
	Body   setupRestoreBody
}

func setupRestoreError(err error) error {
	switch {
	case errors.Is(err, auth.ErrAlreadyClaimed):
		return Err(http.StatusConflict, "already_claimed", "This instance already has an admin account.",
			"Log in and restore the backup on the Backups page.")
	case errors.Is(err, auth.ErrInvalidSetupCode):
		return Err(http.StatusUnauthorized, "invalid_setup_code", "The setup code is wrong.",
			"Use the setup code from the server log (docker logs npme). Restart npme to print a new code.")
	}
	return nil
}

func registerSetupRestore(h huma.API, d Deps) {
	Register(h, huma.Operation{
		OperationID: "restore-before-claim", Method: http.MethodPost, Path: SetupRestorePath,
		Summary: "Restore a backup before the claim", Tags: []string{"setup"}, DefaultStatus: http.StatusAccepted,
		Description: "Only on an instance without an admin: the body is a backup file (at most 8 GiB, Content-Length required), the header " +
			"X-NPME-Setup-Code carries the setup code from the server log. npme stores the backup (422 backup_key_mismatch when this " +
			"instance's master key does not open it), prepares and confirms the restore at once and restarts; afterwards log in with the " +
			"backup's admin. include_analytics=true also restores the analytics. Poll get-setup-restore. Needs the header X-NPME-Request: 1.",
		RequestBody: &huma.RequestBody{
			Required: true,
			Content: map[string]*huma.MediaType{
				"application/octet-stream": {Schema: &huma.Schema{Type: "string", Format: "binary"}},
			},
		},
	}, OpMeta{Public: true}, func(ctx context.Context, in *setupRestoreInput) (*setupRestoreOutput, error) {
		if d.Backups == nil {
			return nil, noBackups()
		}
		key := limitKey(in.ip)
		done, wait, ok := d.Limiter.Reserve(key)
		if !ok {
			return nil, tooManyAttempts(wait)
		}
		failed := false
		defer func() { done(failed) }()
		err := d.Setup.CheckCode(ctx, in.code)
		failed = errors.Is(err, auth.ErrInvalidSetupCode)
		if perr := setupRestoreError(err); perr != nil {
			return nil, perr
		}
		if err != nil {
			d.Log.Error("restore before the claim: check the setup code", "error", err)
			return nil, internalError()
		}
		d.Limiter.Reset(key)
		a := backup.Actor{Principal: setupRestoreActor, IP: in.ip}
		info, err := receiveBackup(ctx, d, &in.uploadBackupInput, func(r io.Reader) (backup.Info, error) {
			return d.Backups.RestoreUnclaimed(ctx, a, r, in.size, in.includeAnalytics)
		})
		if err != nil {
			return nil, err
		}
		rs := d.Backups.RestoreStatus()
		return &setupRestoreOutput{Status: http.StatusAccepted,
			Body: setupRestoreBody{State: rs.State, Backup: info.Name, Error: rs.Error}}, nil
	})

	Register(h, huma.Operation{
		OperationID: "get-setup-restore", Method: http.MethodGet, Path: SetupRestorePath,
		Summary: "Get the restore before the claim", Tags: []string{"setup"},
		Description: "The progress of restore-before-claim while the instance has no admin. Once it has one, only claimed is true " +
			"(the restore is done: log in with the backup's admin).",
	}, OpMeta{Public: true}, func(ctx context.Context, _ *struct{}) (*setupRestoreOutput, error) {
		claimed, err := d.Setup.Claimed(ctx)
		if err != nil {
			d.Log.Error("setup restore status", "error", err)
			return nil, internalError()
		}
		out := &setupRestoreOutput{Status: http.StatusOK, Body: setupRestoreBody{Claimed: claimed, State: "none"}}
		if claimed || d.Backups == nil {
			return out, nil
		}
		rs := d.Backups.RestoreStatus()
		out.Body.State, out.Body.Backup, out.Body.Error = rs.State, rs.Backup, rs.Error
		return out, nil
	})
}
