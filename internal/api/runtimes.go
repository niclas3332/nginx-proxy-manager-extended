package api

import (
	"context"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/runtimes"
)

type runtimeBody struct {
	Kind        string    `json:"kind" doc:"node or php"`
	Version     string    `json:"version"`
	Arch        string    `json:"arch" doc:"amd64 or arm64"`
	Status      string    `json:"status" doc:"installing, installed, failed or wrong_arch (installed for another architecture: install it again)"`
	Error       string    `json:"error" doc:"Why the install failed"`
	SizeBytes   int64     `json:"size_bytes"`
	InstalledAt time.Time `json:"installed_at,omitzero" doc:"Last status change"`
	UsedBy      []string  `json:"used_by" doc:"Names of the apps that use this version"`
}

type availableRuntimeBody struct {
	Kind    string `json:"kind"`
	Version string `json:"version"`
	LTS     string `json:"lts" doc:"Node.js LTS code name; empty for other versions and PHP"`
}

type listRuntimesInput struct {
	Refresh bool `query:"refresh" doc:"Fetch the Node.js version index again (else cached 24 hours)"`
}

type listRuntimesOutput struct {
	Body struct {
		Installed []runtimeBody          `json:"installed" doc:"Installed, installing and failed versions"`
		Available []availableRuntimeBody `json:"available" doc:"Versions that can be installed for this architecture, newest first"`
		Error     string                 `json:"error" doc:"Why the Node.js index could not be fetched (available then lists no versions)"`
	}
}

type runtimeKindBody struct {
	Kind    string `json:"kind" enum:"node,php"`
	Version string `json:"version" example:"24.11.0"`
}

type installRuntimeInput struct {
	clientInfo
	DryRun bool `query:"dry_run" doc:"Check that the version can be installed without installing it"`
	Body   runtimeKindBody
}

type runtimeChangeOutput struct {
	Status int
	Body   struct {
		Runtime runtimeBody `json:"runtime" doc:"The runtime after the change (status installing after an install; in a dry run or after a delete the row as it was, or kind and version only)"`
		DryRun  bool        `json:"dry_run"`
	}
}

// runtimeOut answers an install or delete with the runtime row (before reads it before a delete).
func runtimeOut(ctx context.Context, d Deps, status int, kind runtimes.Kind, version string, dryRun bool, before *runtimeBody) (*runtimeChangeOutput, error) {
	out := &runtimeChangeOutput{Status: status}
	out.Body.DryRun = dryRun
	if before != nil {
		out.Body.Runtime = *before
		return out, nil
	}
	b, err := runtimeRow(ctx, d, kind, version)
	if err != nil {
		return nil, err
	}
	out.Body.Runtime = b
	return out, nil
}

// runtimeRow returns the runtime row of kind and version, or a body with kind and version only when there is none.
func runtimeRow(ctx context.Context, d Deps, kind runtimes.Kind, version string) (runtimeBody, error) {
	rows, err := d.Runtimes.List(ctx)
	if err != nil {
		return runtimeBody{}, appsError(ctx, d, err)
	}
	users, err := d.Apps.RuntimeUsers(ctx)
	if err != nil {
		return runtimeBody{}, appsError(ctx, d, err)
	}
	for _, r := range rows {
		if r.Kind == kind && r.Version == version {
			return runtimeResponse(r, users), nil
		}
	}
	return runtimeBody{Kind: string(kind), Version: version, UsedBy: []string{}}, nil
}

func runtimeResponse(r runtimes.Installed, users func(runtimes.Kind, string) []string) runtimeBody {
	used := users(r.Kind, r.Version)
	if used == nil {
		used = []string{}
	}
	return runtimeBody{
		Kind: string(r.Kind), Version: r.Version, Arch: r.Arch, Status: r.Status, Error: r.Error,
		SizeBytes: r.SizeBytes, InstalledAt: r.InstalledAt, UsedBy: used,
	}
}

type deleteRuntimeInput struct {
	clientInfo
	Kind    string `path:"kind" enum:"node,php"`
	Version string `path:"version"`
	DryRun  bool   `query:"dry_run" doc:"Check the delete without deleting"`
}

// runtimesReady returns apps_disabled unless apps can run and a runtime manager exists (carry 8: also when the
// manager exists but apps are enabled without being available).
func runtimesReady(d Deps) error {
	if err := appsReady(d); err != nil {
		return err
	}
	if d.Runtimes == nil {
		return appsDisabled(d)
	}
	return nil
}

func registerRuntimes(h huma.API, d Deps) {
	const tag = "apps"

	Register(h, huma.Operation{
		OperationID: "list-runtimes", Method: http.MethodGet, Path: "/api/v1/runtimes",
		Summary: "List the app runtimes", Tags: []string{tag},
		Description: "Installed Node.js and PHP versions with the apps that use them, and the versions that can be installed " +
			"(Node.js from nodejs.org, PHP from the static-php builds in npme's catalog). Needs apps:read on all apps.",
	}, OpMeta{Scope: authz.ScopeAppsRead}, func(ctx context.Context, in *listRuntimesInput) (*listRuntimesOutput, error) {
		if err := allApps(ctx, d, authz.ScopeAppsRead); err != nil {
			return nil, err
		}
		if err := runtimesReady(d); err != nil {
			return nil, err
		}
		rows, err := d.Runtimes.List(ctx)
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		users, err := d.Apps.RuntimeUsers(ctx)
		if err != nil {
			return nil, appsError(ctx, d, err)
		}
		out := &listRuntimesOutput{}
		out.Body.Installed = make([]runtimeBody, 0, len(rows))
		for _, r := range rows {
			out.Body.Installed = append(out.Body.Installed, runtimeResponse(r, users))
		}
		out.Body.Available = []availableRuntimeBody{}
		avail, err := d.Runtimes.Available(ctx, in.Refresh)
		switch {
		case runtimes.IsDownloadError(err):
			out.Body.Error = err.Error()
		case err != nil:
			return nil, appsError(ctx, d, err)
		}
		for _, a := range avail {
			out.Body.Available = append(out.Body.Available, availableRuntimeBody{Kind: string(a.Kind), Version: a.Version, LTS: a.LTS})
		}
		return out, nil
	})

	Register(h, huma.Operation{
		OperationID: "install-runtime", Method: http.MethodPost, Path: "/api/v1/runtimes",
		Summary: "Install an app runtime", Tags: []string{tag}, DefaultStatus: http.StatusAccepted,
		Description: "Downloads and verifies a Node.js or PHP version in the background (status installing, then installed or failed in " +
			"list-runtimes). One install or delete at a time (409 runtime_busy). 404 runtime_not_found when the version is not available " +
			"for this architecture; 502 runtime_download_failed when nodejs.org cannot be reached. Recorded in the audit log as runtime.installed.",
	}, OpMeta{Scope: authz.ScopeAppsWrite}, func(ctx context.Context, in *installRuntimeInput) (*runtimeChangeOutput, error) {
		if err := allApps(ctx, d, authz.ScopeAppsWrite); err != nil {
			return nil, err
		}
		if err := runtimesReady(d); err != nil {
			return nil, err
		}
		kind := runtimes.Kind(in.Body.Kind)
		if err := d.Apps.InstallRuntime(ctx, appActor(ctx, in.ip), kind, in.Body.Version, in.DryRun); err != nil {
			return nil, appsError(ctx, d, err)
		}
		return runtimeOut(ctx, d, http.StatusAccepted, kind, in.Body.Version, in.DryRun, nil)
	})

	Register(h, huma.Operation{
		OperationID: "delete-runtime", Method: http.MethodDelete, Path: "/api/v1/runtimes/{kind}/{version}",
		Summary: "Delete an app runtime", Tags: []string{tag},
		Description: "Deletes an installed or failed runtime version. 409 in_use while an app uses it (the detail names the apps), " +
			"409 runtime_busy while an install or delete runs. Recorded in the audit log as runtime.deleted.",
	}, OpMeta{Scope: authz.ScopeAppsDelete}, func(ctx context.Context, in *deleteRuntimeInput) (*runtimeChangeOutput, error) {
		if err := allApps(ctx, d, authz.ScopeAppsDelete); err != nil {
			return nil, err
		}
		if err := runtimesReady(d); err != nil {
			return nil, err
		}
		kind := runtimes.Kind(in.Kind)
		before, err := runtimeRow(ctx, d, kind, in.Version)
		if err != nil {
			return nil, err
		}
		if err := d.Apps.DeleteRuntime(ctx, appActor(ctx, in.ip), kind, in.Version, in.DryRun); err != nil {
			return nil, appsError(ctx, d, err)
		}
		return runtimeOut(ctx, d, http.StatusOK, kind, in.Version, in.DryRun, &before)
	})
}
