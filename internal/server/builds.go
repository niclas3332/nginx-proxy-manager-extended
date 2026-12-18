package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/builds"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/proxy"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sandbox"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// buildSandbox runs the sandboxed modes of git builds through the apps service (P14 Ruling 6): an app target as the
// app's uid (it counts as the app's build), an app preview as the preview's own uid (P14-U), a site target as the
// source's build uid (production or preview).
type buildSandbox struct{ apps *apps.Service }

func (b buildSandbox) Run(ctx context.Context, t builds.Target, s sandbox.Spec, stdin *os.File, out io.Writer) (apps.Exit, error) {
	switch {
	case t.Kind == builds.TargetApp && t.PreviewSlug != "":
		return b.apps.RunPreviewBuild(ctx, t.ID, t.PreviewSlug, s, stdin, out)
	case t.Kind == builds.TargetApp:
		return b.apps.RunBuild(ctx, t.ID, 0, s, stdin, out)
	}
	return b.apps.RunBuild(ctx, "", t.UID, s, stdin, out)
}

func (b buildSandbox) Sweep(ctx context.Context, t builds.Target) (int, error) {
	switch {
	case t.Kind == builds.TargetApp && t.PreviewSlug != "":
		return 0, b.apps.SweepPreviewBuild(ctx, t.ID, t.PreviewSlug)
	case t.Kind == builds.TargetApp:
		return 0, nil
	}
	return b.apps.SweepUID(t.UID)
}

func (b buildSandbox) PrepareAppPreview(ctx context.Context, appID, slug, branch string) (apps.PreviewBuild, error) {
	return b.apps.PrepareBuild(ctx, appID, slug, branch)
}

func (b buildSandbox) ReleaseFailedAppPreview(ctx context.Context, appID, slug string) error {
	return b.apps.ReleaseFailedPreview(ctx, appID, slug)
}

// buildTargets gives the builds service the sites and apps its sources deploy to (builds.Targets).
type buildTargets struct {
	sites *sites.Service
	apps  *apps.Service
	// appRepo reads the app with its secret env values (apps.Service.Resolve blanks them; a build needs them).
	appRepo *apps.Repo
	db      *sql.DB
	proxy   *proxy.Service
}

func (t buildTargets) Resolve(ctx context.Context, kind builds.TargetKind, ref string) (builds.Target, error) {
	ok, _, prot := t.apps.Status()
	switch kind {
	case builds.TargetSite:
		s, err := t.sites.Resolve(ctx, ref)
		if err != nil {
			return builds.Target{}, err
		}
		return builds.Target{Kind: kind, ID: s.ID, Name: s.Name, SandboxAvailable: ok, Protections: prot}, nil
	case builds.TargetApp:
		a, err := t.apps.Resolve(ctx, ref)
		if err != nil {
			return builds.Target{}, err
		}
		if a, err = t.appRepo.Get(ctx, t.db, a.ID); err != nil {
			return builds.Target{}, err
		}
		ports := a.Config.ConnectPorts
		if ports == nil { // nil = the default of apps.Config
			ports = []int{80, 443}
		}
		return builds.Target{Kind: kind, ID: a.ID, Name: a.Name, UID: a.UID, ConnectPorts: ports,
			RuntimeKind: string(a.Runtime), RuntimeVersion: a.RuntimeVersion, Env: a.Env, SandboxAvailable: ok, Protections: prot}, nil
	}
	return builds.Target{}, fmt.Errorf("builds: unknown target kind %q", kind)
}

func (t buildTargets) HostsOf(ctx context.Context, kind builds.TargetKind, id string) (hostIDs, previewBases []string, err error) {
	list, err := t.proxy.ListHosts(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, h := range list {
		var serves, previews bool
		switch {
		case kind == builds.TargetSite && h.Kind == hosts.KindSite && h.Site != nil && h.Site.SiteID == id:
			serves, previews = true, h.Site.Previews
		case kind == builds.TargetApp && h.Kind == hosts.KindApp && h.App != nil && h.App.AppID == id:
			serves, previews = true, h.App.Previews
		}
		if !serves {
			continue
		}
		hostIDs = append(hostIDs, h.ID)
		if previews && h.Enabled {
			previewBases = append(previewBases, h.Domains...)
		}
	}
	return hostIDs, previewBases, nil
}

func (t buildTargets) DeletePreview(ctx context.Context, kind builds.TargetKind, id, slug string) error {
	var err error
	switch kind {
	case builds.TargetSite:
		err = t.sites.DeletePreview(ctx, id, slug)
	case builds.TargetApp:
		err = t.apps.DeletePreview(ctx, id, slug)
	default:
		return fmt.Errorf("builds: unknown target kind %q", kind)
	}
	if errors.Is(err, sites.ErrPreviewNotFound) || errors.Is(err, apps.ErrPreviewNotFound) {
		return builds.ErrPreviewNotFound
	}
	return err
}

// PreviewsAvailable: site previews always; app previews whenever apps can run (each preview has its own uid,
// Ruling P14-U, so there is no Landlock requirement).
func (t buildTargets) PreviewsAvailable(kind builds.TargetKind) (bool, string) {
	if kind == builds.TargetApp {
		return t.apps.PreviewsAvailable()
	}
	return true, ""
}

func (t buildTargets) SetStartCommand(ctx context.Context, a builds.Actor, appID, command string) error {
	// Only the start command: the rest of the config is read and written under the apps mutex (no lost update).
	_, err := t.apps.Update(ctx, apps.Actor{Principal: a.Principal, IP: a.IP}, appID, apps.AppInput{StartCommand: &command}, false)
	return err
}

// handoffSlack is what the packed tar may exceed the extracted limit of sites.AppLimits by: one 512-byte header
// plus padding per entry (at most 200 000 entries).
const handoffSlack = 256 << 20

// buildHandoff stores the packed output of a git build as a version of its target (Ruling 11). The tar is spooled
// into <data>/builds/.tmp first (the git paths of sites and apps take a spooled file of up to sites.AppLimits).
// Preview builds deploy as previews only: no activation, no deployed event and no resolve of a *.deploy_failed
// (Ruling 24).
type buildHandoff struct {
	sites *sites.Service
	apps  *apps.Service
	tmp   string
}

func (h buildHandoff) DeploySite(ctx context.Context, b builds.Build, siteID string, tar io.Reader, activate bool, lockfiles []lockfile.File) (string, error) {
	f, size, sum, err := h.spool(tar)
	if err != nil {
		return "", err
	}
	defer removeSpool(f)
	res, _, err := h.sites.DeployFile(ctx, sites.Actor{Principal: buildPrincipal(b), IP: "local"}, siteID, f, size, sum,
		sites.DeployOptions{Source: sites.SourceGit, SourceRef: b.Commit.SHA, Label: buildLabel(b),
			Activate: activate && b.PreviewSlug == "", PreviewSlug: b.PreviewSlug, Lockfiles: lockfiles})
	if err != nil {
		return "", err
	}
	if b.PreviewSlug != "" {
		if err := h.sites.SetPreview(ctx, siteID, b.PreviewSlug, b.Branch, res.Version.ID); err != nil {
			return "", err
		}
	}
	return res.Version.ID, nil
}

func (h buildHandoff) DeployApp(ctx context.Context, b builds.Build, appID string, tar io.Reader, activate bool, lockfiles []lockfile.File) (string, error) {
	f, size, sum, err := h.spool(tar)
	if err != nil {
		return "", err
	}
	defer removeSpool(f)
	actor := apps.Actor{Principal: buildPrincipal(b), IP: "local"}
	o := apps.DeployOptions{Source: sites.SourceGit, SourceRef: b.Commit.SHA, Label: buildLabel(b), Prebuilt: true}
	if b.PreviewSlug != "" {
		v, err := h.apps.DeployPreview(ctx, actor, appID, b.PreviewSlug, b.Branch, f, size, sum, o)
		if err != nil {
			return "", err
		}
		return v.ID, nil
	}
	o.Activate, o.Lockfiles = activate, lockfiles // previews above never pass lockfiles (P15 Ruling 1)
	v, err := h.apps.UploadFile(ctx, actor, appID, f, size, sum, o)
	if err != nil || !activate {
		return v.ID, err // apps.EventSent tells whether apps published app.deploy_failed
	}
	// The switch runs on its own: wait for it (start timeout + 60 s), so a failed switch fails the build at deploy.
	a, err := h.apps.Resolve(ctx, appID)
	if err != nil {
		return "", err
	}
	limit := time.Duration(a.Config.StartTimeoutSeconds)*time.Second + time.Minute
	wctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	dp, err := h.apps.WaitDeploy(wctx, appID, v.ID)
	switch {
	case errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil:
		// The version may have gone live right at the deadline.
		if cur, gerr := h.apps.Resolve(ctx, appID); gerr == nil && cur.ActiveVersionID == v.ID {
			return v.ID, nil
		}
		// The switch still runs: it publishes app.deploy_failed itself when it fails, so the build publishes none.
		return "", apps.MarkEventSent(fmt.Errorf("version %d did not go live within %s", v.Number, limit))
	case err != nil:
		return "", err
	case dp.VersionID == v.ID && dp.Stage == apps.DeployFailed:
		err := fmt.Errorf("version %d did not go live: %s", v.Number, dp.Error)
		if dp.EventSent {
			err = apps.MarkEventSent(err)
		}
		return "", err
	}
	return v.ID, nil
}

// spool copies the tar into a new file in h.tmp (0600) while hashing it and returns it positioned at its start. It
// reads tar to its end unless the output is too large or the disk is full.
func (h buildHandoff) spool(tar io.Reader) (*os.File, int64, string, error) {
	f, err := os.CreateTemp(h.tmp, "handoff-*.tar")
	if err != nil {
		return nil, 0, "", storageError(fmt.Errorf("builds: spool the output: %w", err))
	}
	limit := sites.AppLimits.MaxBytes + handoffSlack
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(tar, limit+1))
	if err == nil && n > limit {
		err = fmt.Errorf("the packed output is larger than %d MiB", limit>>20)
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		removeSpool(f)
		return nil, 0, "", storageError(err)
	}
	return f, n, hex.EncodeToString(sum.Sum(nil)), nil
}

// storageError marks a full disk as sites.ErrStorageFull.
func storageError(err error) error {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return fmt.Errorf("%w: %w", sites.ErrStorageFull, err)
	}
	return err
}

func removeSpool(f *os.File) {
	f.Close()
	os.Remove(f.Name())
}

// buildPrincipal is the actor of a git build's deploy in the audit log: "Git build #<number>" (Ruling 11).
func buildPrincipal(b builds.Build) authz.Principal {
	return authz.Principal{Kind: authz.PrincipalSystem, Label: fmt.Sprintf("Git build #%d", b.Number)}
}

// buildLabel is the version label "<branch>@<sha7>: <subject>" without control characters, cut to 200 characters
// (sites.ValidateLabel).
func buildLabel(b builds.Build) string {
	sha := b.Commit.SHA
	if len(sha) > 7 {
		sha = sha[:7]
	}
	l := b.Branch + "@" + sha
	if b.Commit.Subject != "" {
		l += ": " + b.Commit.Subject
	}
	l = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(l, ""))
	if r := []rune(l); len(r) > 200 {
		l = string(r[:200])
	}
	return l
}

// logBuildsReady logs the git sources, the queued builds and whether builds can run repository code (the app
// sandbox).
func logBuildsReady(ctx context.Context, buildsSvc *builds.Service, appsSvc *apps.Service, log *slog.Logger) {
	list, err := buildsSvc.List(ctx)
	if err != nil {
		log.Error("git builds: load sources", "error", err)
		return
	}
	sandboxOK, _, _ := appsSvc.Status()
	log.Info("builds ready", "sources", len(list), "queued", int(buildsSvc.QueueLength()), "sandbox", sandboxOK)
}
