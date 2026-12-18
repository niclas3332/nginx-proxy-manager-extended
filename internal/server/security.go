package server

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/security"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/sites"
)

// secTargets lists every site and app with its live version folder for the security service, and every preview of
// them that shows a version (P17b). A listing error is returned as it is, never a partial list (the service deletes
// the rows of targets missing from the list). Apps are listed outside apps mode too: stored apps keep their findings.
type secTargets struct {
	sites    *sites.Service
	apps     *apps.Service
	sitesDir string
	appsDir  string
}

func versionLabel(number int, label string) string {
	return strings.TrimSpace(fmt.Sprintf("#%d %s", number, label))
}

func (t secTargets) ListTargets(ctx context.Context) ([]security.Target, error) {
	sl, err := t.sites.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list sites: %w", err)
	}
	al, err := t.apps.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list apps: %w", err)
	}
	sp, err := t.sites.ListPreviewVersions(ctx)
	if err != nil {
		return nil, fmt.Errorf("list site previews: %w", err)
	}
	ap, err := t.apps.ListPreviewVersions(ctx)
	if err != nil {
		return nil, fmt.Errorf("list app previews: %w", err)
	}
	out := make([]security.Target, 0, len(sl)+len(al)+len(sp)+len(ap))
	siteTargets := make(map[string]security.Target, len(sl))
	for _, s := range sl {
		tg := security.Target{Kind: lockfile.KindSite, ID: s.ID, Name: s.Name, HostIDs: s.HostIDs}
		if s.Active != nil {
			tg.VersionID = s.Active.ID
			tg.VersionLabel = versionLabel(s.Active.Number, s.Active.Label)
			tg.Dir = filepath.Join(t.sitesDir, s.ID, "versions", s.Active.ID)
		}
		out = append(out, tg)
		siteTargets[s.ID] = tg
	}
	layout := apps.Layout{AppsDir: t.appsDir}
	appTargets := make(map[string]security.Target, len(al))
	for _, a := range al {
		tg := security.Target{Kind: lockfile.KindApp, ID: a.ID, Name: a.Name, HostIDs: a.HostIDs}
		if a.Active != nil {
			tg.VersionID = a.Active.ID
			tg.VersionLabel = versionLabel(a.Active.Number, a.Active.Label)
			tg.Dir = filepath.Join(layout.VersionDir(a.ID, a.Active.ID), "app")
		}
		out = append(out, tg)
		appTargets[a.ID] = tg
	}
	// A preview is a target of its own with the name and hosts of its site or app.
	for _, p := range sp {
		if parent, ok := siteTargets[p.TargetID]; ok {
			out = append(out, security.Target{Kind: lockfile.KindSite, ID: p.TargetID, Name: parent.Name, Preview: p.Slug,
				VersionID: p.VersionID, VersionLabel: p.VersionLabel, HostIDs: parent.HostIDs,
				Dir: filepath.Join(t.sitesDir, p.TargetID, "versions", p.VersionID)})
		}
	}
	for _, p := range ap {
		if parent, ok := appTargets[p.TargetID]; ok {
			out = append(out, security.Target{Kind: lockfile.KindApp, ID: p.TargetID, Name: parent.Name, Preview: p.Slug,
				VersionID: p.VersionID, VersionLabel: p.VersionLabel, HostIDs: parent.HostIDs,
				Dir: filepath.Join(layout.PreviewDirs(p.TargetID, p.Slug, p.VersionID).Version, "app")})
		}
	}
	return out, nil
}

// logSecurityReady logs whether scanning runs (NPME_SECURITY_SCAN and the stored setting). Unreadable stored settings
// turn scanning off (stored_invalid=true) until valid settings are saved.
func logSecurityReady(ctx context.Context, secSvc *security.Service, envOn bool, log *slog.Logger) {
	if !envOn {
		log.Info("security scanning turned off by NPME_SECURITY_SCAN")
	}
	set, invalid, err := secSvc.Settings(ctx)
	if err != nil {
		log.Error("security scanning: load settings", "error", err)
		return
	}
	log.Info("security scanning ready", "enabled", envOn && set.Enabled, "stored_invalid", invalid)
}
