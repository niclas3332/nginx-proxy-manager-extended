package builds

import (
	"context"
	"errors"
	"strings"
	"time"
)

// BranchRemoved marks a preview branch whose preview was deleted by hand or by the TTL: it gets a preview again with
// its next new head (Ruling 17).
const BranchRemoved = "removed"

// PreviewView is one preview branch of a source. Status is the branch state (skipped_limit, gone, removed) or, for
// an active preview, the status of its newest build. VersionID is the version of its newest successful build; URLs
// are https://<slug>.<preview domain>/ of the target's preview hosts.
type PreviewView struct {
	Slug, Branch, Status, VersionID, BuildID string
	URLs                                     []string
	UpdatedAt                                time.Time
}

// Previews lists the preview branches of a source.
func (s *Service) Previews(ctx context.Context, id string) ([]PreviewView, error) {
	src, err := s.repo.GetSource(ctx, s.db(), id)
	if err != nil {
		return nil, err
	}
	rows, err := s.repo.Branches(ctx, s.db(), src.ID)
	if err != nil {
		return nil, err
	}
	builds, _, err := s.repo.ListBuilds(ctx, s.db(), BuildFilter{SourceID: src.ID, Limit: 200})
	if err != nil {
		return nil, err
	}
	_, bases, err := s.targets.HostsOf(ctx, src.TargetKind, src.TargetID)
	if err != nil {
		s.log.Warn("listing the preview hosts of a git target failed", "source", src.ID, "error", err)
	}
	out := []PreviewView{}
	for _, r := range rows {
		if r.Name == src.Branch || r.PreviewSlug == "" {
			continue
		}
		v := PreviewView{Slug: r.PreviewSlug, Branch: r.Name, Status: r.Status, UpdatedAt: r.UpdatedAt}
		for _, b := range builds { // newest first
			if b.Branch != r.Name || b.PreviewSlug != r.PreviewSlug {
				continue
			}
			if v.BuildID == "" {
				v.BuildID = b.ID
				if v.Status == "" {
					v.Status = string(b.Status)
				}
			}
			if b.Status == StatusSucceeded && v.VersionID == "" {
				v.VersionID = b.VersionID
			}
		}
		if r.Status == "" {
			for _, base := range bases {
				v.URLs = append(v.URLs, "https://"+r.PreviewSlug+"."+strings.TrimPrefix(base, "*.")+"/")
			}
		}
		out = append(out, v)
	}
	return out, nil
}

// DeletePreview deletes the preview of slug by hand: queued builds of its branch are cancelled, a running one is
// cancelled, and the branch gets a preview again with its next new head (ErrPreviewNotFound for an unknown slug).
func (s *Service) DeletePreview(ctx context.Context, a Actor, id, slug string) error {
	src, err := s.repo.GetSource(ctx, s.db(), id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	rows, err := s.repo.Branches(ctx, s.db(), src.ID)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	var row *Branch
	for i := range rows {
		r := &rows[i]
		if r.Name != src.Branch && r.PreviewSlug == slug && (r.Status == "" || r.Status == BranchGone) {
			row = r
		}
	}
	if row == nil {
		s.mu.Unlock()
		return ErrPreviewNotFound
	}
	s.cancelQueued(ctx, func(b Build) bool { return b.SourceID == src.ID && b.Branch == row.Name }, errPreviewGone)
	if s.runningBranch(src.ID, row.Name) {
		s.running.cancel(errPreviewGone)
	}
	s.mu.Unlock()
	final := BranchRemoved
	if row.Status == BranchGone {
		final = BranchGone
	}
	if err := s.dropPreview(ctx, src, *row, final); err != nil {
		return err
	}
	s.refreshStats(ctx)
	s.auditLog(ctx, a, "preview.deleted", src, map[string]any{"slug": row.PreviewSlug, "branch": row.Name})
	return nil
}

// dropPreview deletes the preview of row at the target and then updates the row: final BranchGone deletes a row that
// is still gone, BranchRemoved marks it removed (no new build until a new head). A failed delete keeps the row as it
// is, so the next sync or the hourly housekeeping tries again.
func (s *Service) dropPreview(ctx context.Context, src Source, row Branch, final string) error {
	if row.PreviewSlug != "" {
		if err := s.targets.DeletePreview(ctx, src.TargetKind, src.TargetID, row.PreviewSlug); err != nil && !errors.Is(err, ErrPreviewNotFound) {
			s.log.Warn("deleting a preview failed", "source", src.ID, "slug", row.PreviewSlug, "error", err)
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok, err := s.branch(ctx, src.ID, row.Name)
	if err != nil || !ok {
		return err
	}
	switch {
	case final == BranchGone && cur.Status == BranchGone:
		err = s.repo.DeleteBranch(ctx, s.db(), src.ID, cur.Name)
	case final == BranchRemoved && cur.PreviewSlug == row.PreviewSlug:
		cur.Status, cur.BuiltSHA = BranchRemoved, cur.HeadSHA
		err = s.repo.PutBranch(ctx, s.db(), &cur)
	}
	if err != nil {
		s.log.Warn("storing a branch failed", "source", src.ID, "branch", row.Name, "error", err)
	}
	return err
}

// expirePreviews deletes previews whose branch had no new head for ttl_days, and previews of vanished branches whose
// delete failed or waited for a build (hourly housekeeping).
func (s *Service) expirePreviews(ctx context.Context) {
	list, err := s.repo.ListSources(ctx, s.db())
	if err != nil {
		s.log.Warn("listing git sources failed", "error", err)
		return
	}
	now := s.now()
	for _, src := range list {
		ttl := src.Previews.TTLDays
		if ttl <= 0 {
			ttl = 14
		}
		type drop struct {
			row   Branch
			final string
		}
		var drops []drop
		s.mu.Lock()
		if s.isDeleting(src.ID) {
			s.mu.Unlock()
			continue
		}
		rows, err := s.repo.Branches(ctx, s.db(), src.ID)
		if err != nil {
			s.mu.Unlock()
			continue
		}
		for _, r := range rows {
			if r.Name == src.Branch || r.PreviewSlug == "" || s.runningBranch(src.ID, r.Name) {
				continue
			}
			switch {
			case r.Status == BranchGone:
				drops = append(drops, drop{r, BranchGone})
			case r.Status == "" && now.Sub(r.SeenAt) > time.Duration(ttl)*24*time.Hour:
				s.cancelQueued(ctx, func(b Build) bool { return b.SourceID == src.ID && b.Branch == r.Name }, errPreviewGone)
				drops = append(drops, drop{r, BranchRemoved})
			}
		}
		s.mu.Unlock()
		for _, d := range drops {
			_ = s.dropPreview(ctx, src, d.row, d.final)
		}
	}
}
