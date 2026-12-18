package sites

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// settingsKey is the kv key of the sites settings.
const settingsKey = "sites.settings"

// MaxQuotaMB is the largest sites quota (10 TiB).
const MaxQuotaMB = 10 << 20

// Settings are the instance-wide sites settings (kv sites.settings).
type Settings struct {
	// QuotaMB limits the extracted size of all stored site versions (previews included) in MiB; 0 = no limit.
	QuotaMB int `json:"sites_quota_mb"`
}

func (st Settings) Validate() error {
	if st.QuotaMB < 0 || st.QuotaMB > MaxQuotaMB {
		return &hosts.ValidationError{Field: "sites_quota_mb", Reason: fmt.Sprintf("must be between 0 (no limit) and %d", MaxQuotaMB)}
	}
	return nil
}

// QuotaError is a deploy that would make the stored site versions larger than sites_quota_mb. It matches
// ErrStorageFull (507 storage_full).
type QuotaError struct {
	NeedBytes, UsedBytes, QuotaBytes int64
}

func (e *QuotaError) Error() string {
	return fmt.Sprintf("the new version (%s) does not fit in the sites quota of %s: %s are in use",
		mib(e.NeedBytes), mib(e.QuotaBytes), mib(e.UsedBytes))
}

func (e *QuotaError) Unwrap() error { return ErrStorageFull }

func mib(b int64) string { return fmt.Sprintf("%.1f MiB", float64(b)/(1<<20)) }

// Settings returns the stored settings; a missing key gives the defaults (no quota).
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	v, ok, err := s.st.KVGet(ctx, settingsKey)
	if err != nil || !ok {
		return Settings{}, err
	}
	var st Settings
	if err := json.Unmarshal([]byte(v), &st); err != nil {
		return Settings{}, fmt.Errorf("sites settings: %w", err)
	}
	return st, nil
}

// UpdateSettings validates and stores the settings (audit settings.sites_updated); dryRun only validates. A lower
// quota removes nothing: the next deploy that does not fit is refused.
func (s *Service) UpdateSettings(ctx context.Context, a Actor, in Settings, dryRun bool) (Settings, error) {
	if err := in.Validate(); err != nil {
		return Settings{}, err
	}
	if dryRun {
		return in, nil
	}
	before, err := s.Settings(ctx)
	if err != nil {
		before = Settings{}
	}
	b, err := json.Marshal(in)
	if err != nil {
		return Settings{}, err
	}
	if err := s.st.KVSet(ctx, settingsKey, string(b)); err != nil {
		return Settings{}, err
	}
	if s.audit != nil {
		if err := s.audit.Record(context.WithoutCancel(ctx), a.Principal, a.IP, "settings.sites_updated", "sites_settings", "",
			map[string]any{"before": before, "after": in}); err != nil {
			s.log.Error("writing audit entry failed", "action", "settings.sites_updated", "error", err)
		}
	}
	return in, nil
}

// checkQuota refuses a new version v of site when the stored versions would then be larger than the quota. It counts
// what the deploy's prune frees (versions beyond keep_versions that are neither active nor previous afterwards). The
// real deploy calls it under the site's short mutex and quotaMu; s.st.DB is used, so no transaction may be open.
func (s *Service) checkQuota(ctx context.Context, site Site, v Version, activate bool) error {
	st, err := s.Settings(ctx)
	if err != nil {
		s.log.Warn("reading the sites settings failed; the quota is not checked", "error", err)
		return nil
	}
	if st.QuotaMB == 0 {
		return nil
	}
	vs, err := s.repo.Versions(ctx, s.st.DB, site.ID) // newest first
	if err != nil {
		return err
	}
	active, previous := site.ActiveVersionID, site.PreviousVersionID
	if activate {
		active, previous = v.ID, site.ActiveVersionID
	}
	var freed int64
	kept := 0
	if v.PreviewSlug == "" {
		kept = 1 // the new version is the newest regular version
	}
	for _, o := range vs {
		if o.PreviewSlug != "" {
			continue
		}
		kept++
		if kept > site.KeepVersions && o.ID != active && o.ID != previous {
			freed += o.SizeBytes
		}
	}
	used, quota := s.storage.Load(), int64(st.QuotaMB)<<20
	if used+v.SizeBytes-freed > quota {
		return &QuotaError{NeedBytes: v.SizeBytes, UsedBytes: used, QuotaBytes: quota}
	}
	return nil
}
