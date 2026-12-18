// Package security stores package inventories and vulnerability findings of hosted sites and apps.
package security

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/osv"
)

// Target is a site or app, or a preview of one, that can be scanned (from Targets.ListTargets).
type Target struct {
	Kind, ID, Name          string // ID and Name of the site or app (also for a preview)
	Preview                 string // slug of the preview; "" = production
	VersionID, VersionLabel string // "" = no active version
	Dir                     string // version root for FindDir
	HostIDs                 []string
}

// storeID is the target_id of the target's rows in sec_targets and sec_findings.
func (t Target) storeID() string { return PreviewKey(t.ID, t.Preview) }

// PreviewKey is the stored target ID of preview slug of target id: "<id>:<slug>" (id when slug is empty). Site and
// app IDs are UUIDs, so they never hold ":".
func PreviewKey(id, slug string) string {
	if slug == "" {
		return id
	}
	return id + ":" + slug
}

// SplitKey splits a stored target ID into the target ID and the preview slug ("" = production).
func SplitKey(key string) (id, slug string) {
	id, slug, _ = strings.Cut(key, ":")
	return id, slug
}

type Targets interface {
	ListTargets(ctx context.Context) ([]Target, error)
}

// Status is the scan state of a target.
type Status string

const (
	StatusPending    Status = "pending"
	StatusOK         Status = "ok"
	StatusNoVersion  Status = "no_version"
	StatusNoLockfile Status = "no_lockfile"
	StatusFailed     Status = "failed"
	StatusDisabled   Status = "disabled"
)

type TargetState struct {
	Kind, ID, VersionID                   string
	Status                                Status
	Packages                              int
	Note                                  string
	LastScanAt, LastSuccessAt, NextScanAt time.Time
	Failures                              int
	LastError                             string
}

type StoredInventory struct {
	Kind, TargetID, VersionID, Origin string
	lockfile.Inventory
	CreatedAt time.Time
}

type Finding struct {
	ID, TargetKind, TargetID, Ecosystem, Package, VulnID string
	Preview                                              string // slug of the preview; "" = production
	Versions, Aliases, Lockfiles                         []string
	Summary, Severity                                    string
	Score                                                float64
	FixedVersion                                         string
	Malicious, Dev                                       bool
	PublishedAt, FirstSeenAt, LastSeenAt, ResolvedAt     time.Time
	// Usage is the import check of the package (lockfile.Usage*), read from the inventory of the version the target
	// was last scanned with; not stored with the finding.
	Usage string
}

type FindingFilter struct {
	Kind, TargetID, MinSeverity, Status string // Status: open|resolved|all (empty = open)
	Package                             string // case-insensitive part of the package name
	IncludeDev                          bool
	Previews                            bool   // also findings of previews (TargetID matches their target too)
	Usage                               string // only findings with this usage (lockfile.Usage*); "" = all
	Limit                               int
	Allow                               func(kind, id string) bool // nil = all
	// UsageOf sets Finding.Usage before the Usage filter (set by the service).
	UsageOf func(Finding) string
}

// CachedVuln is a stored OSV record.
type CachedVuln struct {
	ID, Modified string
	Vuln         osv.Vuln
	FetchedAt    time.Time
}

type Settings struct {
	Enabled          bool     `json:"enabled"`
	EventMinSeverity string   `json:"event_min_severity"`
	EventDev         bool     `json:"event_dev"`
	ExcludePackages  []string `json:"exclude_packages"`
}

func DefaultSettings() Settings {
	return Settings{Enabled: true, EventMinSeverity: "high", ExcludePackages: []string{}}
}

func (s Settings) Validate() error {
	switch s.EventMinSeverity {
	case "low", "medium", "high", "critical":
	default:
		return &hosts.ValidationError{Field: "event_min_severity", Reason: "must be low, medium, high or critical"}
	}
	if len(s.ExcludePackages) > 50 {
		return &hosts.ValidationError{Field: "exclude_packages", Reason: "at most 50 patterns"}
	}
	for i, p := range s.ExcludePackages {
		if len(p) < 1 || len(p) > 200 {
			return &hosts.ValidationError{Field: "exclude_packages", Reason: fmt.Sprintf("entry %d: 1 to 200 characters", i)}
		}
		if _, err := path.Match(p, ""); err != nil {
			return &hosts.ValidationError{Field: "exclude_packages", Reason: fmt.Sprintf("entry %d: invalid pattern", i)}
		}
	}
	return nil
}

// SeverityRank orders severities; unknown counts as medium.
func SeverityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium", "unknown":
		return 2
	case "low":
		return 1
	}
	return 0
}

var ErrFindingNotFound = errors.New("finding not found")
