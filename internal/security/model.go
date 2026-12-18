// Package security stores package inventories and vulnerability findings of hosted sites and apps.
package security

import (
	"context"
	"errors"
	"fmt"
	"path"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/osv"
)

// Target is a site or app that can be scanned (from Targets.ListTargets).
type Target struct {
	Kind, ID, Name          string
	VersionID, VersionLabel string // "" = no active version
	Dir                     string // version root for FindDir
	HostIDs                 []string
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
	Versions, Aliases, Lockfiles                         []string
	Summary, Severity                                    string
	Score                                                float64
	FixedVersion                                         string
	Malicious, Dev                                       bool
	PublishedAt, FirstSeenAt, LastSeenAt, ResolvedAt     time.Time
}

type FindingFilter struct {
	Kind, TargetID, MinSeverity, Status string // Status: open|resolved|all (empty = open)
	Package                             string // case-insensitive part of the package name
	IncludeDev                          bool
	Limit                               int
	Allow                               func(kind, id string) bool // nil = all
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
