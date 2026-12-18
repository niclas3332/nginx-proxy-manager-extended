// Package builds stores git sources, their branches, builds and previews, and runs git builds (P14).
package builds

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/gitsrc"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// TargetKind is what a git source deploys to.
type TargetKind string

const (
	TargetSite TargetKind = "site"
	TargetApp  TargetKind = "app"
)

// Auth kinds of a source (Ruling 3).
const (
	AuthNone   = "none"
	AuthSSHKey = "ssh_key"
	AuthToken  = "token"
)

// Overrides replace detected build fields. nil = detect; a pointer to "" means "none" for commands.
type Overrides struct {
	RootDir               *string `json:"root_dir,omitempty"`
	Framework             *string `json:"framework,omitempty"`
	PackageManager        *string `json:"package_manager,omitempty"`
	PackageManagerVersion *string `json:"package_manager_version,omitempty"`
	NodeVersion           *string `json:"node_version,omitempty"`
	InstallCommand        *string `json:"install_command,omitempty"`
	BuildCommand          *string `json:"build_command,omitempty"`
	OutputDir             *string `json:"output_dir,omitempty"`
	StartCommand          *string `json:"start_command,omitempty"`
}

// PreviewSettings are the preview rules of a source (Ruling 17).
type PreviewSettings struct {
	Enabled  bool     `json:"enabled"`
	Branches []string `json:"branches"`
	Max      int      `json:"max"`
	TTLDays  int      `json:"ttl_days"`
}

// Source is one git source. SSHSeed, Token, WebhookSecret and BuildEnv are opened (stored sealed).
type Source struct {
	ID                                                           string
	TargetKind                                                   TargetKind
	TargetID                                                     string
	Enabled                                                      bool
	RepoURL, AuthKind, SSHPublic, TokenUsername, HostKey, Branch string
	SSHSeed                                                      []byte
	Token                                                        string
	AutoDeploy, AutoInstallRuntime                               bool
	Submodules, LFS                                              bool // fetch options (P18): resolve submodules, fetch Git LFS objects
	PollIntervalSeconds                                          int
	WebhookID, WebhookSecret                                     string // WebhookSecret "" = webhook off
	Build                                                        Overrides
	BuildEnv                                                     []apps.EnvVar
	Previews                                                     PreviewSettings
	BuildUID, NextNumber                                         int // BuildUID 0 = app source
	NextPollAt                                                   time.Time
	PollNow                                                      bool
	PollFailures                                                 int
	LastPollAt                                                   time.Time
	LastPollError                                                string
	CreatedAt, UpdatedAt                                         time.Time
}

// Branch states.
const (
	BranchSkippedLimit = "skipped_limit"
	BranchGone         = "gone"
)

// Branch is one remote branch of a source. Status "" | "skipped_limit" | "gone".
type Branch struct {
	SourceID, Name, HeadSHA, BuiltSHA, PreviewSlug, Status string
	SeenAt, UpdatedAt                                      time.Time
}

// Status is the state of a build.
type Status string

const (
	StatusQueued     Status = "queued"
	StatusRunning    Status = "running"
	StatusSucceeded  Status = "succeeded"
	StatusFailed     Status = "failed"
	StatusCancelled  Status = "cancelled"
	StatusSuperseded Status = "superseded"
)

// Stage is the step a build is in or failed at.
type Stage string

const (
	StageQueued  Stage = "queued"
	StageFetch   Stage = "fetch"
	StagePrepare Stage = "prepare"
	StageRuntime Stage = "runtime"
	StageInstall Stage = "install"
	StageBuild   Stage = "build"
	StagePackage Stage = "package"
	StageDeploy  Stage = "deploy"
	StageDone    Stage = "done"
)

// Build triggers.
const (
	TriggerPoll    = "poll"
	TriggerWebhook = "webhook"
	TriggerManual  = "manual"
	TriggerRestart = "restart"
)

// Plan is the build plan of a commit (detected by Detect, Task 5), stored as JSON on the build.
type Plan struct {
	RootDir               string   `json:"root_dir"`
	Framework             string   `json:"framework"`
	Output                string   `json:"output"` // "static" | "server"
	PackageManager        string   `json:"package_manager"`
	PackageManagerVersion string   `json:"package_manager_version"`
	NodeSpec              string   `json:"node_spec"`
	NodeSource            string   `json:"node_source"`
	NodeVersion           string   `json:"node_version"`
	Composer              bool     `json:"composer"`
	InstallDir            string   `json:"install_dir"`
	InstallCommand        string   `json:"install_command"`
	BuildCommand          string   `json:"build_command"`
	OutputDir             string   `json:"output_dir"`
	StartCommand          string   `json:"start_command"`
	Notes                 []string `json:"notes,omitempty"`
}

// Build is one git build. Zero times mean "not yet".
type Build struct {
	ID, SourceID        string
	TargetKind          TargetKind
	TargetID            string
	Number              int
	Branch, PreviewSlug string // PreviewSlug "" = production build
	Commit              gitsrc.CommitInfo
	Trigger             string
	Status              Status
	Stage               Stage
	Error               string
	Plan                *Plan
	VersionID           string
	LogBytes            int64
	CreatedBy           string
	QueuedAt, StartedAt time.Time
	FinishedAt          time.Time
}

// Settings are the instance-wide build limits (kv "builds.settings").
type Settings struct {
	TimeoutMinutes int `json:"timeout_minutes"`
	WorkspaceMaxMB int `json:"workspace_max_mb"`
	CacheMaxMB     int `json:"cache_max_mb"`
	RepoMaxMB      int `json:"repo_max_mb"`
}

// DefaultSettings returns the defaults of Rulings 7 and 12.
func DefaultSettings() Settings {
	return Settings{TimeoutMinutes: 30, WorkspaceMaxMB: 4096, CacheMaxMB: 2048, RepoMaxMB: 1024}
}

const (
	BuildUIDBase  = 210000 // site build uid = gid = BuildUIDBase + slot
	MaxBuildSlots = 4999
	// PreviewBuildUIDOffset: the preview builds of a site source run as BuildUID + this (215001–219999, P14-U), so a
	// preview build never writes what a production build of the source reads.
	PreviewBuildUIDOffset = 5000
	MaxBranchesPerSource  = 200
	BuildsKeptPerSource   = 100
)

var (
	ErrNotFound        = errors.New("git source not found")
	ErrBuildNotFound   = errors.New("build not found")
	ErrPreviewNotFound = errors.New("preview not found")
	ErrSourceExists    = errors.New("this target already has a git source")
	ErrNotCancellable  = errors.New("the build has already finished")
	ErrQueueFull       = errors.New("too many queued builds")
)

func invalid(field, reason string) error { return &hosts.ValidationError{Field: field, Reason: reason} }

// hasControl reports whether s has a control character (including newlines).
func hasControl(s string) bool {
	return strings.IndexFunc(s, unicode.IsControl) >= 0
}

// validText checks a one-line text field: valid UTF-8, no control characters, at most max runes.
func validText(field, s string, max int) error {
	if !utf8.ValidString(s) || hasControl(s) {
		return invalid(field, "must be one line without control characters")
	}
	if utf8.RuneCountInString(s) > max {
		return invalid(field, fmt.Sprintf("must be at most %d characters", max))
	}
	return nil
}

// validDir checks a folder relative to the repository root: no leading "/", no "..", at most 200 characters.
func validDir(field, s string) error {
	if err := validText(field, s, 200); err != nil {
		return err
	}
	if s == "" {
		return nil
	}
	if strings.HasPrefix(s, "/") || strings.Contains(s, `\`) {
		return invalid(field, "must be a folder relative to the repository root")
	}
	for _, part := range strings.Split(s, "/") {
		if part == ".." {
			return invalid(field, `must not contain ".."`)
		}
	}
	return nil
}

var packageManagers = map[string]bool{"npm": true, "pnpm": true, "yarn": true, "yarn-berry": true, "bun": true, "none": true}

// Validate checks set overrides: RootDir/OutputDir relative without "..", ≤ 200 characters; commands one line
// ≤ 1000 characters without control characters; other fields one line ≤ 100 characters. Errors are
// *hosts.ValidationError.
func (o *Overrides) Validate() error {
	dirs := []struct {
		field string
		v     *string
	}{{"build.root_dir", o.RootDir}, {"build.output_dir", o.OutputDir}}
	for _, d := range dirs {
		if d.v != nil {
			if err := validDir(d.field, *d.v); err != nil {
				return err
			}
		}
	}
	cmds := []struct {
		field string
		v     *string
	}{{"build.install_command", o.InstallCommand}, {"build.build_command", o.BuildCommand}, {"build.start_command", o.StartCommand}}
	for _, c := range cmds {
		if c.v != nil {
			if err := validText(c.field, *c.v, 1000); err != nil {
				return err
			}
		}
	}
	short := []struct {
		field string
		v     *string
	}{{"build.framework", o.Framework}, {"build.package_manager", o.PackageManager},
		{"build.package_manager_version", o.PackageManagerVersion}, {"build.node_version", o.NodeVersion}}
	for _, f := range short {
		if f.v != nil {
			if err := validText(f.field, *f.v, 100); err != nil {
				return err
			}
		}
	}
	if o.PackageManager != nil && *o.PackageManager != "" && !packageManagers[*o.PackageManager] {
		return invalid("build.package_manager", "must be one of npm, pnpm, yarn, yarn-berry, bun, none")
	}
	return nil
}

const maxBranchPatterns = 50

// Normalize fills defaults and checks ranges (Ruling 17): branches default ["*"] (≤ 50 patterns, each one line
// ≤ 200 characters), max for sites default 10 (1–50), for apps default 2 (1–5), ttl_days default 14 (1–365).
// A zero Max or TTLDays means "default". Errors are *hosts.ValidationError.
func (p *PreviewSettings) Normalize(kind TargetKind) error {
	def, hi := 10, 50
	if kind == TargetApp {
		def, hi = 2, 5
	}
	if len(p.Branches) == 0 {
		p.Branches = []string{"*"}
	}
	if len(p.Branches) > maxBranchPatterns {
		return invalid("previews.branches", fmt.Sprintf("at most %d patterns", maxBranchPatterns))
	}
	for _, b := range p.Branches {
		if b == "" {
			return invalid("previews.branches", "patterns must not be empty")
		}
		if err := validText("previews.branches", b, 200); err != nil {
			return err
		}
	}
	if p.Max == 0 {
		p.Max = def
	}
	if p.Max < 1 || p.Max > hi {
		return invalid("previews.max", fmt.Sprintf("must be between 1 and %d", hi))
	}
	if p.TTLDays == 0 {
		p.TTLDays = 14
	}
	if p.TTLDays < 1 || p.TTLDays > 365 {
		return invalid("previews.ttl_days", "must be between 1 and 365")
	}
	return nil
}

// Validate checks the build settings: timeout_minutes 1–180, workspace_max_mb 512–65536, cache_max_mb 0–65536
// (0 = no cache), repo_max_mb 64–16384. Errors are *hosts.ValidationError.
func (s Settings) Validate() error {
	switch {
	case s.TimeoutMinutes < 1 || s.TimeoutMinutes > 180:
		return invalid("timeout_minutes", "must be between 1 and 180")
	case s.WorkspaceMaxMB < 512 || s.WorkspaceMaxMB > 65536:
		return invalid("workspace_max_mb", "must be between 512 and 65536")
	case s.CacheMaxMB < 0 || s.CacheMaxMB > 65536:
		return invalid("cache_max_mb", "must be between 0 and 65536")
	case s.RepoMaxMB < 64 || s.RepoMaxMB > 16384:
		return invalid("repo_max_mb", "must be between 64 and 16384")
	}
	return nil
}
