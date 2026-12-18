// Package sites stores static sites, their versions and release sources.
package sites

import (
	"errors"
	"regexp"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// Source says how a version arrived.
type Source string

const (
	SourceUpload    Source = "upload"
	SourceUploadURL Source = "upload_url"
	SourcePush      Source = "push"
	SourceRelease   Source = "release"
	SourceGit       Source = "git"
)

// Site is a named static site. An empty ActiveVersionID or PreviousVersionID means none.
type Site struct {
	ID, Name                           string
	KeepVersions                       int
	ActiveVersionID, PreviousVersionID string
	NextNumber                         int
	CreatedAt, UpdatedAt               time.Time
}

// Version is one immutable deployed copy of a site. ActivatedAt is zero when never activated.
type Version struct {
	ID, SiteID             string
	Number                 int
	Source                 Source
	SourceRef, Label       string
	Files                  int
	SizeBytes              int64
	SHA256, CreatedBy      string
	CreatedAt, ActivatedAt time.Time
	PreviewSlug            string // non-empty: a preview version (not counted by keep-N, never live unless promoted)
}

// Preview points a preview slug at a version of a site: <site>/previews/<slug>.
type Preview struct {
	SiteID, Slug, Branch, VersionID string
	UpdatedAt                       time.Time
}

// ReleaseSource is the GitHub release polling configuration and state of a site.
type ReleaseSource struct {
	SiteID                             string
	Enabled                            bool
	Repo, AssetName                    string
	IntervalMinutes                    int
	AutoActivate                       bool
	TokenSealed                        string
	ETag                               string
	LastCheckAt, NextCheckAt           time.Time
	LastResult, DeployedKey, FailedKey string
	Failures                           int
	LastError                          string
	RateLimitedUntil                   time.Time
}

var (
	ErrNotFound         = errors.New("site not found")
	ErrVersionNotFound  = errors.New("version not found")
	ErrNameTaken        = errors.New("site name already in use")
	ErrInUse            = errors.New("site is in use")
	ErrVersionActive    = errors.New("version is active")
	ErrNoPrevious       = errors.New("no previous version")
	ErrDeployInProgress = errors.New("a deploy is already running")
	ErrBusy             = errors.New("too many deploys running")
	ErrStorageFull      = errors.New("storage is full")
	ErrRateLimited      = errors.New("rate limited")
	ErrUploadURLInvalid = errors.New("upload URL is invalid")
	// ErrTooManyUploadURLs: the principal has maxUploadURLsPerPrincipal open upload URLs.
	ErrTooManyUploadURLs = errors.New("too many open upload URLs")
	ErrPreviewNotFound   = errors.New("preview not found")
)

var nameRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidateName accepts a lower-case slug of 1–63 characters that does not parse as a UUID.
func ValidateName(name string) error {
	if !nameRe.MatchString(name) {
		return &hosts.ValidationError{Field: "name", Reason: "must be 1–63 characters: lower-case letters, digits and hyphens, starting and ending with a letter or digit"}
	}
	if _, err := uuid.Parse(name); err == nil {
		return &hosts.ValidationError{Field: "name", Reason: "must not look like an ID"}
	}
	return nil
}

var slugRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidatePreviewSlug accepts a lower-case slug of 1–63 characters (it becomes a directory name).
func ValidatePreviewSlug(slug string) error {
	if !slugRe.MatchString(slug) {
		return &hosts.ValidationError{Field: "preview_slug", Reason: "must be 1–63 characters: lower-case letters, digits and hyphens, starting and ending with a letter or digit"}
	}
	return nil
}

// ValidateLabel accepts up to 200 characters of UTF-8 without control characters (empty is fine).
func ValidateLabel(label string) error {
	if !utf8.ValidString(label) || utf8.RuneCountInString(label) > 200 {
		return &hosts.ValidationError{Field: "label", Reason: "must be valid UTF-8 and at most 200 characters"}
	}
	for _, r := range label {
		if unicode.IsControl(r) {
			return &hosts.ValidationError{Field: "label", Reason: "must not contain control characters"}
		}
	}
	return nil
}

// ValidateKeep accepts 1–100 kept versions.
func ValidateKeep(n int) error {
	if n < 1 || n > 100 {
		return &hosts.ValidationError{Field: "keep_versions", Reason: "must be between 1 and 100"}
	}
	return nil
}
