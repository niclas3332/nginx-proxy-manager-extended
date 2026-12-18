package backup

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// SettingsKey is the kv key of the backup settings.
const SettingsKey = "backup.settings"

// ErrInvalidSettings wraps every settings validation error; the text names the field.
var ErrInvalidSettings = errors.New("backup: invalid settings")

// Settings is the backup schedule (Ruling 13).
type Settings struct {
	Schedule         string `json:"schedule"` // off | daily | weekly
	Time             string `json:"time"`     // HH:MM in time.Local
	Weekday          int    `json:"weekday"`  // 0-6, Sunday = 0, weekly only
	Keep             int    `json:"keep"`     // newest scheduled backups to keep, 1-365
	IncludeAnalytics bool   `json:"include_analytics"`
	// IncludeApps: scheduled backups include the app files (active and previous version, data folder). Ignored
	// outside apps mode (P18).
	IncludeApps bool `json:"include_apps"`
	// Remote is where every manual and scheduled backup is copied after it was written (P18). Its secrets are
	// stored sealed in kv backup.remote_secret, never here.
	Remote RemoteSettings `json:"remote"`
}

// Remote target types.
const (
	RemoteOff  = "off"
	RemoteS3   = "s3"
	RemoteSFTP = "sftp"
)

// RemoteSettings is the remote target of the backups. Type "" counts as off. S3 uses Endpoint (host[:port], https
// unless Insecure), Region, Bucket, Prefix, AccessKeyID and PathStyle; SFTP uses Host, Port, User, Path and HostKey
// (the SHA-256 fingerprint "SHA256:…" of the server's host key, pinned: the connection test shows it).
type RemoteSettings struct {
	Type        string `json:"type"`
	Endpoint    string `json:"endpoint,omitempty"`
	Region      string `json:"region,omitempty"`
	Bucket      string `json:"bucket,omitempty"`
	Prefix      string `json:"prefix,omitempty"`
	AccessKeyID string `json:"access_key_id,omitempty"`
	PathStyle   bool   `json:"path_style,omitempty"`
	Insecure    bool   `json:"insecure,omitempty"` // S3 over plain http (a local MinIO)
	Host        string `json:"host,omitempty"`
	Port        int    `json:"port,omitempty"`
	User        string `json:"user,omitempty"`
	Path        string `json:"path,omitempty"`
	HostKey     string `json:"host_key,omitempty"`
}

// On reports whether a remote target is set.
func (r RemoteSettings) On() bool { return r.Type == RemoteS3 || r.Type == RemoteSFTP }

// RemoteSecrets are the sealed secrets of the remote target (AAD backup_remote): the S3 secret key, the SFTP
// password or private key (PEM). They are never returned.
type RemoteSecrets struct {
	SecretKey  string `json:"secret_key,omitempty"`
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
}

var (
	bucketRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	hostKeyRe = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}=?$`)
	userRe    = regexp.MustCompile(`^[A-Za-z0-9._-][A-Za-z0-9._@-]{0,63}$`)
)

// Validate checks the remote fields of its type (fields of the other type are ignored).
func (r RemoteSettings) Validate() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: remote.%s", ErrInvalidSettings, fmt.Sprintf(format, a...))
	}
	text := func(s string, n int) bool { return len(s) <= n && !strings.ContainsAny(s, "\x00\r\n") }
	switch r.Type {
	case "", RemoteOff:
		return nil
	case RemoteS3:
		if r.Endpoint == "" || !text(r.Endpoint, 253) || strings.Contains(r.Endpoint, "/") {
			return bad("endpoint must be a host name with an optional port, without scheme or path (s3.example.com)")
		}
		if _, err := url.Parse("https://" + r.Endpoint); err != nil {
			return bad("endpoint is not a valid host")
		}
		if !bucketRe.MatchString(r.Bucket) {
			return bad("bucket must be a valid S3 bucket name")
		}
		if !text(r.Region, 64) || !text(r.AccessKeyID, 256) || r.AccessKeyID == "" {
			return bad("access_key_id is required (region at most 64 characters)")
		}
		if !text(r.Prefix, 512) || strings.HasPrefix(r.Prefix, "/") || strings.Contains(r.Prefix, "..") {
			return bad("prefix must be relative, without \"..\"")
		}
	case RemoteSFTP:
		if r.Host == "" || !text(r.Host, 253) || strings.ContainsAny(r.Host, "/ @") || net.ParseIP(strings.Trim(r.Host, "[]")) == nil && strings.Contains(r.Host, ":") {
			return bad("host must be a host name or an IP address")
		}
		if r.Port < 0 || r.Port > 65535 {
			return bad("port must be 1-65535 (0 = 22)")
		}
		if !userRe.MatchString(r.User) {
			return bad("user is required")
		}
		if r.Path == "" || !text(r.Path, 1024) || strings.Contains(r.Path, "..") {
			return bad("path is required, without \"..\"")
		}
		if !hostKeyRe.MatchString(r.HostKey) {
			return bad("host_key must be the server's SHA256 fingerprint: test the connection and confirm the shown key")
		}
	default:
		return bad("type must be off, s3 or sftp")
	}
	return nil
}

// DefaultSettings is daily at 03:30, keep 7, without analytics.
func DefaultSettings() Settings {
	return Settings{Schedule: "daily", Time: "03:30", Weekday: 0, Keep: 7}
}

var timeRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// Validate checks every field; the error names the field.
func (s Settings) Validate() error {
	switch s.Schedule {
	case "off", "daily", "weekly":
	default:
		return fmt.Errorf("%w: schedule must be off, daily or weekly", ErrInvalidSettings)
	}
	if !timeRe.MatchString(s.Time) {
		return fmt.Errorf("%w: time must be HH:MM (00:00-23:59)", ErrInvalidSettings)
	}
	if s.Weekday < 0 || s.Weekday > 6 {
		return fmt.Errorf("%w: weekday must be 0-6 (Sunday = 0)", ErrInvalidSettings)
	}
	if s.Keep < 1 || s.Keep > 365 {
		return fmt.Errorf("%w: keep must be 1-365", ErrInvalidSettings)
	}
	return s.Remote.Validate()
}

// State is what the last backups did (kv backup.state).
type State struct {
	LastSuccessAt time.Time `json:"last_success_at"`
	LastAttemptAt time.Time `json:"last_attempt_at"`
	LastName      string    `json:"last_name"`
	LastError     string    `json:"last_error"`
	LastSizeBytes int64     `json:"last_size_bytes"`
	// LastUploadAt and LastUploadError are the last copy to the remote target (P18).
	LastUploadAt    time.Time `json:"last_upload_at,omitzero"`
	LastUploadError string    `json:"last_upload_error,omitempty"`
}
