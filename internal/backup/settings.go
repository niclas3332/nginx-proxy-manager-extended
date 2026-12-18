package backup

import (
	"errors"
	"fmt"
	"regexp"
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
	return nil
}

// State is what the last backups did (kv backup.state).
type State struct {
	LastSuccessAt time.Time `json:"last_success_at"`
	LastAttemptAt time.Time `json:"last_attempt_at"`
	LastName      string    `json:"last_name"`
	LastError     string    `json:"last_error"`
	LastSizeBytes int64     `json:"last_size_bytes"`
}
