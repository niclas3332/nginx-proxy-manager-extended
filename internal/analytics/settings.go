package analytics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// settingsKey is the config kv key of the global analytics settings.
const settingsKey = "analytics_settings"

// Settings are the global analytics settings (config kv key analytics_settings).
type Settings struct {
	Privacy          string `json:"privacy"`
	AnonymizeDays    int    `json:"anonymize_days"`
	RawRetentionDays int    `json:"raw_retention_days"`
	Bots             string `json:"bots"` // store | drop
	// Hide are the traffic classes the default analytics answers leave out (stored settings without hide get the
	// defaults: all true).
	Hide HideSettings `json:"hide"`
	// OwnExtra are further own addresses (CIDRs, canonical) and host names (resolved through the host watcher, owner
	// analytics.own) besides the scanner's never-block set: at most 100 entries, at most 20 host names.
	OwnExtra []string `json:"own_extra"`
}

// HideSettings are the traffic classes hidden by default: own (TrafficOwn), special (TrafficSpecial: loopback and
// private ranges) and checks (TrafficCheck: npme's uptime and app health checks).
type HideSettings struct {
	Own     bool `json:"own"`
	Special bool `json:"special"`
	Checks  bool `json:"checks"`
}

// Limits of Settings.OwnExtra.
const (
	MaxOwnExtra      = 100
	MaxOwnExtraHosts = 20
)

// DefaultSettings returns the settings used until an admin saves others.
func DefaultSettings() Settings {
	return Settings{Privacy: "anonymize_after", AnonymizeDays: 7, RawRetentionDays: 30, Bots: "store",
		Hide: HideSettings{Own: true, Special: true, Checks: true}, OwnExtra: []string{}}
}

// Validate checks all fields. Errors are *hosts.ValidationError with the JSON key as field name.
func (s Settings) Validate() error {
	if !slices.Contains(hosts.PrivacyLevels, s.Privacy) {
		return &hosts.ValidationError{Field: "privacy", Reason: fmt.Sprintf("must be one of %v", hosts.PrivacyLevels)}
	}
	if s.AnonymizeDays < 1 || s.AnonymizeDays > 3650 {
		return &hosts.ValidationError{Field: "anonymize_days", Reason: "must be between 1 and 3650"}
	}
	if s.RawRetentionDays < 1 || s.RawRetentionDays > 3650 {
		return &hosts.ValidationError{Field: "raw_retention_days", Reason: "must be between 1 and 3650"}
	}
	if s.Bots != "store" && s.Bots != "drop" {
		return &hosts.ValidationError{Field: "bots", Reason: "must be store or drop"}
	}
	if _, err := NormalizeOwnExtra(s.OwnExtra); err != nil {
		return err
	}
	return nil
}

// ErrInvalidSettings: the stored settings do not parse or validate.
var ErrInvalidSettings = errors.New("stored analytics settings are invalid")

// LoadSettings reads the settings from the config store. A missing key gives
// DefaultSettings; stored settings that do not parse or validate are an
// ErrInvalidSettings error.
func LoadSettings(ctx context.Context, st *store.Store) (Settings, error) {
	v, ok, err := st.KVGet(ctx, settingsKey)
	if err != nil {
		return Settings{}, fmt.Errorf("read analytics settings: %w", err)
	}
	if !ok {
		return DefaultSettings(), nil
	}
	s := DefaultSettings()
	if err := json.Unmarshal([]byte(v), &s); err != nil {
		return Settings{}, fmt.Errorf("%w: %w", ErrInvalidSettings, err)
	}
	if err := s.Validate(); err != nil {
		return Settings{}, fmt.Errorf("%w: %w", ErrInvalidSettings, err)
	}
	s.OwnExtra, _ = NormalizeOwnExtra(s.OwnExtra) // valid: the error was checked by Validate
	return s, nil
}

// SaveSettings stores s in the config store. It does not validate s.
func SaveSettings(ctx context.Context, st *store.Store, s Settings) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := st.KVSet(ctx, settingsKey, string(b)); err != nil {
		return fmt.Errorf("save analytics settings: %w", err)
	}
	return nil
}
