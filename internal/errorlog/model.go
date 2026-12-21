package errorlog

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

// settingsKey is the config kv key of the error settings.
const settingsKey = "errors.settings"

// Settings are the spike detection and broken endpoint settings (config kv key errors.settings).
type Settings struct {
	SpikeDetection bool    `json:"spike_detection"`
	MinErrors      int     `json:"min_errors"`
	MinRatePercent int     `json:"min_rate_percent"`
	Factor         float64 `json:"factor"`
	WindowMinutes  int     `json:"window_minutes"`
	// Broken are the broken endpoint settings; absent in stored settings = DefaultBrokenSettings.
	Broken BrokenSettings `json:"broken"`
}

// DefaultSettings returns the settings used until an admin saves others.
func DefaultSettings() Settings {
	return Settings{SpikeDetection: true, MinErrors: 10, MinRatePercent: 5, Factor: 3, WindowMinutes: 5, Broken: DefaultBrokenSettings()}
}

// Validate checks all fields. Errors are *hosts.ValidationError with the JSON key as field name.
func (s Settings) Validate() error {
	if s.MinErrors < 1 || s.MinErrors > 100000 {
		return &hosts.ValidationError{Field: "min_errors", Reason: "must be between 1 and 100000"}
	}
	if s.MinRatePercent < 1 || s.MinRatePercent > 100 {
		return &hosts.ValidationError{Field: "min_rate_percent", Reason: "must be between 1 and 100"}
	}
	if !(s.Factor >= 1.5 && s.Factor <= 100) {
		return &hosts.ValidationError{Field: "factor", Reason: "must be between 1.5 and 100"}
	}
	if s.WindowMinutes < 1 || s.WindowMinutes > 60 {
		return &hosts.ValidationError{Field: "window_minutes", Reason: "must be between 1 and 60"}
	}
	return s.Broken.Validate()
}

// LoadSettings reads the settings from the config store. A missing key gives DefaultSettings; stored
// settings that do not parse or validate give DefaultSettings with invalid true.
func LoadSettings(ctx context.Context, st *store.Store) (s Settings, invalid bool, err error) {
	v, ok, err := st.KVGet(ctx, settingsKey)
	if err != nil {
		return DefaultSettings(), false, fmt.Errorf("read error settings: %w", err)
	}
	if !ok {
		return DefaultSettings(), false, nil
	}
	s = DefaultSettings()
	if json.Unmarshal([]byte(v), &s) != nil || s.Validate() != nil {
		return DefaultSettings(), true, nil
	}
	return s, false, nil
}

// SaveSettings stores s in the config store. It does not validate s.
func SaveSettings(ctx context.Context, st *store.Store, s Settings) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := st.KVSet(ctx, settingsKey, string(b)); err != nil {
		return fmt.Errorf("save error settings: %w", err)
	}
	return nil
}

// Incident is one error spike of a host (table error_incidents). Rates are basis points (1 % = 100).
type Incident struct {
	ID, HostID         string
	StartedAt, EndedAt time.Time // zero EndedAt = open
	PeakBP, BaselineBP int
	PeakAt             time.Time // end of the window with the peak rate; zero for incidents stored before migration 00019
	Errors, Requests   int64
	TopCause           string
}

// Cursor returns the list position just after i (started_at DESC, id DESC).
func (i Incident) Cursor() audit.Cursor { return audit.Cursor{TS: i.StartedAt.UnixMilli(), ID: i.ID} }

type IncidentFilter struct {
	HostIDs  []string // nil = all
	HostID   string   // "" = any
	OpenOnly bool
	Limit    int // clamped to 1..500, default 100
	Cursor   *audit.Cursor
}
