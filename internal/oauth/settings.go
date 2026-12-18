package oauth

import (
	"context"
	"encoding/json"
	"fmt"
)

const settingsKey = "oauth.settings"

// Settings is the stored OAuth configuration (kv oauth.settings, Ruling 22).
type Settings struct {
	Enabled                 bool `json:"enabled"`
	DynamicRegistration     bool `json:"dynamic_registration"`
	ClientMetadataDocuments bool `json:"client_metadata_documents"`
}

func defaultSettings() Settings {
	return Settings{Enabled: true, DynamicRegistration: true, ClientMetadataDocuments: true}
}

// Settings returns the stored settings; without a stored value all three are on. A stored value that cannot be
// read is an error (Enabled then reports false, so nothing is accepted until a save repairs it).
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	v := defaultSettings()
	raw, ok, err := s.st.KVGet(ctx, settingsKey)
	if err != nil || !ok {
		return v, err
	}
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return Settings{}, fmt.Errorf("oauth: stored settings: %w", err)
	}
	return v, nil
}

// SetSettings stores v and returns the settings before (all off when the stored value could not be read).
func (s *Service) SetSettings(ctx context.Context, v Settings) (before Settings, err error) {
	before, _ = s.Settings(ctx)
	b, err := json.Marshal(v)
	if err != nil {
		return before, err
	}
	return before, s.st.KVSet(ctx, settingsKey, string(b))
}

// Enabled reports whether OAuth is on; a settings read error counts as off.
func (s *Service) Enabled(ctx context.Context) bool {
	v, err := s.Settings(ctx)
	return err == nil && v.Enabled
}
