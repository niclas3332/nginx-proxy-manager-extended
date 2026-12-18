package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// MaxCORSOrigins caps mcp_cors_origins.
const MaxCORSOrigins = 20

const settingsKey = "oauth.settings"

// Settings is the stored OAuth configuration (kv oauth.settings, Ruling 22).
type Settings struct {
	Enabled                 bool `json:"enabled"`
	DynamicRegistration     bool `json:"dynamic_registration"`
	ClientMetadataDocuments bool `json:"client_metadata_documents"`
	// MCPCORSOrigins are the browser origins that may call /mcp cross-origin (MCP Inspector in direct mode); empty =
	// off. Bearer only: npme never allows credentials.
	MCPCORSOrigins []string `json:"mcp_cors_origins"`
}

func defaultSettings() Settings {
	return Settings{Enabled: true, DynamicRegistration: true, ClientMetadataDocuments: true, MCPCORSOrigins: []string{}}
}

// NormalizeCORSOrigins checks the origins of mcp_cors_origins and returns them lowercased without duplicates: each
// is exactly scheme://host[:port] with scheme http or https (no path, query, fragment, userinfo or wildcard), at most
// 20. Errors are *hosts.ValidationError.
func NormalizeCORSOrigins(in []string) ([]string, error) {
	if len(in) > MaxCORSOrigins {
		return nil, &hosts.ValidationError{Field: "mcp_cors_origins", Reason: "must have at most 20 origins"}
	}
	out := []string{}
	for _, o := range in {
		o = strings.ToLower(strings.TrimSpace(o))
		u, err := url.Parse(o)
		if len(o) > 255 || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" ||
			u.User != nil || u.Opaque != "" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
			strings.ContainsAny(o, "*#?\\ ") || o != u.Scheme+"://"+u.Host {
			return nil, &hosts.ValidationError{Field: "mcp_cors_origins",
				Reason: "every entry must be an origin such as https://inspector.example.com or http://localhost:6274 (no path, no wildcard)"}
		}
		if !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	return out, nil
}

// CORSOrigins returns mcp_cors_origins; nil when the settings cannot be read (browser mode off).
func (s *Service) CORSOrigins(ctx context.Context) []string {
	v, err := s.Settings(ctx)
	if err != nil {
		return nil
	}
	return v.MCPCORSOrigins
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
	if v.MCPCORSOrigins == nil {
		v.MCPCORSOrigins = []string{}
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
