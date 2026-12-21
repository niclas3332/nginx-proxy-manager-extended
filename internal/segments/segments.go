// Package segments stores the saved analytics filters ("segments") of an instance and evaluates their alerts.
//
// A segment is a named set of analytics filters (the condition wire forms of analytics.ParseCond plus host, bots and
// traffic class) with a default range. Segments live in kv analytics.segments (at most 100), are shared by all admins
// of the instance and are written under one mutex. A fleet segment (Fleet) is kept on the fleet controller only and
// runs on every instance through the live operations; there is no copy on the instances.
package segments

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/analytics"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/audit"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/store"
)

const (
	// MaxSegments is the number of segments an instance keeps.
	MaxSegments = 100
	// MaxFilters is the number of conditions of one segment.
	MaxFilters = analytics.MaxConds

	maxName       = 100
	maxHost       = 512
	defaultRange  = "7d"
	defaultWindow = 60
	defaultMinReq = 20
)

// Ranges are the default ranges of a segment.
var Ranges = []string{"24h", "7d", "30d", "90d"}

// Metrics are the alert metrics: the request count or the share (percent) of a status class or code.
var Metrics = []string{"requests", "share_2xx", "share_4xx", "share_403", "share_404", "share_5xx"}

var (
	// ErrNotFound: no segment has this ID.
	ErrNotFound = errors.New("segment not found")
	// ErrExists: another segment has this name (case-insensitive).
	ErrExists = errors.New("a saved filter with this name exists")
	// ErrWrongRole: fleet true needs the fleet controller role.
	ErrWrongRole = errors.New("fleet segments need the fleet controller role")
)

// Segment is one saved filter.
type Segment struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Filters are condition wire forms (analytics.ParseCond), stored normalized.
	Filters []string `json:"filters"`
	// Host is "" (any), "_" (default server) or a host ID; a fleet segment names a host of one instance as
	// "<instance ID>:<host ID>" ("local:<host ID>" for the controller itself).
	Host    string        `json:"host"`
	Bots    string        `json:"bots"`    // "" | include | exclude | only
	Traffic string        `json:"traffic"` // "" | all | remote | local
	Range   string        `json:"range"`   // 24h | 7d | 30d | 90d
	Pinned  bool          `json:"pinned"`
	Compare bool          `json:"compare"`
	Fleet   bool          `json:"fleet"`
	Alert   *SegmentAlert `json:"alert,omitempty"`

	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
	UpdatedBy string `json:"updated_by"`
}

// SegmentAlert raises analytics.segment_alert when Metric is above or below Threshold over the last WindowMinutes.
type SegmentAlert struct {
	Enabled       bool    `json:"enabled"`
	Metric        string  `json:"metric"`
	Op            string  `json:"op"`        // above | below
	Threshold     float64 `json:"threshold"` // requests ≥ 0; shares 0–100 (percent)
	WindowMinutes int     `json:"window_minutes"`
	MinRequests   int     `json:"min_requests"` // shares only: fewer requests are not evaluated
}

func verr(field, reason string) error { return &hosts.ValidationError{Field: field, Reason: reason} }

// plainText reports whether s is valid UTF-8 without control characters.
func plainText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// Normalize validates seg and brings it into its stored form: name trimmed, filters normalized, defaults filled.
// Errors are *hosts.ValidationError; a filter error names filters[i].
func Normalize(seg *Segment) error {
	seg.Name = strings.TrimSpace(seg.Name)
	if seg.Name == "" || utf8.RuneCountInString(seg.Name) > maxName || !plainText(seg.Name) {
		return verr("name", fmt.Sprintf("must be 1 to %d characters without control characters", maxName))
	}
	if len(seg.Filters) > MaxFilters {
		return verr("filters", fmt.Sprintf("at most %d conditions", MaxFilters))
	}
	filters := make([]string, 0, len(seg.Filters))
	for i, f := range seg.Filters {
		c, err := analytics.ParseCond(f)
		if err != nil {
			reason := err.Error()
			var ve *hosts.ValidationError
			if errors.As(err, &ve) {
				reason = ve.Reason
			}
			return verr(fmt.Sprintf("filters[%d]", i), reason)
		}
		filters = append(filters, c.String())
	}
	seg.Filters = filters
	if len(seg.Host) > maxHost || !plainText(seg.Host) || strings.ContainsAny(seg.Host, " /?#&") {
		return verr("host", "must be a host ID, _ (default server) or empty")
	}
	if inst, id, scoped := strings.Cut(seg.Host, ":"); scoped {
		if !seg.Fleet {
			return verr("host", "a host of one instance (instance:host) needs fleet: true")
		}
		if inst == "" || id == "" {
			return verr("host", "must be instance:host with both parts")
		}
	} else if seg.Fleet && seg.Host != "" && seg.Host != "_" {
		return verr("host", "a fleet saved filter names a host as instance:host (a host ID belongs to one instance), or _ or empty")
	}
	switch seg.Bots {
	case "", "include", "exclude", "only":
	default:
		return verr("bots", "must be include, exclude or only")
	}
	if _, _, err := analytics.TrafficFilter(seg.Traffic, analytics.DefaultSettings()); err != nil {
		return verr("traffic", "must be empty, all, remote or local")
	}
	if seg.Range == "" {
		seg.Range = defaultRange
	}
	if !slices.Contains(Ranges, seg.Range) {
		return verr("range", "must be one of "+strings.Join(Ranges, ", "))
	}
	if a := seg.Alert; a != nil {
		if !slices.Contains(Metrics, a.Metric) {
			return verr("alert.metric", "must be one of "+strings.Join(Metrics, ", "))
		}
		if a.Op != "above" && a.Op != "below" {
			return verr("alert.op", "must be above or below")
		}
		if a.Threshold < 0 || a.Metric != "requests" && a.Threshold > 100 {
			return verr("alert.threshold", "must be 0 or more for requests, 0 to 100 (percent) for shares")
		}
		if a.WindowMinutes == 0 {
			a.WindowMinutes = defaultWindow
		}
		if a.WindowMinutes < 15 || a.WindowMinutes > 1440 {
			return verr("alert.window_minutes", "must be between 15 and 1440")
		}
		if a.MinRequests == 0 {
			a.MinRequests = defaultMinReq
		}
		if a.MinRequests < 1 || a.MinRequests > 1_000_000 {
			return verr("alert.min_requests", "must be between 1 and 1000000")
		}
	}
	return nil
}

// Duration returns the length of the range r (24h, 7d, 30d, 90d); 7 days for anything else.
func Duration(r string) time.Duration {
	switch r {
	case "24h":
		return 24 * time.Hour
	case "30d":
		return 30 * 24 * time.Hour
	case "90d":
		return 90 * 24 * time.Hour
	}
	return 7 * 24 * time.Hour
}

// Options configure the service.
type Options struct {
	Store  *store.Store
	Audit  *audit.Logger
	Events events.Publisher
	// Split measures a filter on this instance (analytics.Query.Split with the automatic step); nil = analytics off.
	Split func(ctx context.Context, f analytics.Filter) (analytics.Split, error)
	// Settings are the analytics settings of this instance (the default traffic classes); nil = the defaults.
	Settings func() analytics.Settings
	// Role returns the fleet role of this instance; nil = never a controller.
	Role func(ctx context.Context) (string, error)
	// Fleet asks the instances of this controller for get-analytics-split with query: sel "all" or one instance ID
	// (fleet.Service.Live); nil = no fleet.
	Fleet func(ctx context.Context, sel string, query url.Values) []fleet.LiveEntry
	// Name is the name of this instance in event fields; nil = "this instance".
	Name func(ctx context.Context) string
	Now  func() time.Time
	Log  *slog.Logger
}

// Service stores the segments and evaluates their alerts.
type Service struct {
	o  Options
	mu sync.Mutex // the kv read-modify-write of every change

	alertMu sync.Mutex
	open    map[string]bool // segment ID → analytics.segment_alert is open
}

// New returns the service; Run evaluates the alerts.
func New(o Options) *Service {
	if o.Events == nil {
		o.Events = events.Nop{}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Settings == nil {
		o.Settings = analytics.DefaultSettings
	}
	return &Service{o: o, open: map[string]bool{}}
}

// controller reports whether this instance is a fleet controller.
func (s *Service) controller(ctx context.Context) (bool, error) {
	if s.o.Role == nil {
		return false, nil
	}
	role, err := s.o.Role(ctx)
	if err != nil {
		return false, err
	}
	return role == fleet.RoleController, nil
}
