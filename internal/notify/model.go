// Package notify stores notification channels, rules, events and deliveries.
package notify

import (
	"fmt"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

type Channel struct {
	ID, Name, Type string
	Enabled        bool
	Config         map[string]string
	Secrets        map[string]string // memory only; returned Channels have every value emptied (keys kept)
	LastSuccessAt  time.Time
	LastErrorAt    time.Time
	LastError      string
	CreatedAt      time.Time
	UpdatedAt      time.Time

	secretsUnreadable bool // the sealed secrets could not be opened (read with secrets only); Secrets is nil
}

type Subscription struct {
	ID, ChannelID, Label, EndpointHost string
	EndpointHash                       string // hex SHA-256 of the endpoint (one-way; a browser recognises its own row)
	Endpoint, P256DH, Auth             string // sealed; never returned by the API
	CreatedAt, LastSuccessAt           time.Time
}

type Rule struct {
	ID, Name             string
	Enabled              bool
	EventTypes           []string // type IDs or ["*"] (every non-internal type)
	HostIDs              []string // empty = no host filter
	ChannelIDs           []string
	RepeatMinutes        int    // 0 or 15..43200
	QuietStart, QuietEnd string // "HH:MM" both or neither
	CreatedAt, UpdatedAt time.Time
}

type EventRecord struct {
	ID         string
	Time       time.Time
	Type       string
	Severity   events.Severity
	Key        string
	Title      string
	Message    string
	HostIDs    []string
	Fields     map[string]string
	Path       string
	Deliveries []Delivery
}

type Delivery struct {
	ID, EventID, RuleID, RuleName, ChannelID, ChannelName, ChannelType string
	Status                                                             string // pending | sent | failed | suppressed
	Reason                                                             string // "" | duplicate | quiet_hours | channel_disabled | channel_deleted | expired | permanent_error | resolved
	Attempts                                                           int
	LastError                                                          string
	NextAttemptAt, CreatedAt, UpdatedAt                                time.Time
}

type Settings struct {
	UpdateCheck    bool   `json:"update_check"`     // default true
	HistoryDays    int    `json:"history_days"`     // 1..365, default 30
	CertExpiryDays int    `json:"cert_expiry_days"` // 1..60, default 14
	WebPushContact string `json:"web_push_contact"` // "" or an e-mail address
}

// DefaultSettings are used while nothing is stored.
func DefaultSettings() Settings {
	return Settings{UpdateCheck: true, HistoryDays: 30, CertExpiryDays: 14}
}

// ErrInUse: a rule still uses the channel.
var ErrInUse = fmt.Errorf("channel is used by a rule: %w", hosts.ErrConflict)
