// Package osv is a small client for the OSV.dev v1 API (querybatch and vulns/{id}),
// with severity labels and "fixed in" computation.
package osv

import "time"

// Query is one package version sent to OSV. Only these three values ever leave the instance.
type Query struct{ Ecosystem, Name, Version string }

// Ref is a vulnerability reference returned by querybatch.
type Ref struct{ ID, Modified string }

// Event is one range event of an affected entry.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// Range is a list of events of one type (SEMVER, ECOSYSTEM).
type Range struct {
	Type   string  `json:"type"`
	Events []Event `json:"events"`
}

// Affected is one affected package of a record.
type Affected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges []Range `json:"ranges,omitempty"`
}

// Reference is a link of a record.
type Reference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// SeverityScore is one entry of the record's severity list (for example CVSS_V3 + vector).
type SeverityScore struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// Vuln is a trimmed OSV record.
type Vuln struct {
	ID               string          `json:"id"`
	Summary          string          `json:"summary,omitempty"`
	Details          string          `json:"details,omitempty"`
	Aliases          []string        `json:"aliases,omitempty"`
	Published        time.Time       `json:"published"`
	Modified         time.Time       `json:"modified"`
	Withdrawn        *time.Time      `json:"withdrawn,omitempty"`
	Severity         []SeverityScore `json:"severity,omitempty"`
	DatabaseSeverity string          `json:"database_severity,omitempty"` // database_specific.severity
	Affected         []Affected      `json:"affected,omitempty"`
	References       []Reference     `json:"references,omitempty"`
}
