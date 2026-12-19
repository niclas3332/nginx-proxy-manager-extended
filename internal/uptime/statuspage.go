package uptime

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
)

// StatusHostHeader carries the ID of the status host; nginx sets it on every request to the status socket.
const StatusHostHeader = "X-NPME-Status-Host"

const (
	statusCacheTTL   = 60 * time.Second
	statusErrorTTL   = 10 * time.Second // a failed load answers 503 from the cache this long
	statusCacheMax   = 256              // entries; nginx only sends IDs of status hosts
	statusLoadTime   = 10 * time.Second
	incidentLookback = 14 * 24 * time.Hour
	statusTimeFormat = "2006-01-02 15:04 UTC"
)

// PublicMonitor is one listed monitor of a public status page: label, state and uptime only (Ruling 18).
type PublicMonitor struct {
	Label  string      `json:"label"`
	State  string      `json:"state"`  // up | down | unknown | paused
	Uptime *float64    `json:"uptime"` // over history_days, null without checks
	Days   []PublicDay `json:"days"`   // oldest first, one per local day
}

// PublicDay is the uptime of one local day (YYYY-MM-DD); Uptime is null without checks.
type PublicDay struct {
	Date   string   `json:"date"`
	Uptime *float64 `json:"uptime"`
}

// PublicIncident is an incident of a listed monitor; EndedAt is null while it is ongoing.
type PublicIncident struct {
	Label     string     `json:"label"`
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at"`
}

// PublicPage is everything a public status page shows. It never holds targets, hosts, IDs, errors or response times.
type PublicPage struct {
	Title       string           `json:"title"`
	Description string           `json:"description"`
	Overall     string           `json:"overall"` // operational | degraded | down
	UpdatedAt   time.Time        `json:"updated_at"`
	HistoryDays int              `json:"history_days"`
	Monitors    []PublicMonitor  `json:"monitors"`
	Incidents   []PublicIncident `json:"incidents"` // last 14 days, newest first
}

//go:embed statuspage.html
var statusPageHTML string

var (
	statusTmpl = template.Must(template.New("status").Parse(statusPageHTML))
	// statusCSP allows exactly the one inline style block of the template.
	statusCSP = "default-src 'none'; style-src " + styleHash(statusPageHTML) + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

const statusNotFound = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Not found</title></head><body><p>No status page here.</p></body></html>
`

const statusUnavailable = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Unavailable</title></head><body><p>The status is not available right now.</p></body></html>
`

// styleHash returns the CSP source of the content of the first <style> block of page.
func styleHash(page string) string {
	i, j := strings.Index(page, "<style>"), strings.Index(page, "</style>")
	if i < 0 || j < i {
		panic("statuspage.html has no <style> block")
	}
	sum := sha256.Sum256([]byte(page[i+len("<style>") : j]))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

// publicState maps the state of a monitor view to the public states.
func publicState(v MonitorView) string {
	if v.Paused != "" {
		return "paused"
	}
	switch v.State {
	case StateUp, StateDown, StatePaused:
		return string(v.State)
	default: // pending, unknown
		return "unknown"
	}
}

// uptimePct is the share of checks not in state down, rounded down to two decimals (99.999 must not show 100).
func uptimePct(checks, down int) float64 {
	return math.Floor(float64(checks-down)*10000/float64(checks)) / 100
}

// PublicView builds the public view of a status page from the current monitor states and the hourly rows.
func (s *Service) PublicView(ctx context.Context, pageID string) (PublicPage, error) {
	p, err := s.repo.GetStatusPage(ctx, s.st.DB, pageID)
	if err != nil {
		return PublicPage{}, err
	}
	return s.publicView(ctx, p)
}

func (s *Service) publicView(ctx context.Context, p StatusPage) (PublicPage, error) {
	now := s.now()
	out := PublicPage{
		Title: p.Title, Description: p.Description, UpdatedAt: now.UTC(), HistoryDays: p.HistoryDays,
		Monitors: []PublicMonitor{}, Incidents: []PublicIncident{},
	}
	list, err := s.repo.ListMonitors(ctx, s.st.DB)
	if err != nil {
		return PublicPage{}, err
	}
	byID := make(map[string]Monitor, len(list))
	for _, m := range list {
		byID[m.ID] = m
	}
	var (
		monitors []Monitor
		labels   = map[string]string{}
	)
	for _, pm := range p.Monitors {
		if m, ok := byID[pm.MonitorID]; ok {
			monitors = append(monitors, m)
			labels[m.ID] = pm.Label
		}
	}
	views, err := s.overlay(ctx, monitors)
	if err != nil {
		return PublicPage{}, err
	}
	if p.HidePaused {
		// Paused now (also by a disabled host): left out with their incidents.
		kept := views[:0]
		for _, v := range views {
			if publicState(v) != "paused" {
				kept = append(kept, v)
			}
		}
		views = kept
	}

	l := now.In(time.Local)
	first := time.Date(l.Year(), l.Month(), l.Day()-(p.HistoryDays-1), 0, 0, 0, 0, time.Local)
	ids := make([]string, len(views))
	up, down := 0, 0
	for i, v := range views {
		ids[i] = v.ID
		buckets, err := s.repo.History(ctx, s.st.DB, v.ID, first, now, true, time.Local)
		if err != nil {
			return PublicPage{}, err
		}
		byDay := make(map[string]Bucket, len(buckets))
		for _, b := range buckets {
			byDay[b.Start.Format(time.DateOnly)] = b
		}
		pm := PublicMonitor{Label: labels[v.ID], State: publicState(v), Days: make([]PublicDay, 0, p.HistoryDays)}
		checks, downs := 0, 0
		for d := range p.HistoryDays {
			day := PublicDay{Date: time.Date(first.Year(), first.Month(), first.Day()+d, 0, 0, 0, 0, time.Local).Format(time.DateOnly)}
			if b, ok := byDay[day.Date]; ok && b.Checks > 0 {
				u := uptimePct(b.Checks, b.Down)
				day.Uptime = &u
				checks, downs = checks+b.Checks, downs+b.Down
			}
			pm.Days = append(pm.Days, day)
		}
		if checks > 0 {
			u := uptimePct(checks, downs)
			pm.Uptime = &u
		}
		switch pm.State {
		case "up":
			up++
		case "down":
			down++
		}
		out.Monitors = append(out.Monitors, pm)
	}
	switch {
	case down == 0:
		out.Overall = "operational"
	case up == 0:
		out.Overall = "down"
	default:
		out.Overall = "degraded"
	}

	incs, err := s.repo.ListIncidents(ctx, s.st.DB, IncidentFilter{MonitorIDs: ids, Limit: maxListLimit})
	if err != nil {
		return PublicPage{}, err
	}
	cutoff := now.Add(-incidentLookback)
	for _, inc := range incs {
		if !inc.EndedAt.IsZero() && inc.EndedAt.Before(cutoff) {
			continue
		}
		pi := PublicIncident{Label: labels[inc.MonitorID], StartedAt: inc.StartedAt.UTC()}
		if !inc.EndedAt.IsZero() {
			end := inc.EndedAt.UTC()
			pi.EndedAt = &end
		}
		out.Incidents = append(out.Incidents, pi)
	}
	return out, nil
}

// ---- HTML ----

type htmlBar struct{ Class, Text string }

type htmlMonitor struct {
	Label, State, StateText, UptimeText string
	Bars                                []htmlBar
}

type htmlIncident struct{ Label, When, Duration string }

type htmlPage struct {
	Title, Description, Overall, OverallText, Updated string
	OldestDaysAgo                                     int // age of the first bar: the last bar is today
	Monitors                                          []htmlMonitor
	Incidents                                         []htmlIncident
}

var (
	overallText = map[string]string{
		"operational": "All services are operational",
		"degraded":    "Degraded: some services are down",
		"down":        "All services are down",
	}
	stateText = map[string]string{"up": "Operational", "down": "Down", "unknown": "Unknown", "paused": "Paused"}
)

// humanDuration formats d as "2 d 3 h", "3 h 5 min" or "45 min".
func humanDuration(d time.Duration) string {
	m := int(d / time.Minute)
	if m < 1 {
		return "under 1 min"
	}
	days, hours, mins := m/(24*60), m/60%24, m%60
	var parts []string
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%d d", days))
	}
	if hours > 0 {
		parts = append(parts, fmt.Sprintf("%d h", hours))
	}
	if mins > 0 && days == 0 {
		parts = append(parts, fmt.Sprintf("%d min", mins))
	}
	return strings.Join(parts, " ")
}

func renderStatusHTML(p PublicPage) ([]byte, error) {
	v := htmlPage{
		Title: p.Title, Description: p.Description, Overall: p.Overall, OverallText: overallText[p.Overall],
		Updated: p.UpdatedAt.UTC().Format(statusTimeFormat), OldestDaysAgo: p.HistoryDays - 1,
	}
	for _, m := range p.Monitors {
		hm := htmlMonitor{Label: m.Label, State: m.State, StateText: stateText[m.State], UptimeText: "no data"}
		if m.Uptime != nil {
			hm.UptimeText = fmt.Sprintf("%.2f %% uptime", *m.Uptime)
		}
		for _, d := range m.Days {
			b := htmlBar{Class: "none", Text: d.Date + ": no data"}
			if d.Uptime != nil {
				b.Class, b.Text = "up", fmt.Sprintf("%s: %.2f %% uptime", d.Date, *d.Uptime)
				if *d.Uptime < 100 {
					b.Class = "down"
				}
			}
			hm.Bars = append(hm.Bars, b)
		}
		v.Monitors = append(v.Monitors, hm)
	}
	for _, inc := range p.Incidents {
		start := inc.StartedAt.UTC().Format(statusTimeFormat)
		hi := htmlIncident{Label: inc.Label, When: "Since " + start + ", ongoing"}
		end := p.UpdatedAt
		if inc.EndedAt != nil {
			end = *inc.EndedAt
			hi.When = start + " to " + end.UTC().Format(statusTimeFormat)
		}
		hi.Duration = humanDuration(end.Sub(inc.StartedAt))
		v.Incidents = append(v.Incidents, hi)
	}
	var buf bytes.Buffer
	if err := statusTmpl.Execute(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ---- handler ----

// statusEntry is the cached snapshot of the page of one status host. found false = no page (or no monitors).
// err is the last failed load, kept statusErrorTTL from failedAt.
type statusEntry struct {
	mu         sync.Mutex
	loadedAt   time.Time
	loaded     bool
	found      bool
	html, json []byte
	err        error
	failedAt   time.Time
}

type statusCache struct {
	mu      sync.Mutex
	entries map[string]*statusEntry
}

func (c *statusCache) entry(hostID string) *statusEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[hostID]
	if e == nil {
		if len(c.entries) >= statusCacheMax {
			clear(c.entries)
		}
		e = &statusEntry{}
		c.entries[hostID] = e
	}
	return e
}

// snapshot returns the rendered page of hostID, loaded at most once per statusCacheTTL. A failed load is logged
// and kept statusErrorTTL: until then every request gets the error without a new load (and without a log line).
func (s *Service) snapshot(ctx context.Context, c *statusCache, hostID string) (found bool, html, js []byte, err error) {
	if validID("host", hostID) != nil {
		return false, nil, nil, nil
	}
	e := c.entry(hostID)
	e.mu.Lock()
	defer e.mu.Unlock()
	now := s.now()
	if e.err != nil && now.Sub(e.failedAt) >= 0 && now.Sub(e.failedAt) < statusErrorTTL {
		return false, nil, nil, e.err
	}
	if e.loaded && now.Sub(e.loadedAt) >= 0 && now.Sub(e.loadedAt) < statusCacheTTL {
		return e.found, e.html, e.json, nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), statusLoadTime)
	defer cancel()
	found, html, js, err = s.loadSnapshot(ctx, hostID)
	if err != nil {
		s.log.Error("loading a status page failed", "host", hostID, "error", err)
		e.err, e.failedAt = err, now
		return false, nil, nil, err
	}
	e.err = nil
	e.loaded, e.loadedAt, e.found, e.html, e.json = true, now, found, html, js
	return found, html, js, nil
}

func (s *Service) loadSnapshot(ctx context.Context, hostID string) (bool, []byte, []byte, error) {
	p, err := s.repo.StatusPageByHost(ctx, s.st.DB, hostID)
	if errors.Is(err, hosts.ErrNotFound) {
		return false, nil, nil, nil
	}
	if err != nil {
		return false, nil, nil, err
	}
	pub, err := s.publicView(ctx, p)
	if err != nil {
		return false, nil, nil, err
	}
	if len(pub.Monitors) == 0 {
		return false, nil, nil, nil
	}
	html, err := renderStatusHTML(pub)
	if err != nil {
		return false, nil, nil, err
	}
	js, err := json.Marshal(pub)
	if err != nil {
		return false, nil, nil, err
	}
	return true, html, js, nil
}

func writeStatus(w http.ResponseWriter, code int, contentType, cache string, body []byte) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Cache-Control", cache)
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

// StatusHandler serves the public status pages on the status socket (Rulings 17, 18): GET|HEAD / (HTML) and
// GET|HEAD /status.json of the page bound to the host in X-NPME-Status-Host. Every other path is 404, other
// methods 405. Each page is loaded from the database at most once per 60 s.
func (s *Service) StatusHandler() http.Handler {
	c := &statusCache{entries: map[string]*statusEntry{}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", statusCSP)
		const html = "text/html; charset=utf-8"
		if r.URL.Path != "/" && r.URL.Path != "/status.json" {
			writeStatus(w, http.StatusNotFound, html, "no-store", []byte(statusNotFound))
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeStatus(w, http.StatusMethodNotAllowed, "text/plain; charset=utf-8", "no-store", []byte("Method not allowed.\n"))
			return
		}
		hostID := r.Header.Get(StatusHostHeader)
		found, page, js, err := s.snapshot(r.Context(), c, hostID)
		switch {
		case err != nil: // logged by snapshot
			writeStatus(w, http.StatusServiceUnavailable, html, "no-store", []byte(statusUnavailable))
		case !found:
			writeStatus(w, http.StatusNotFound, html, "no-store", []byte(statusNotFound))
		case r.URL.Path == "/status.json":
			writeStatus(w, http.StatusOK, "application/json", "public, max-age=30", js)
		default:
			writeStatus(w, http.StatusOK, html, "public, max-age=30", page)
		}
	})
}
