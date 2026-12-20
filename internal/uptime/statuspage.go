package uptime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"slices"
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
	// DataFrom is set for a monitor of another instance whose data is older than 180 s: when it was fetched.
	DataFrom *time.Time `json:"data_from,omitempty"`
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

// PublicSnapshot is the public data of one monitor, exactly what a status page shows of it: state, uptime and days
// over the requested history days and the start and end of its incidents of the last 14 days (never targets, IDs,
// errors or response times). The fleet's status feeder carries it to status pages on other instances.
type PublicSnapshot struct {
	State     string               `json:"state"`     // up | down | unknown | paused
	Uptime    *float64             `json:"uptime"`    // null without checks
	Days      []PublicDay          `json:"days"`      // oldest first, one per day of the source instance
	Incidents []PublicIncidentTime `json:"incidents"` // newest first
}

// PublicIncidentTime is an incident of a PublicSnapshot; EndedAt is null while it is ongoing.
type PublicIncidentTime struct {
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at"`
}

const (
	maxSnapshotDays       = 90
	snapshotIncidentPages = 10 // pages of 500 incidents read per snapshot request
	maxSnapshotIncidents  = 50
	// remoteStaleAfter: a remote entry whose data is older shows when it was fetched (data_from).
	remoteStaleAfter = 180 * time.Second
)

// Clean returns p limited to valid public values (a snapshot from another instance is untrusted): a state outside
// up/down/unknown/paused becomes unknown, a percentage outside 0..100 null, at most the last 90 days (all dropped
// when a date is invalid or out of order) and the first 50 incidents (one without start or ending before it starts
// is dropped).
func (p PublicSnapshot) Clean() PublicSnapshot {
	out := PublicSnapshot{State: "unknown", Uptime: cleanPct(p.Uptime), Days: []PublicDay{}, Incidents: []PublicIncidentTime{}}
	switch p.State {
	case "up", "down", "unknown", "paused":
		out.State = p.State
	}
	days := p.Days
	if len(days) > maxSnapshotDays {
		days = days[len(days)-maxSnapshotDays:]
	}
	var prev time.Time
	for _, d := range days {
		t, err := time.Parse(time.DateOnly, d.Date)
		if err != nil || t.Format(time.DateOnly) != d.Date || !t.After(prev) {
			out.Days = []PublicDay{}
			break
		}
		prev = t
		out.Days = append(out.Days, PublicDay{Date: d.Date, Uptime: cleanPct(d.Uptime)})
	}
	for _, inc := range p.Incidents {
		if len(out.Incidents) == maxSnapshotIncidents {
			break
		}
		if inc.StartedAt.IsZero() || inc.EndedAt != nil && inc.EndedAt.Before(inc.StartedAt) {
			continue
		}
		pi := PublicIncidentTime{StartedAt: inc.StartedAt.UTC()}
		if inc.EndedAt != nil {
			end := inc.EndedAt.UTC()
			pi.EndedAt = &end
		}
		out.Incidents = append(out.Incidents, pi)
	}
	return out
}

// cleanPct returns v rounded down to two decimals, or nil when it is not a percentage.
func cleanPct(v *float64) *float64 {
	if v == nil || math.IsNaN(*v) || *v < 0 || *v > 100 {
		return nil
	}
	x := math.Floor(*v*100) / 100
	return &x
}

// RemoteEntry is a status page entry that lists a monitor of another instance, as PageExtras stores it. Position is
// its index on the page.
type RemoteEntry struct {
	Position                                              int
	Instance, InstanceName, MonitorID, MonitorName, Label string
	Snapshot                                              *PublicSnapshot // nil: never fetched
	FetchedAt                                             time.Time
	Error                                                 string
}

// PageExtras stores the remote entries of status pages (the fleet). Enabled reports whether this instance is in a
// fleet; it reads the database and is never called inside a transaction. Save replaces and Delete removes the remote
// entries of a page inside the transaction that writes the page; Load returns them per page ID.
type PageExtras interface {
	Enabled(ctx context.Context) bool
	Save(ctx context.Context, tx *sql.Tx, pageID string, list []RemoteEntry) error
	Delete(ctx context.Context, tx *sql.Tx, pageID string) error
	Load(ctx context.Context, pageIDs []string) (map[string][]RemoteEntry, error)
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
	p, err := s.GetStatusPage(ctx, pageID)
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
	var local []Monitor
	for _, pm := range p.Monitors {
		if m, ok := byID[pm.MonitorID]; ok && !pm.Remote() {
			local = append(local, m)
		}
	}
	views, err := s.overlay(ctx, local)
	if err != nil {
		return PublicPage{}, err
	}
	snaps, err := s.snapshotsOf(ctx, views, p.HistoryDays, now)
	if err != nil {
		return PublicPage{}, err
	}

	cutoff := now.Add(-incidentLookback)
	up, down := 0, 0
	for _, pm := range p.Monitors {
		var (
			snap PublicSnapshot
			from *time.Time
		)
		if pm.Remote() {
			snap, from = remotePublic(pm, p.HistoryDays, now)
		} else if v, ok := snaps[pm.MonitorID]; ok {
			snap = v
		} else {
			continue // deleted meanwhile
		}
		if p.HidePaused && snap.State == "paused" {
			continue // paused now (also by a disabled host): left out with its incidents
		}
		out.Monitors = append(out.Monitors, PublicMonitor{Label: pm.Label, State: snap.State, Uptime: snap.Uptime, Days: snap.Days, DataFrom: from})
		switch snap.State {
		case "up":
			up++
		case "down":
			down++
		}
		for _, inc := range snap.Incidents {
			if inc.EndedAt != nil && inc.EndedAt.Before(cutoff) {
				continue
			}
			out.Incidents = append(out.Incidents, PublicIncident{Label: pm.Label, StartedAt: inc.StartedAt, EndedAt: inc.EndedAt})
		}
	}
	switch {
	case down == 0:
		out.Overall = "operational"
	case up == 0:
		out.Overall = "down"
	default:
		out.Overall = "degraded"
	}
	slices.SortStableFunc(out.Incidents, func(a, b PublicIncident) int { return b.StartedAt.Compare(a.StartedAt) })
	return out, nil
}

// historyStart is the first local day of a history of days days ending today.
func historyStart(now time.Time, days int) time.Time {
	l := now.In(time.Local)
	return time.Date(l.Year(), l.Month(), l.Day()-(days-1), 0, 0, 0, 0, time.Local)
}

// snapshotsOf builds the public snapshot of every view: state, uptime and one day per local day over historyDays,
// and its incidents of the last 14 days (newest first).
func (s *Service) snapshotsOf(ctx context.Context, views []MonitorView, historyDays int, now time.Time) (map[string]PublicSnapshot, error) {
	out := make(map[string]PublicSnapshot, len(views))
	if len(views) == 0 {
		return out, nil
	}
	first := historyStart(now, historyDays)
	ids := make([]string, len(views))
	for i, v := range views {
		ids[i] = v.ID
		buckets, err := s.repo.History(ctx, s.st.DB, v.ID, first, now, true, time.Local)
		if err != nil {
			return nil, err
		}
		byDay := make(map[string]Bucket, len(buckets))
		for _, b := range buckets {
			byDay[b.Start.Format(time.DateOnly)] = b
		}
		snap := PublicSnapshot{State: publicState(v), Days: make([]PublicDay, 0, historyDays), Incidents: []PublicIncidentTime{}}
		checks, downs := 0, 0
		for d := range historyDays {
			day := PublicDay{Date: time.Date(first.Year(), first.Month(), first.Day()+d, 0, 0, 0, 0, time.Local).Format(time.DateOnly)}
			if b, ok := byDay[day.Date]; ok && b.Checks > 0 {
				u := uptimePct(b.Checks, b.Down)
				day.Uptime = &u
				checks, downs = checks+b.Checks, downs+b.Down
			}
			snap.Days = append(snap.Days, day)
		}
		if checks > 0 {
			u := uptimePct(checks, downs)
			snap.Uptime = &u
		}
		out[v.ID] = snap
	}

	// pages of 500, newest start first, only incidents still open or ended within the window (an incident that
	// started before the window may still end in it); the paging stops at a short page (at most snapshotIncidentPages)
	cutoff := now.Add(-incidentLookback)
	var incs []Incident
	f := IncidentFilter{MonitorIDs: ids, EndedAfter: cutoff, Limit: maxListLimit}
	for range snapshotIncidentPages {
		page, err := s.repo.ListIncidents(ctx, s.st.DB, f)
		if err != nil {
			return nil, err
		}
		incs = append(incs, page...)
		if len(page) < maxListLimit {
			break
		}
		c := page[len(page)-1].Cursor()
		f.Cursor = &c
	}
	for _, inc := range incs {
		snap, ok := out[inc.MonitorID]
		if !ok || !inc.EndedAt.IsZero() && inc.EndedAt.Before(cutoff) {
			continue
		}
		pi := PublicIncidentTime{StartedAt: inc.StartedAt.UTC()}
		if !inc.EndedAt.IsZero() {
			end := inc.EndedAt.UTC()
			pi.EndedAt = &end
		}
		snap.Incidents = append(snap.Incidents, pi)
		out[inc.MonitorID] = snap
	}
	return out, nil
}

// PublicSnapshots returns the public snapshot of each listed monitor that exists (unknown IDs are left out of the
// map), with historyDays (30, 60 or 90) days. The fleet's status feeder asks for them.
func (s *Service) PublicSnapshots(ctx context.Context, ids []string, historyDays int) (map[string]PublicSnapshot, error) {
	if historyDays != 30 && historyDays != 60 && historyDays != 90 {
		return nil, invalid("history_days", "must be 30, 60 or 90")
	}
	list, err := s.repo.ListMonitors(ctx, s.st.DB)
	if err != nil {
		return nil, err
	}
	want := make(map[string]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	var pick []Monitor
	for _, m := range list {
		if want[m.ID] {
			pick = append(pick, m)
		}
	}
	views, err := s.overlay(ctx, pick)
	if err != nil {
		return nil, err
	}
	snaps, err := s.snapshotsOf(ctx, views, historyDays, s.now())
	if err != nil {
		return nil, err
	}
	for id, snap := range snaps {
		snaps[id] = snap.Clean()
	}
	return snaps, nil
}

// remotePublic is the public data of a remote entry on a page of historyDays days: the stored snapshot (cleaned)
// with its last historyDays days, padded with days without data at the front, and the fetch time when it is older
// than 180 s. A trimmed snapshot gets the mean of its shown days as uptime (its own covers more days). Never
// fetched: unknown without data.
func remotePublic(pm StatusPageMonitor, historyDays int, now time.Time) (PublicSnapshot, *time.Time) {
	if pm.Snapshot == nil || pm.FetchedAt.IsZero() {
		first := historyStart(now, historyDays)
		snap := PublicSnapshot{State: "unknown", Days: make([]PublicDay, 0, historyDays), Incidents: []PublicIncidentTime{}}
		for d := range historyDays {
			snap.Days = append(snap.Days, PublicDay{Date: time.Date(first.Year(), first.Month(), first.Day()+d, 0, 0, 0, 0, time.Local).Format(time.DateOnly)})
		}
		return snap, nil
	}
	snap := pm.Snapshot.Clean()
	if len(snap.Days) > historyDays {
		snap.Days = snap.Days[len(snap.Days)-historyDays:]
		sum, n := 0.0, 0
		for _, d := range snap.Days {
			if d.Uptime != nil {
				sum, n = sum+*d.Uptime, n+1
			}
		}
		snap.Uptime = nil
		if n > 0 {
			snap.Uptime = cleanPct(new(sum / float64(n)))
		}
	}
	if pad := historyDays - len(snap.Days); pad > 0 {
		var first time.Time
		if len(snap.Days) > 0 {
			t, _ := time.Parse(time.DateOnly, snap.Days[0].Date) // checked by Clean
			first = t.AddDate(0, 0, -pad)
		} else {
			first = historyStart(now, historyDays)
		}
		days := make([]PublicDay, 0, historyDays)
		for d := range pad {
			days = append(days, PublicDay{Date: time.Date(first.Year(), first.Month(), first.Day()+d, 0, 0, 0, 0, first.Location()).Format(time.DateOnly)})
		}
		snap.Days = append(days, snap.Days...)
	}
	var from *time.Time
	if now.Sub(pm.FetchedAt) > remoteStaleAfter {
		t := pm.FetchedAt.UTC()
		from = &t
	}
	return snap, from
}

// ---- HTML ----

type htmlBar struct{ Class, Text string }

type htmlMonitor struct {
	Label, State, StateText, UptimeText string
	DataFrom                            string // "data from 14:03 UTC" for older data of another instance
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
		if m.DataFrom != nil {
			from, layout := m.DataFrom.UTC(), "15:04 UTC"
			if from.Format(time.DateOnly) != p.UpdatedAt.UTC().Format(time.DateOnly) {
				layout = statusTimeFormat
			}
			hm.DataFrom = "data from " + from.Format(layout)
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
	p, err := s.statusPageByHost(ctx, hostID)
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
