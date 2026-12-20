package fleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	fleetstore "github.com/niclas3332/nginx-proxy-manager-extended/internal/fleet/store"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/uptime"
)

// Status feed: status pages list monitors of other instances (remote entries, fleet_status_entries on the instance
// that serves the page). The controller resolves the entries of every instance (itself included), pulls the public
// snapshots of the monitors from the instances that run them (POST /fleet/status-snapshot) and pushes them to the
// instances that serve the pages (PUT /fleet/status-feeds). It runs every 60 s and 2 s after a change; one run at a
// time, bounded to 50 s. A feed changes a row only while the row still names what the run read, so an entry edited
// meanwhile is never overwritten. A failure keeps the stored snapshot and stores the problem code.

// Problem codes of a status entry (fleet_status_entries.error).
const (
	FeedInstanceOffline  = "instance_offline"   // the instance with the monitor is not connected
	FeedInstanceOutdated = "instance_outdated"  // it runs another npme version, or one without the status feed
	FeedInstanceNotFound = "instance_not_found" // no instance of the fleet has this ID or name
	FeedMissingScope     = "missing_scope"      // the controller's rights there do not include uptime:read
	FeedMonitorNotFound  = "monitor_not_found"  // the instance has no monitor with this ID or name
	FeedAmbiguousName    = "ambiguous_name"     // several instances or monitors have this name
	FeedSameInstance     = "same_instance"      // the entry names the instance that serves the page
	FeedFailed           = "snapshot_failed"    // the instance did not answer usefully
)

const (
	defaultStatusEvery    = 60 * time.Second
	defaultStatusDebounce = 2 * time.Second
	statusRunTimeout      = 50 * time.Second
	statusCallTimeout     = 15 * time.Second
	statusParallel        = 8 // instances asked at once in each step of a run

	maxSnapshotIDs     = 500
	maxFeeds           = 2000
	maxFeedsBody       = 8 << 20
	maxSnapshotReqBody = 64 << 10
	maxEntriesAnswer   = 8 << 20
	maxSnapshotsAnswer = 16 << 20 // real answers stay near 4 MiB (500 monitors × ~7 KiB)

	controllerSource = "controller" // the instance ID of the controller in entries on managed instances
	opUptimeMonitors = "list-uptime-monitors"
	opStatusPages    = "list-status-pages"
)

// StatusUptime is the uptime service as the status feed uses it: the monitor list of the controller (names) and the
// public snapshots of its monitors.
type StatusUptime interface {
	ListMonitors(ctx context.Context, f uptime.MonitorFilter) ([]uptime.MonitorView, error)
	PublicSnapshots(ctx context.Context, ids []string, historyDays int) (map[string]uptime.PublicSnapshot, error)
}

// ---- wire types ----

// statusIdentity names one stored entry: page, position and the four identity fields.
type statusIdentity struct {
	PageID       string `json:"page_id"`
	Position     int    `json:"position"`
	InstanceID   string `json:"instance_id"`
	InstanceName string `json:"instance_name"`
	MonitorID    string `json:"monitor_id"`
	MonitorName  string `json:"monitor_name"`
}

func identityOf(e fleetstore.StatusEntry) statusIdentity {
	return statusIdentity{PageID: e.PageID, Position: e.Position, InstanceID: e.InstanceID, InstanceName: e.InstanceName,
		MonitorID: e.MonitorID, MonitorName: e.MonitorName}
}

func (i statusIdentity) entry() fleetstore.StatusEntry {
	return fleetstore.StatusEntry{PageID: i.PageID, Position: i.Position, InstanceID: i.InstanceID, InstanceName: i.InstanceName,
		MonitorID: i.MonitorID, MonitorName: i.MonitorName}
}

// statusEntryWire is one entry of GET /fleet/status-entries (no snapshot) with the history days of its page.
type statusEntryWire struct {
	statusIdentity
	HistoryDays int `json:"history_days"`
}

type statusEntriesAnswer struct {
	Entries []statusEntryWire `json:"entries"`
}

type statusSnapshotRequest struct {
	MonitorIDs  []string `json:"monitor_ids"`
	HistoryDays int      `json:"history_days"`
}

type statusSnapshotAnswer struct {
	Snapshots map[string]uptime.PublicSnapshot `json:"snapshots"`
	Missing   []string                         `json:"missing"`
}

type statusFeedSet struct {
	InstanceID   string `json:"instance_id"`
	InstanceName string `json:"instance_name"`
	MonitorID    string `json:"monitor_id"`
	MonitorName  string `json:"monitor_name"`
	Error        string `json:"error"`
}

func (s statusFeedSet) entry() fleetstore.StatusEntry {
	return fleetstore.StatusEntry{InstanceID: s.InstanceID, InstanceName: s.InstanceName, MonitorID: s.MonitorID,
		MonitorName: s.MonitorName, Error: s.Error}
}

// statusFeed is one feed of PUT /fleet/status-feeds: the row named by Match gets Set and, with Snapshot, the
// snapshot fetched at FetchedAt (unix ms of the controller's clock).
type statusFeed struct {
	Match     statusIdentity         `json:"match"`
	Set       statusFeedSet          `json:"set"`
	Snapshot  *uptime.PublicSnapshot `json:"snapshot,omitempty"`
	FetchedAt int64                  `json:"fetched_at,omitempty"`
}

type statusFeedsBody struct {
	Feeds []statusFeed `json:"feeds"`
}

type statusFeedsAnswer struct {
	Updated int `json:"updated"`
}

// feedEntries returns the entries of this instance with their page's history days.
func (e *StatusEntries) feedEntries(ctx context.Context) ([]statusEntryWire, error) {
	rows, err := e.repo.FeedEntries(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]statusEntryWire, len(rows))
	for i, r := range rows {
		out[i] = statusEntryWire{statusIdentity: identityOf(r.StatusEntry), HistoryDays: r.HistoryDays}
	}
	return out, nil
}

// applyFeed stores one feed (StatusEntries.UpdateFeed: checked, cleaned, a future fetch time clamped).
func (e *StatusEntries) applyFeed(ctx context.Context, f statusFeed) (bool, error) {
	var fetched time.Time
	if f.FetchedAt > 0 {
		fetched = time.UnixMilli(f.FetchedAt)
	}
	return e.UpdateFeed(ctx, f.Match.entry(), f.Set.entry(), f.Snapshot, fetched)
}

// ---- managed instance: member routes ----

// statusSnapshot is POST /fleet/status-snapshot: the public snapshots of the listed monitors of this instance. It
// answers only while the fleet token holds uptime:read on all resources (else 403 missing_scope).
func (m *Member) statusSnapshot(w http.ResponseWriter, r *http.Request) {
	var in statusSnapshotRequest
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSnapshotReqBody))
	if err == nil {
		err = json.Unmarshal(body, &in)
	}
	if err == nil && (len(in.MonitorIDs) > maxSnapshotIDs || !slices.Contains([]int{30, 60, 90}, in.HistoryDays)) {
		err = errors.New("limits")
	}
	for _, id := range in.MonitorIDs {
		if err == nil && !entryIDRe.MatchString(id) {
			err = errors.New("id")
		}
	}
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "invalid_input",
			"Invalid snapshot request: at most 500 monitor IDs and history_days 30, 60 or 90.", "")
		return
	}
	ok, err := m.holdsGlobal(r.Context(), authz.ScopeUptimeRead)
	if err != nil {
		m.o.Log.Error("fleet: read the rights of the controller for the status feed", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal_error", "Internal error.", "Check the npme log.")
		return
	}
	if !ok {
		writeProblem(w, http.StatusForbidden, "missing_scope", "The controller's rights on this instance do not include uptime:read.",
			"Give the controller a preset with uptime:read on this instance.")
		return
	}
	snaps, err := m.o.StatusUptime.PublicSnapshots(r.Context(), in.MonitorIDs, in.HistoryDays)
	if err != nil {
		m.o.Log.Error("fleet: public snapshots for the status feed", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal_error", "Internal error.", "Check the npme log.")
		return
	}
	out := statusSnapshotAnswer{Snapshots: snaps, Missing: []string{}}
	for _, id := range in.MonitorIDs {
		if _, ok := snaps[id]; !ok {
			out.Missing = append(out.Missing, id)
		}
	}
	writeJSON(w, out)
}

// statusEntriesGet is GET /fleet/status-entries: every remote entry of this instance's status pages (no snapshot).
func (m *Member) statusEntriesGet(w http.ResponseWriter, r *http.Request) {
	list, err := m.o.StatusEntries.feedEntries(r.Context())
	if err != nil {
		m.o.Log.Error("fleet: read the status page entries", "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal_error", "Internal error.", "Check the npme log.")
		return
	}
	if list == nil {
		list = []statusEntryWire{}
	}
	writeJSON(w, statusEntriesAnswer{Entries: list})
}

// statusFeedsPut is PUT /fleet/status-feeds: store what the controller's feeder found. Each feed changes its row only
// while the row still names Match; a feed outside the limits is skipped. It answers the number of changed rows.
func (m *Member) statusFeedsPut(w http.ResponseWriter, r *http.Request) {
	var in statusFeedsBody
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFeedsBody))
	if err == nil {
		err = json.Unmarshal(body, &in)
	}
	if err == nil && len(in.Feeds) > maxFeeds {
		err = errors.New("too many feeds")
	}
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "invalid_input", "Invalid status feeds: at most 2000 feeds and 8 MiB.", "")
		return
	}
	n := 0
	for _, f := range in.Feeds {
		ok, err := m.o.StatusEntries.applyFeed(r.Context(), f)
		switch {
		case errors.Is(err, ErrStatusFeedInvalid):
			continue
		case err != nil:
			m.o.Log.Error("fleet: store a status feed", "error", err)
			writeProblem(w, http.StatusInternalServerError, "internal_error", "Internal error.", "Check the npme log.")
			return
		case ok:
			n++
		}
	}
	writeJSON(w, statusFeedsAnswer{Updated: n})
}

// ---- controller ----

// StatusChanged asks for a status feed run in 2 s; calls within that time are folded into one. It never blocks
// (the uptime writer calls it).
func (c *Controller) StatusChanged() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.running || c.o.StatusEntries == nil || c.statusTimer != nil {
		return
	}
	c.statusTimer = time.AfterFunc(c.o.StatusDebounce, func() {
		c.mu.Lock()
		c.statusTimer = nil
		c.startStatusLocked()
		c.mu.Unlock()
	})
}

// StatusWrites calls changed after next answered a write (not GET, HEAD or OPTIONS, not a dry run) with a 2xx status
// whose path changes status pages or uptime monitors (ListsForPath), so a change made on this controller is fed in
// 2 s like one on an instance (whose changed notice starts the run). changed must not block (Controller.StatusChanged).
func StatusWrites(next http.Handler, changed func()) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if dry, _ := strconv.ParseBool(r.URL.Query().Get("dry_run")); dry {
			next.ServeHTTP(w, r) // saves nothing
			return
		}
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if sw.status >= 200 && sw.status < 300 && statusOps(ListsForPath(r.URL.Path)) {
			changed()
		}
	})
}

// startStatusLocked starts a feed run on c.wg; while one runs it asks for one more run after it. c.mu is held.
func (c *Controller) startStatusLocked() {
	if !c.running || c.o.StatusEntries == nil {
		return
	}
	if c.statusRunning {
		c.statusAgain = true
		return
	}
	c.statusRunning = true
	ctx := c.runCtx
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		for {
			c.feedStatus(ctx)
			c.mu.Lock()
			if !c.statusAgain || !c.running || ctx.Err() != nil {
				c.statusRunning, c.statusAgain = false, false
				c.mu.Unlock()
				return
			}
			c.statusAgain = false
			c.mu.Unlock()
		}
	}()
}

// statusOps reports whether a changed notice names a list the status feed depends on.
func statusOps(ops []string) bool {
	return slices.Contains(ops, opUptimeMonitors) || slices.Contains(ops, opStatusPages)
}

// feedJob is one entry of one serving instance during a run.
type feedJob struct {
	serving string // instance ID of the instance that serves the page; "" = this controller
	match   statusIdentity
	days    int
	set     statusFeedSet
	source  string // "" = decided (set.Error), controllerSource = this controller, else the instance ID
	snap    *uptime.PublicSnapshot
	fetched time.Time
}

// monRef is one monitor of a source's list.
type monRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// monList is the monitor list of one source during a run.
type monList struct {
	src               string
	loaded, refreshed bool
	list              []monRef // nil = not known
	err               string   // problem code while list is nil
}

// feedRun holds the state of one run.
type feedRun struct {
	c       *Controller
	ownName string
	insts   map[string]InstanceStatus
	byName  map[string][]string // instance name → IDs
	lists   map[string]*monList
}

// feedStatus runs the status feed once (see the comment at the top of this file). Only a controller feeds.
func (c *Controller) feedStatus(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, statusRunTimeout)
	defer cancel()
	if role, err := c.o.Repo.Role(ctx); err != nil || role != RoleController {
		return
	}
	run := &feedRun{c: c, ownName: c.o.Name(ctx), insts: map[string]InstanceStatus{}, byName: map[string][]string{},
		lists: map[string]*monList{}}
	var serving []string
	for _, st := range c.Status() {
		run.insts[st.ID] = st
		run.byName[st.Name] = append(run.byName[st.Name], st.ID)
		if st.State == StateOnline {
			serving = append(serving, st.ID)
		}
	}

	// 1. the entries of every serving instance: this controller from its table, the others over the connection
	var jobs []*feedJob
	own, err := c.o.StatusEntries.feedEntries(ctx)
	if err != nil {
		c.o.Log.Warn("fleet: status feed: read the status page entries", "error", err)
	}
	for _, e := range own {
		jobs = append(jobs, &feedJob{match: e.statusIdentity, days: e.HistoryDays})
	}
	remote := make([][]statusEntryWire, len(serving))
	parallel(len(serving), func(i int) {
		list, err := c.statusEntriesOf(ctx, serving[i])
		if err != nil && ctx.Err() == nil {
			c.o.Log.Debug("fleet: status feed: read the entries of an instance", "instance_id", serving[i], "error", err)
		}
		remote[i] = list
	})
	for i, list := range remote {
		for _, e := range list {
			jobs = append(jobs, &feedJob{serving: serving[i], match: e.statusIdentity, days: e.HistoryDays})
		}
	}
	if len(jobs) == 0 {
		return
	}

	// 2. resolve every entry to its source instance, load the monitor lists of the sources at once (a slow instance
	// does not hold up the others), then resolve the monitors
	for _, j := range jobs {
		run.resolveInstance(j)
	}
	var srcs []*monList
	for _, j := range jobs {
		if j.source != "" && run.lists[j.source] == nil {
			l := &monList{src: j.source}
			run.lists[j.source] = l
			srcs = append(srcs, l)
		}
	}
	parallel(len(srcs), func(i int) { run.load(ctx, srcs[i], false) })
	for _, j := range jobs {
		run.resolveMonitor(ctx, j)
	}

	// 3. one snapshot request per source and history days (each page gets its own days, so nothing is cut)
	type group struct {
		source string
		days   int
	}
	groups := map[group][]*feedJob{}
	for _, j := range jobs {
		if j.source != "" {
			g := group{j.source, j.days}
			groups[g] = append(groups[g], j)
		}
	}
	keys := make([]group, 0, len(groups))
	for g := range groups {
		keys = append(keys, g)
	}
	parallel(len(keys), func(i int) { c.fetchSnapshots(ctx, keys[i].source, keys[i].days, groups[keys[i]]) })

	// 4. push the feeds to every serving instance
	byServing := map[string][]statusFeed{}
	for _, j := range jobs {
		f := statusFeed{Match: j.match, Set: j.set}
		if j.snap != nil {
			f.Snapshot, f.FetchedAt = j.snap, j.fetched.UnixMilli()
		}
		byServing[j.serving] = append(byServing[j.serving], f)
	}
	targets := make([]string, 0, len(byServing))
	for id := range byServing {
		targets = append(targets, id)
	}
	parallel(len(targets), func(i int) {
		id := targets[i]
		if id == "" {
			c.feedLocal(ctx, byServing[id])
			return
		}
		if err := c.pushFeeds(ctx, id, byServing[id]); err != nil && ctx.Err() == nil {
			c.o.Log.Debug("fleet: status feed: push to an instance", "instance_id", id, "error", err)
		}
	})
}

// parallel runs fn(0..n-1) with at most statusParallel at once and waits for all.
func parallel(n int, fn func(i int)) {
	sem := make(chan struct{}, statusParallel)
	var wg sync.WaitGroup
	for i := range n {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			fn(i)
		})
	}
	wg.Wait()
}

// resolveInstance sets the source instance and its identity to store or, when the entry cannot be fed, its problem
// code (no I/O).
func (r *feedRun) resolveInstance(j *feedJob) {
	m := j.match
	j.set = statusFeedSet{InstanceID: m.InstanceID, InstanceName: m.InstanceName, MonitorID: m.MonitorID, MonitorName: m.MonitorName}
	fail := func(code string) { j.set.Error, j.source = code, "" }

	// the instance: by a known ID, else by name (fleet instance names and the controller's own name), so an entry of an
	// instance that was removed and paired again (new ID) finds it by its name
	var cands []string
	if m.InstanceID != "" {
		if _, ok := r.insts[m.InstanceID]; ok || m.InstanceID == controllerSource {
			cands = []string{m.InstanceID}
		}
	}
	if len(cands) == 0 && m.InstanceName != "" {
		cands = slices.Clone(r.byName[m.InstanceName])
		if m.InstanceName == r.ownName {
			cands = append(cands, controllerSource)
		}
	}
	switch {
	case len(cands) == 0:
		fail(FeedInstanceNotFound)
		return
	case len(cands) > 1:
		fail(FeedAmbiguousName)
		return
	}
	src := cands[0]
	if src == controllerSource && j.serving == "" || src == j.serving {
		fail(FeedSameInstance)
		return
	}
	j.set.InstanceID = src
	if src == controllerSource {
		j.set.InstanceName = r.ownName
	} else {
		st := r.insts[src]
		j.set.InstanceName = st.Name
		switch st.State {
		case StateOnline:
		case StateVersionMismatch:
			fail(FeedInstanceOutdated)
			return
		default:
			fail(FeedInstanceOffline)
			return
		}
	}
	j.source = src
}

// resolveMonitor finds the monitor of an entry whose instance resolved: by ID in the source's list, else by its unique
// name; a miss refreshes the list once per run. A monitor ID of another instance (the entry's instance was found by
// name under a new ID) is not used.
func (r *feedRun) resolveMonitor(ctx context.Context, j *feedJob) {
	if j.source == "" {
		return
	}
	m := j.match
	id := m.MonitorID
	if m.InstanceID != j.source {
		id = ""
	}
	ref, code := r.monitor(ctx, j.source, id, m.MonitorName, false)
	if code == FeedMonitorNotFound {
		ref, code = r.monitor(ctx, j.source, id, m.MonitorName, true)
	}
	if code != "" {
		j.set.Error, j.source = code, ""
		return
	}
	j.set.MonitorID, j.set.MonitorName = ref.ID, ref.Name
	if j.days != 30 && j.days != 60 {
		j.days = 90
	}
}

// monitor finds the monitor in the source's list. Without a list an entry with an ID is asked for by ID (the snapshot
// answer tells whether it exists); one with only a name gets the list's problem code.
func (r *feedRun) monitor(ctx context.Context, src, id, name string, refresh bool) (monRef, string) {
	l := r.list(ctx, src, refresh)
	if l.list == nil {
		if id != "" {
			return monRef{ID: id, Name: name}, ""
		}
		return monRef{}, l.err
	}
	if id != "" {
		for _, x := range l.list {
			if x.ID == id {
				return x, ""
			}
		}
	}
	var hits []monRef
	for _, x := range l.list {
		if name != "" && x.Name == name {
			hits = append(hits, x)
		}
	}
	switch len(hits) {
	case 0:
		return monRef{}, FeedMonitorNotFound
	case 1:
		return hits[0], ""
	}
	return monRef{}, FeedAmbiguousName
}

// list returns the monitor list of the source: the controller's own list (always current), or the instance's cached
// list-uptime-monitors, fetched first when the cache has none. refresh fetches the cached list again (at most once per
// run and source).
func (r *feedRun) list(ctx context.Context, src string, refresh bool) *monList {
	l := r.lists[src]
	if l == nil {
		l = &monList{src: src}
		r.lists[src] = l
	}
	r.load(ctx, l, refresh)
	return l
}

// load fills l (see list); loads of different lists may run at once.
func (r *feedRun) load(ctx context.Context, l *monList, refresh bool) {
	if l.loaded && (!refresh || l.refreshed) {
		return
	}
	src := l.src
	l.loaded, l.list, l.err = true, nil, FeedFailed
	c := r.c
	if src == controllerSource {
		l.refreshed = true
		if c.o.StatusUptime == nil {
			return
		}
		views, err := c.o.StatusUptime.ListMonitors(ctx, uptime.MonitorFilter{})
		if err != nil {
			c.o.Log.Warn("fleet: status feed: list the monitors", "error", err)
			return
		}
		l.list = make([]monRef, len(views))
		for i, v := range views {
			l.list[i] = monRef{ID: v.ID, Name: v.Name}
		}
		return
	}
	if c.o.Cache == nil {
		return
	}
	e, ok := c.o.Cache.Get(src, opUptimeMonitors)
	if refresh || !ok || e.Body == nil {
		l.refreshed = true
		rctx, cancel := context.WithTimeout(ctx, statusCallTimeout)
		c.o.Cache.Refresh(rctx, src, []string{opUptimeMonitors})
		cancel()
		e, ok = c.o.Cache.Get(src, opUptimeMonitors)
	}
	if ok && e.Err == "instance_missing_scope" {
		l.err = FeedMissingScope
	}
	if !ok || e.Body == nil {
		return
	}
	var body struct {
		Monitors []monRef `json:"monitors"`
	}
	if err := json.Unmarshal(e.Body, &body); err != nil {
		return
	}
	l.list = body.Monitors
	if l.list == nil {
		l.list = []monRef{}
	}
}

// fetchSnapshots asks the source for the snapshots of the jobs' monitors (pages of 500) and sets each job's snapshot
// or problem code.
func (c *Controller) fetchSnapshots(ctx context.Context, src string, days int, jobs []*feedJob) {
	for start := 0; start < len(jobs); start += maxSnapshotIDs {
		part := jobs[start:min(start+maxSnapshotIDs, len(jobs))]
		ids := make([]string, 0, len(part))
		seen := map[string]bool{}
		for _, j := range part {
			if !seen[j.set.MonitorID] {
				seen[j.set.MonitorID] = true
				ids = append(ids, j.set.MonitorID)
			}
		}
		snaps, code := c.snapshotsOf(ctx, src, ids, days)
		at := c.o.Now()
		for _, j := range part {
			if code != "" {
				j.set.Error = code
				continue
			}
			s, ok := snaps[j.set.MonitorID]
			if !ok {
				j.set.Error = FeedMonitorNotFound
				continue
			}
			s = s.Clean()
			j.snap, j.fetched = &s, at
		}
	}
}

// snapshotsOf returns the snapshots of the source's monitors or a problem code for all of them.
func (c *Controller) snapshotsOf(ctx context.Context, src string, ids []string, days int) (map[string]uptime.PublicSnapshot, string) {
	if src == controllerSource {
		if c.o.StatusUptime == nil {
			return nil, FeedFailed
		}
		snaps, err := c.o.StatusUptime.PublicSnapshots(ctx, ids, days)
		if err != nil {
			c.o.Log.Warn("fleet: status feed: public snapshots", "error", err)
			return nil, FeedFailed
		}
		return snaps, ""
	}
	body, err := json.Marshal(statusSnapshotRequest{MonitorIDs: ids, HistoryDays: days})
	if err != nil {
		return nil, FeedFailed
	}
	resp, err := c.statusCall(ctx, src, http.MethodPost, "/fleet/status-snapshot", body)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, FeedInstanceNotFound
	case err != nil:
		return nil, FeedInstanceOffline
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusForbidden:
		return nil, FeedMissingScope
	case resp.StatusCode == http.StatusNotFound:
		return nil, FeedInstanceOutdated // an npme without the status feed
	case resp.StatusCode != http.StatusOK:
		return nil, FeedFailed
	}
	var out statusSnapshotAnswer
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSnapshotsAnswer+1))
	if err != nil || len(raw) > maxSnapshotsAnswer || json.Unmarshal(raw, &out) != nil {
		return nil, FeedFailed
	}
	return out.Snapshots, ""
}

// statusEntriesOf reads the entries of a serving instance.
func (c *Controller) statusEntriesOf(ctx context.Context, id string) ([]statusEntryWire, error) {
	resp, err := c.statusCall(ctx, id, http.MethodGet, "/fleet/status-entries", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxEntriesAnswer+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxEntriesAnswer {
		return nil, errors.New("answer too large")
	}
	var out statusEntriesAnswer
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out.Entries, nil
}

// pushFeeds sends the feeds to the serving instance in parts of at most 2000 feeds and 8 MiB.
func (c *Controller) pushFeeds(ctx context.Context, id string, feeds []statusFeed) error {
	const room = maxFeedsBody - 64<<10
	var part []json.RawMessage
	size := 0
	send := func() error {
		if len(part) == 0 {
			return nil
		}
		var buf bytes.Buffer
		buf.WriteString(`{"feeds":[`)
		for i, f := range part {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.Write(f)
		}
		buf.WriteString(`]}`)
		part, size = part[:0], 0
		resp, err := c.statusCall(ctx, id, http.MethodPut, "/fleet/status-feeds", buf.Bytes())
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return nil
	}
	for _, f := range feeds {
		b, err := json.Marshal(f)
		if err != nil || len(b) > room {
			continue
		}
		if len(part) == maxFeeds || size+len(b)+1 > room {
			if err := send(); err != nil {
				return err
			}
		}
		part, size = append(part, b), size+len(b)+1
	}
	return send()
}

// feedLocal stores the feeds of the controller's own pages.
func (c *Controller) feedLocal(ctx context.Context, feeds []statusFeed) {
	for _, f := range feeds {
		if _, err := c.o.StatusEntries.applyFeed(ctx, f); err != nil && ctx.Err() == nil {
			c.o.Log.Debug("fleet: status feed: store an entry", "page_id", f.Match.PageID, "error", err)
		}
	}
}

// statusCall sends one request of the status feed to the instance with its own timeout. The caller closes the body.
func (c *Controller) statusCall(ctx context.Context, id, method, path string, body []byte) (*http.Response, error) {
	cctx, cancel := context.WithTimeout(ctx, statusCallTimeout)
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(cctx, method, "http://fleet"+path, rd)
	if err != nil {
		cancel()
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(cctx, id, req)
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = &cancelBody{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}

// cancelBody ends the request context when the body is closed.
type cancelBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelBody) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}
