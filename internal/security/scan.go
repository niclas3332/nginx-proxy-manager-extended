package security

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/osv"
)

const (
	maxVulnFetch   = 2000 // records fetched per pass (Ruling 7)
	fetchParallel  = 4
	successPeriod  = 24 * time.Hour
	successJitter  = time.Hour
	maxBackoff     = 6 * time.Hour
	maxEventLines  = 5
	maxEventVulns  = 10
	originFiles    = "files"
	originBuild    = "build"
	noLockfileNote = "No lockfile in this version. Upload it in .npme/ or deploy from Git (README → Security scanning)."
	// lockfileRefusedNote replaces noLockfileNote when a git build refused every lockfile of its tree.
	lockfileRefusedNote = "Lockfile refused, nothing was scanned: %s: %s"
	partialNote         = "more vulnerabilities than one pass can load"
)

// errVersionFiles hides the path of the version (never logged, P15 privacy).
var errVersionFiles = errors.New("version files unreadable")

// Fixed last_error texts of a target whose stored data broke (the error itself is only logged).
const (
	errInventory    = "stored inventory unreadable"
	errStoreResults = "storing the results failed"
)

func targetKey(kind, id string) string { return kind + ":" + id }

// handleHook runs one queued hook: VersionReady records the inventory of the version and makes the target (op.id is
// the stored ID: PreviewKey for a preview) due; TargetChanged makes the target due, or removes its rows when
// ListTargets no longer has it.
func (s *Service) handleHook(ctx context.Context, op hookOp) error {
	if op.version != nil {
		if err := s.recordInventory(ctx, *op.version); err != nil {
			return err
		}
		return s.markDue(ctx, op.kind, op.id)
	}
	list, err := s.targets.ListTargets(ctx)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(list, func(t Target) bool { return t.Kind == op.kind && t.storeID() == op.id }) {
		if err := s.deleteTarget(ctx, op.kind, op.id); err != nil {
			return err
		}
		s.refreshStats(ctx)
		return nil
	}
	return s.markDue(ctx, op.kind, op.id)
}

// recordInventory stores the inventory of a new version: from the build's lockfiles (origin build) or from the
// version files (origin files). A build inventory is never replaced by a files one (preflight R21). Build lockfiles
// come from the commit tree, not from the served version, so they never get the "served publicly" note. The
// inventory is stored under the target's own ID also for a preview version: a promoted preview version keeps it when
// the preview's rows are deleted.
func (s *Service) recordInventory(ctx context.Context, v lockfile.VersionInfo) error {
	origin := originBuild
	var inv lockfile.Inventory
	if v.Files != nil {
		inv = lockfile.BuildInventory(v.Files, nil, false)
		// P18 import check: the build scanned the commit tree and handed the result over with the lockfiles.
		for _, f := range v.Files {
			if f.Imports != nil {
				lockfile.MarkUsage(&inv, f.Imports, v.Files)
				break
			}
		}
	} else {
		old, ok, err := s.repo.Inventory(ctx, s.st.DB, v.TargetKind, v.VersionID)
		if err != nil {
			return err
		}
		if ok && old.Origin == originBuild {
			return nil
		}
		origin = originFiles
		if inv, err = s.inventoryFromDir(v.TargetKind, v.Dir); err != nil {
			return err
		}
	}
	return s.repo.PutInventory(ctx, s.st.DB, StoredInventory{Kind: v.TargetKind, TargetID: v.TargetID, VersionID: v.VersionID,
		Origin: origin, Inventory: inv, CreatedAt: s.now()})
}

// inventoryFromDir reads the lockfiles of a version folder. For an app it also runs the import check (P18) on the
// folder's own source files; a site version from a folder is built output, so its packages stay unknown.
func (s *Service) inventoryFromDir(kind, dir string) (lockfile.Inventory, error) {
	files, refused, err := lockfile.FindDir(dir, kind == lockfile.KindApp)
	if err != nil {
		return lockfile.Inventory{}, errVersionFiles
	}
	inv := lockfile.BuildInventory(files, refused, kind == lockfile.KindSite)
	if kind == lockfile.KindApp && len(inv.Packages) > 0 {
		lockfile.MarkUsage(&inv, lockfile.ScanImportsDir(dir), files)
	}
	return inv, nil
}

// inventoryFor returns the stored inventory of the live version, or builds it from the version files and stores it
// (Ruling 5: pre-P15 and pruned versions).
func (s *Service) inventoryFor(ctx context.Context, t Target) (StoredInventory, error) {
	inv, ok, err := s.repo.Inventory(ctx, s.st.DB, t.Kind, t.VersionID)
	if err != nil || ok {
		return inv, err
	}
	built, err := s.inventoryFromDir(t.Kind, t.Dir)
	if err != nil {
		return StoredInventory{}, err
	}
	inv = StoredInventory{Kind: t.Kind, TargetID: t.ID, VersionID: t.VersionID, Origin: originFiles, Inventory: built, CreatedAt: s.now()}
	return inv, s.repo.PutInventory(ctx, s.st.DB, inv)
}

// markDue sets the next scan of a target to now + 10 s unless it is due earlier (Ruling 10 debounce).
func (s *Service) markDue(ctx context.Context, kind, id string) error {
	states, err := s.repo.TargetStates(ctx, s.st.DB)
	if err != nil {
		return err
	}
	at := s.now().Add(debounce)
	st := TargetState{Kind: kind, ID: id, Status: StatusPending}
	if i := slices.IndexFunc(states, func(x TargetState) bool { return x.Kind == kind && x.ID == id }); i >= 0 {
		st = states[i]
	}
	if !st.NextScanAt.IsZero() && !st.NextScanAt.After(at) {
		return nil
	}
	st.NextScanAt = at
	return s.repo.PutTargetState(ctx, s.st.DB, st)
}

func (s *Service) deleteTarget(ctx context.Context, kind, id string) error {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.repo.DeleteTarget(ctx, tx, kind, id); err != nil {
		return err
	}
	return tx.Commit()
}

// tick lists the targets, removes the rows of targets that are gone (preflight R18), and runs one pass over the due
// targets: no state yet, another live version than the last scan, next_scan_at reached, or marked by ScanNow.
func (s *Service) tick(ctx context.Context) error {
	list, err := s.targets.ListTargets(ctx)
	if err != nil {
		return err
	}
	states, err := s.repo.TargetStates(ctx, s.st.DB)
	if err != nil {
		return err
	}
	listed := make(map[string]bool, len(list))
	for _, t := range list {
		listed[targetKey(t.Kind, t.storeID())] = true
	}
	byKey := make(map[string]TargetState, len(states))
	for _, st := range states {
		k := targetKey(st.Kind, st.ID)
		if !listed[k] {
			if err := s.deleteTarget(ctx, st.Kind, st.ID); err != nil {
				return err
			}
			continue
		}
		byKey[k] = st
	}
	set, _, err := s.loadSettings(ctx)
	if err != nil {
		return err
	}
	on := !s.forcedOff && set.Enabled
	s.mu.Lock()
	forced, all := s.forced, s.forceAll
	s.forced, s.forceAll = map[string]bool{}, false
	s.mu.Unlock()
	now := s.now()
	var due []Target
	for _, t := range list {
		st, ok := byKey[targetKey(t.Kind, t.storeID())]
		// A disabled target is due at once when scanning is on again (env switched back on with a restart). ScanNow
		// of a site or app also scans its previews.
		if all || forced[targetKey(t.Kind, t.ID)] || !ok || st.VersionID != t.VersionID || !st.NextScanAt.After(now) || (on && st.Status == StatusDisabled) {
			due = append(due, t)
		}
	}
	if len(due) > 0 {
		err = s.pass(ctx, due)
	}
	s.refreshStats(ctx)
	return err
}

// work is one target of a pass.
type work struct {
	t        Target
	prev     TargetState
	inv      StoredInventory
	status   Status // ok (scan), no_version, no_lockfile, failed (files unreadable)
	lastErr  string
	note     string // no_lockfile: the refusal of a git build's lockfile instead of noLockfileNote
	needsOSV bool
}

type pkgKey struct{ eco, name, version string }

// pass scans the due targets in one go (Rulings 7–12): inventories, one deduplicated querybatch, the vulnerability
// records (cache + up to 2000 fetched), findings per target in one tx each, then events and metrics. Any OSV error
// fails every target that needed OSV and applies nothing for them. A cancelled pass stores nothing.
func (s *Service) pass(ctx context.Context, due []Target) error {
	set, invalid, err := s.loadSettings(ctx)
	if err != nil {
		return err
	}
	if invalid {
		s.log.Warn("stored security settings are unreadable, scanning is off until valid settings are saved")
	}
	states, err := s.repo.TargetStates(ctx, s.st.DB)
	if err != nil {
		return err
	}
	prev := make(map[string]TargetState, len(states))
	for _, st := range states {
		prev[targetKey(st.Kind, st.ID)] = st
	}
	start := s.now()

	works := make([]*work, 0, len(due))
	for _, t := range due {
		w := &work{t: t, prev: prev[targetKey(t.Kind, t.storeID())], status: StatusOK}
		works = append(works, w)
		if t.VersionID == "" {
			w.status = StatusNoVersion
			continue
		}
		inv, err := s.inventoryFor(ctx, t)
		if errors.Is(err, errVersionFiles) {
			w.status, w.lastErr = StatusFailed, errVersionFiles.Error()
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// one broken target must not stop the pass for the others (it is retried with the failure backoff)
			s.log.Error("reading the inventory of a target failed", "target_kind", t.Kind, "target_id", t.storeID(), "error", err)
			w.status, w.lastErr = StatusFailed, errInventory
			continue
		}
		w.inv = inv
		switch {
		case len(inv.Packages) == 0 && len(inv.Lockfiles) == 0:
			w.status = StatusNoLockfile
		case len(inv.Packages) == 0 && inv.Origin == originBuild && !slices.ContainsFunc(inv.Lockfiles, func(i lockfile.Info) bool { return i.Error == "" }):
			// every lockfile of the build's tree was refused
			w.status, w.note = StatusNoLockfile, fmt.Sprintf(lockfileRefusedNote, inv.Lockfiles[0].Path, inv.Lockfiles[0].Error)
		}
	}

	if s.forcedOff || !set.Enabled {
		for _, w := range works {
			st := w.prev
			st.Kind, st.ID, st.VersionID = w.t.Kind, w.t.storeID(), w.t.VersionID
			st.Status, st.Packages, st.Note, st.LastError, st.Failures = StatusDisabled, len(w.inv.Packages), "", "", 0
			st.NextScanAt = start.Add(successPeriod)
			if err := s.repo.PutTargetState(ctx, s.st.DB, st); err != nil {
				return err
			}
		}
		return nil
	}

	// One query per distinct package version; excluded packages never leave the instance (Ruling 11, 13).
	var queries []osv.Query
	qIndex := map[pkgKey]int{}
	for _, w := range works {
		if w.status != StatusOK {
			continue
		}
		for _, p := range w.inv.Packages {
			if excluded(p.Name, set.ExcludePackages) {
				continue
			}
			w.needsOSV = true
			k := pkgKey{string(p.Ecosystem), p.Name, p.Version}
			if _, ok := qIndex[k]; !ok {
				qIndex[k] = len(queries)
				queries = append(queries, osv.Query{Ecosystem: string(p.Ecosystem), Name: p.Name, Version: p.Version})
			}
		}
	}

	var (
		refs     [][]osv.Ref
		records  = map[string]osv.Vuln{}
		unloaded = map[string]bool{}
		osvErr   string
	)
	if len(queries) > 0 {
		refs, records, unloaded, err = s.lookup(ctx, queries)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var re *osv.RequestError
		if errors.As(err, &re) {
			osvErr = re.Class
		} else if err != nil {
			return err
		}
	}

	for _, w := range works {
		st := TargetState{Kind: w.t.Kind, ID: w.t.storeID(), VersionID: w.t.VersionID, Packages: len(w.inv.Packages), LastScanAt: start}
		// Previews are not counted in the metrics and send no event.
		count := func(result string) {
			if w.t.Preview == "" {
				s.countScan(result)
			}
		}
		markFailed := func(lastErr string) error {
			st.Status, st.LastError, st.Note = StatusFailed, lastErr, ""
			st.LastSuccessAt = w.prev.LastSuccessAt
			st.Failures = w.prev.Failures + 1
			st.NextScanAt = start.Add(backoff(st.Failures))
			if err := s.repo.PutTargetState(ctx, s.st.DB, st); err != nil {
				return err
			}
			count("failed")
			return nil
		}
		failed := w.status == StatusFailed || (w.needsOSV && osvErr != "")
		if failed {
			lastErr := w.lastErr
			if lastErr == "" {
				lastErr = osvErr
			}
			if err := markFailed(lastErr); err != nil {
				return err
			}
			continue
		}
		st.Status, st.LastSuccessAt = w.status, start
		st.NextScanAt = start.Add(successPeriod + time.Duration(s.rand()*float64(successJitter)))
		var current []Finding
		partial := false
		switch w.status {
		case StatusNoLockfile:
			st.Note = noLockfileNote
			if w.note != "" {
				st.Note = w.note
			}
		case StatusOK:
			current, partial = buildFindings(w.inv, qIndex, refs, records, unloaded, set.ExcludePackages)
			if partial {
				st.Note, st.NextScanAt = partialNote, start
			}
		}
		added, err := s.apply(ctx, w.t, current, partial, st, start)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			s.log.Error("storing the scan of a target failed", "target_kind", w.t.Kind, "target_id", w.t.storeID(), "error", err)
			if err := markFailed(errStoreResults); err != nil {
				return err
			}
			continue
		}
		count("ok")
		// Published right after the commit (Publish only enqueues): a later error or a cancel of this pass must not
		// lose the event, because the next pass no longer sees these findings as new.
		if w.t.Preview == "" {
			s.publish(w.t, added, set, start)
		}
	}
	return nil
}

// apply stores the findings and the state of one target in one tx. A partial scan keeps every open finding it did
// not see (Ruling 9: a partial scan never resolves anything).
func (s *Service) apply(ctx context.Context, t Target, current []Finding, partial bool, st TargetState, now time.Time) ([]Finding, error) {
	tx, err := s.st.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if partial {
		open, err := s.repo.OpenFindings(ctx, tx, t.Kind, t.storeID())
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, f := range current {
			seen[findingKey(f)] = true
		}
		for _, f := range open {
			if !seen[findingKey(f)] {
				current = append(current, f)
			}
		}
	}
	added, _, err := s.repo.ApplyFindings(ctx, tx, t.Kind, t.storeID(), current, now)
	if err != nil {
		return nil, err
	}
	if err := s.repo.PutTargetState(ctx, tx, st); err != nil {
		return nil, err
	}
	return added, tx.Commit()
}

// lookup runs querybatch and loads the records of the returned IDs: from the cache when its modified value is
// unchanged, else from OSV (4 at a time, at most 2000; missing ones first). unloaded holds IDs that are neither cached
// nor fetched in this pass.
func (s *Service) lookup(ctx context.Context, queries []osv.Query) ([][]osv.Ref, map[string]osv.Vuln, map[string]bool, error) {
	refs, err := s.osv.QueryBatch(ctx, queries)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(refs) != len(queries) {
		return nil, nil, nil, &osv.RequestError{Class: "invalid response"}
	}
	modified := map[string]string{}
	for _, rs := range refs {
		for _, r := range rs {
			modified[r.ID] = r.Modified
		}
	}
	ids := make([]string, 0, len(modified))
	for id := range modified {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	cached, err := s.repo.CachedVulns(ctx, s.st.DB, ids)
	if err != nil {
		return nil, nil, nil, err
	}
	records := make(map[string]osv.Vuln, len(ids))
	var missing, changed []string
	for _, id := range ids {
		c, ok := cached[id]
		switch {
		case !ok:
			missing = append(missing, id)
		case c.Modified != modified[id]:
			records[id] = c.Vuln // used when the refresh does not fit into this pass
			changed = append(changed, id)
		default:
			records[id] = c.Vuln
		}
	}
	fetch := append(missing, changed...)
	unloaded := map[string]bool{}
	if len(fetch) > maxVulnFetch {
		for _, id := range fetch[maxVulnFetch:] {
			if _, ok := records[id]; !ok {
				unloaded[id] = true
			}
		}
		fetch = fetch[:maxVulnFetch]
	}
	fetched, err := s.fetchVulns(ctx, fetch)
	if err != nil {
		return nil, nil, nil, err
	}
	for id, v := range fetched {
		v.ID = id // cached under the requested ID, so the next pass finds it even when OSV answers with another ID
		if err := s.repo.PutVuln(ctx, s.st.DB, v, modified[id], s.now()); err != nil {
			return nil, nil, nil, err
		}
		records[id] = v
	}
	return refs, records, unloaded, nil
}

// fetchVulns loads records 4 at a time. Unknown or invalid IDs are skipped; the first request error stops the rest.
func (s *Service) fetchVulns(ctx context.Context, ids []string) (map[string]osv.Vuln, error) {
	out := map[string]osv.Vuln{}
	if len(ids) == 0 {
		return out, nil
	}
	fctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		mu       sync.Mutex
		firstErr error
		wg       sync.WaitGroup
	)
	sem := make(chan struct{}, fetchParallel)
loop:
	for _, id := range ids {
		select {
		case sem <- struct{}{}:
		case <-fctx.Done():
			break loop
		}
		wg.Go(func() {
			defer func() { <-sem }()
			v, err := s.osv.Vuln(fctx, id)
			mu.Lock()
			defer mu.Unlock()
			var re *osv.RequestError
			switch {
			case err == nil:
				out[id] = v
			case errors.Is(err, osv.ErrNotFound):
			case errors.As(err, &re):
				if firstErr == nil {
					firstErr = err
					cancel()
				}
			case fctx.Err() != nil:
			default: // an ID the client refuses: skipped like an unknown one
			}
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return out, firstErr
}

// backoff is min(1 h × 2^(failures−1), 6 h) (Ruling 10).
func backoff(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	if failures > 4 {
		return maxBackoff
	}
	return min(time.Hour<<(failures-1), maxBackoff)
}

func excluded(name string, patterns []string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}

func (s *Service) countScan(result string) {
	if s.metrics != nil {
		s.metrics.SecurityScan(result)
	}
}

// hit is one (package, vulnerability) pair of a target before alias dedup.
type hit struct {
	versions  []string
	lockfiles []string
	dev       bool
}

// buildFindings turns the OSV answers for the packages of one inventory into findings (Ruling 9): installed versions
// per package and vulnerability, withdrawn records skipped, aliases deduplicated per package. partial is true when a
// record of this target could not be loaded in this pass.
func buildFindings(inv StoredInventory, qIndex map[pkgKey]int, refs [][]osv.Ref, records map[string]osv.Vuln,
	unloaded map[string]bool, exclude []string) ([]Finding, bool) {
	type pkgName struct{ eco, name string }
	hits := map[pkgName]map[string]*hit{}
	partial := false
	for _, p := range inv.Packages {
		if excluded(p.Name, exclude) {
			continue
		}
		qi, ok := qIndex[pkgKey{string(p.Ecosystem), p.Name, p.Version}]
		if !ok || qi >= len(refs) {
			continue
		}
		for _, r := range refs[qi] {
			rec, ok := records[r.ID]
			if !ok {
				if unloaded[r.ID] {
					partial = true
				}
				continue // unknown to OSV (404) or refused ID
			}
			if rec.Withdrawn != nil {
				continue
			}
			pn := pkgName{string(p.Ecosystem), p.Name}
			if hits[pn] == nil {
				hits[pn] = map[string]*hit{}
			}
			h := hits[pn][r.ID]
			if h == nil {
				h = &hit{dev: true}
				hits[pn][r.ID] = h
			}
			if !slices.Contains(h.versions, p.Version) {
				h.versions = append(h.versions, p.Version)
			}
			h.dev = h.dev && p.Dev
			for _, li := range p.Lockfiles {
				if li >= 0 && li < len(inv.Lockfiles) && !slices.Contains(h.lockfiles, inv.Lockfiles[li].Path) {
					h.lockfiles = append(h.lockfiles, inv.Lockfiles[li].Path)
				}
			}
		}
	}
	var out []Finding
	for pn, byID := range hits {
		for _, group := range aliasGroups(byID, records) {
			best := group[0]
			merged := hit{dev: true}
			var aliases []string
			for _, id := range group {
				h := byID[id]
				for _, v := range h.versions {
					if !slices.Contains(merged.versions, v) {
						merged.versions = append(merged.versions, v)
					}
				}
				for _, l := range h.lockfiles {
					if !slices.Contains(merged.lockfiles, l) {
						merged.lockfiles = append(merged.lockfiles, l)
					}
				}
				merged.dev = merged.dev && h.dev
				if id != best {
					aliases = append(aliases, id)
				}
			}
			rec := records[best]
			for _, a := range rec.Aliases {
				if a != best && !slices.Contains(aliases, a) {
					aliases = append(aliases, a)
				}
			}
			sort.Strings(aliases)
			sort.Strings(merged.lockfiles)
			slices.SortFunc(merged.versions, lockfile.CompareVersions)
			label, score, malicious := osv.Label(rec)
			out = append(out, Finding{
				Ecosystem: pn.eco, Package: pn.name, VulnID: best,
				Versions: merged.versions, Aliases: aliases, Lockfiles: merged.lockfiles,
				Summary: rec.Summary, Severity: label, Score: score,
				FixedVersion: osv.FixedVersion(rec, pn.eco, pn.name, merged.versions, lockfile.CompareVersions),
				Malicious:    malicious, Dev: merged.dev, PublishedAt: rec.Published,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return findingKey(out[i]) < findingKey(out[j]) })
	return out, partial
}

// aliasGroups groups the IDs of one package that are aliases of each other (one lists the other, or both list the
// same CVE); each group starts with its preferred ID: GHSA-, then one with a severity, then the smallest.
func aliasGroups(byID map[string]*hit, records map[string]osv.Vuln) [][]string {
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	parent := make(map[string]string, len(ids))
	for _, id := range ids {
		parent[id] = id
	}
	var find func(string) string
	find = func(x string) string {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	related := func(a, b osv.Vuln) bool {
		if slices.Contains(a.Aliases, b.ID) || slices.Contains(b.Aliases, a.ID) {
			return true
		}
		for _, x := range a.Aliases {
			if strings.HasPrefix(x, "CVE-") && slices.Contains(b.Aliases, x) {
				return true
			}
		}
		return false
	}
	for i := range ids {
		for j := i + 1; j < len(ids); j++ {
			a, b := records[ids[i]], records[ids[j]]
			a.ID, b.ID = ids[i], ids[j]
			if related(a, b) {
				parent[find(ids[i])] = find(ids[j])
			}
		}
	}
	groups := map[string][]string{}
	for _, id := range ids {
		r := find(id)
		groups[r] = append(groups[r], id)
	}
	rank := func(id string) (int, int) {
		g, sev := 1, 1
		if strings.HasPrefix(id, "GHSA-") {
			g = 0
		}
		if r := records[id]; len(r.Severity) > 0 || r.DatabaseSeverity != "" {
			sev = 0
		}
		return g, sev
	}
	out := make([][]string, 0, len(groups))
	for _, g := range groups {
		slices.SortFunc(g, func(a, b string) int {
			ga, sa := rank(a)
			gb, sb := rank(b)
			if ga != gb {
				return ga - gb
			}
			if sa != sb {
				return sa - sb
			}
			return strings.Compare(a, b)
		})
		out = append(out, g)
	}
	return out
}

// publish sends one event for the new or reopened findings of a target that pass the settings filter (Ruling 12,
// key per preflight R7).
func (s *Service) publish(t Target, added []Finding, set Settings, passStart time.Time) {
	minRank := SeverityRank(set.EventMinSeverity)
	var items []Finding
	for _, f := range added {
		if SeverityRank(f.Severity) >= minRank && (!f.Dev || set.EventDev) {
			items = append(items, f)
		}
	}
	if len(items) == 0 {
		return
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if ra, rb := SeverityRank(a.Severity), SeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return a.VulnID < b.VulnID
	})
	sev := events.Info
	fixable := 0
	var lines, vulns []string
	for i, f := range items {
		switch {
		case f.Severity == "critical":
			sev = events.Critical
		case f.Severity == "high" && sev == events.Info:
			sev = events.Warning
		}
		fix := "no fix yet"
		if f.FixedVersion != "" {
			fix = "fixed in " + f.FixedVersion
			fixable++
		}
		if i < maxEventLines {
			cve := ""
			if j := slices.IndexFunc(f.Aliases, func(a string) bool { return strings.HasPrefix(a, "CVE-") }); j >= 0 {
				cve = " (" + f.Aliases[j] + ")"
			}
			lines = append(lines, fmt.Sprintf("%s@%s: %s%s %s, %s", f.Package, strings.Join(f.Versions, ","), f.VulnID, cve, f.Severity, fix))
		}
		if i < maxEventVulns {
			vulns = append(vulns, f.VulnID+"@"+f.Package)
		}
	}
	if n := len(items) - maxEventLines; n > 0 {
		lines = append(lines, fmt.Sprintf("and %d more", n))
	}
	title := fmt.Sprintf("%d new vulnerabilities in %s", len(items), t.Name)
	if len(items) == 1 {
		title = fmt.Sprintf("1 new vulnerability in %s: %s (%s)", t.Name, items[0].VulnID, items[0].Severity)
	}
	s.events.Publish(events.Event{
		Type:     events.SecurityVulnerabilitiesFound,
		Key:      fmt.Sprintf("%s:%s:%d", t.Kind, t.ID, passStart.UnixMilli()),
		Severity: sev,
		Title:    title,
		Message:  strings.Join(lines, "\n"),
		HostIDs:  slices.Clone(t.HostIDs),
		Fields: map[string]string{
			"target_kind": t.Kind, "target_id": t.ID, "target_name": t.Name,
			"count": strconv.Itoa(len(items)), "highest_severity": items[0].Severity,
			"vulns": strings.Join(vulns, ","), "fixable": strconv.Itoa(fixable),
		},
		Path: "/security?target=" + t.Kind + ":" + t.ID,
		Time: passStart,
	})
}
