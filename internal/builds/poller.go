package builds

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/apps"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/gitsrc"
)

// ---- scheduler (Ruling 15) ----

func (s *Service) scheduler(ctx context.Context) {
	t := time.NewTicker(tickInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.tick(ctx)
		}
	}
}

// tick polls every due source (poll_now set, or polling on and next_poll_at reached), at most 4 at once, and returns
// when they are done.
func (s *Service) tick(ctx context.Context) {
	due, err := s.repo.DueSources(ctx, s.db(), s.now())
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("listing due git sources failed", "error", err)
		}
		return
	}
	sem := make(chan struct{}, maxParallelPolls)
	var wg sync.WaitGroup
	for _, src := range due {
		s.mu.Lock()
		skip := s.closed || s.polling[src.ID] || s.isDeleting(src.ID)
		if !skip {
			s.polling[src.ID] = true
		}
		s.mu.Unlock()
		if skip {
			continue
		}
		wg.Go(func() {
			defer func() {
				s.mu.Lock()
				delete(s.polling, src.ID)
				s.mu.Unlock()
			}()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			s.poll(ctx, src.ID)
		})
	}
	wg.Wait()
	s.refreshStats(ctx)
}

// requestPoll sets poll_now (the next tick polls the source) and remembers why. A request during a running poll
// survives its SetPollResult (pollGen). Caller holds s.mu.
func (s *Service) requestPoll(ctx context.Context, sourceID, reason string) error {
	if _, err := s.repo.exec(ctx, s.db(), "UPDATE git_sources SET poll_now = 1 WHERE id = ?", sourceID); err != nil {
		return err
	}
	s.pollGen[sourceID]++
	s.pollReason[sourceID] = reason
	return nil
}

// jitter returns d ± 10 %.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	return d - d/10 + time.Duration(rand.Int64N(int64(d/5)+1))
}

// poll runs ls-remote for one source and syncs its branches.
func (s *Service) poll(ctx context.Context, id string) {
	s.mu.Lock()
	gen, reason := s.pollGen[id], s.pollReason[id]
	s.mu.Unlock()
	src, err := s.repo.GetSource(ctx, s.db(), id)
	if err != nil {
		return
	}
	trigger := TriggerPoll
	if src.PollNow && reason != "" {
		trigger = reason
	}
	heads, err := s.listHeads(ctx, src)
	if ctx.Err() != nil {
		return // shutdown: not a failure of the remote
	}
	if err == nil {
		if _, ok := heads[src.Branch]; !ok {
			err = fmt.Errorf("%w: %s", gitsrc.ErrBranchNotFound, src.Branch)
		}
	}
	if err != nil {
		s.pollFailed(ctx, src, gen, err)
		return
	}
	changed, drops := s.syncBranches(ctx, src.ID, heads, trigger)
	interval := time.Duration(src.PollIntervalSeconds) * time.Second
	next := time.Time{}
	if interval > 0 {
		next = s.now().Add(jitter(interval))
	}
	s.setPollResult(ctx, id, gen, next, 0, "")
	if src.PollFailures >= failuresForEvent {
		s.events.Resolve(events.GitSourceFailed, src.ID)
	}
	if s.metrics != nil {
		if changed {
			s.metrics.GitPoll("changed")
		} else {
			s.metrics.GitPoll("unchanged")
		}
	}
	for _, r := range drops {
		_ = s.dropPreview(ctx, src, r, BranchGone)
	}
}

// setPollResult stores the outcome of a poll and keeps poll_now when it was requested again while the poll ran.
func (s *Service) setPollResult(ctx context.Context, id string, gen int, next time.Time, failures int, errText string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.repo.SetPollResult(ctx, s.db(), id, next, failures, errText); err != nil {
		if !errors.Is(err, ErrNotFound) {
			s.log.Warn("storing a poll result failed", "source", id, "error", err)
		}
		return
	}
	if s.pollGen[id] != gen {
		if _, err := s.repo.exec(ctx, s.db(), "UPDATE git_sources SET poll_now = 1 WHERE id = ?", id); err != nil {
			s.log.Warn("keeping a poll request failed", "source", id, "error", err)
		}
		return
	}
	delete(s.pollReason, id)
}

// pollFailed stores a failed poll: backoff min(interval × 2^failures, 30 min), and git.source_failed at the third
// failure in a row (Ruling 24).
func (s *Service) pollFailed(ctx context.Context, src Source, gen int, err error) {
	failures := src.PollFailures + 1
	text := errText(src, err)
	next := time.Time{}
	if interval := time.Duration(src.PollIntervalSeconds) * time.Second; interval > 0 {
		back := maxPollBackoff
		if failures < 20 {
			back = min(interval*time.Duration(1<<failures), maxPollBackoff)
		}
		next = s.now().Add(back)
	}
	s.setPollResult(ctx, src.ID, gen, next, failures, text)
	if s.metrics != nil {
		s.metrics.GitPoll("failed")
	}
	if failures != failuresForEvent {
		return
	}
	name := src.TargetID
	if t, err := s.targets.Resolve(ctx, src.TargetKind, src.TargetID); err == nil {
		name = t.Name
	}
	hostIDs, _, herr := s.targets.HostsOf(ctx, src.TargetKind, src.TargetID)
	if herr != nil {
		s.log.Warn("listing the hosts of a git target failed", "source", src.ID, "error", herr)
	}
	s.events.Publish(events.Event{
		Type: events.GitSourceFailed, Key: src.ID, HostIDs: hostIDs,
		Title:   "Git repository unreachable: " + name,
		Message: fmt.Sprintf("npme could not read %s %d times in a row: %s", src.RepoURL, failures, text),
		Fields: map[string]string{
			"source_id": src.ID, "target_kind": string(src.TargetKind), "target_id": src.TargetID, "target_name": name,
			"repo": src.RepoURL, "error": text, "failures": fmt.Sprint(failures),
		},
		Path: targetPath(src.TargetKind, src.TargetID),
		Time: s.now(),
	})
}

// ---- branch sync (Rulings 11, 15, 17) ----

// matchGlob matches name against pattern; "*" matches any characters including "/".
func matchGlob(pattern, name string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == name
	}
	if !strings.HasPrefix(name, parts[0]) {
		return false
	}
	name = name[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(name, p)
		if i < 0 {
			return false
		}
		name = name[i+len(p):]
	}
	return strings.HasSuffix(name, parts[len(parts)-1])
}

// previewCandidate reports whether branch gets previews: previews on, not the production branch, matches a pattern.
func previewCandidate(src Source, branch string) bool {
	if !src.Previews.Enabled || branch == src.Branch {
		return false
	}
	return slices.ContainsFunc(src.Previews.Branches, func(p string) bool { return matchGlob(p, branch) })
}

// syncBranches applies the remote heads to the branch rows: a new production head is queued (auto_deploy only
// decides activation, Ruling 11), preview branches get slugs, builds or skipped_limit, vanished previews are marked
// gone. It returns whether a build was queued and the gone rows whose preview can be deleted now (no build of it
// runs); the caller deletes them after the mutex is released.
func (s *Service) syncBranches(ctx context.Context, sourceID string, heads map[string]string, trigger string) (changed bool, drops []Branch) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isDeleting(sourceID) {
		return false, nil
	}
	src, err := s.repo.GetSource(ctx, s.db(), sourceID)
	if err != nil {
		return false, nil
	}
	rows, err := s.repo.Branches(ctx, s.db(), src.ID)
	if err != nil {
		s.log.Warn("listing branches failed", "source", src.ID, "error", err)
		return false, nil
	}
	byName := map[string]*Branch{}
	for i := range rows {
		byName[rows[i].Name] = &rows[i]
	}
	now := s.stamp()
	put := func(b *Branch) {
		if err := s.repo.PutBranch(ctx, s.db(), b); err != nil {
			s.log.Warn("storing a branch failed", "source", src.ID, "branch", b.Name, "error", err)
		}
	}
	queue := func(b *Branch, slug string) {
		created := trigger
		if _, err := s.enqueue(ctx, src, b.Name, slug, b.HeadSHA, trigger, created); err != nil {
			s.log.Warn("queuing a git build failed; the next poll tries again", "source", src.ID, "branch", b.Name, "error", err)
			return
		}
		b.BuiltSHA, changed = b.HeadSHA, true
	}

	// Production branch.
	if head, ok := heads[src.Branch]; ok {
		p := byName[src.Branch]
		if p == nil {
			p = &Branch{SourceID: src.ID, Name: src.Branch, HeadSHA: head, SeenAt: now}
			byName[p.Name] = p
		}
		if p.PreviewSlug != "" && p.Status == "" {
			// It had a preview before it became the production branch.
			drops = append(drops, *p)
		}
		p.PreviewSlug, p.Status = "", ""
		if p.HeadSHA != head {
			p.HeadSHA, p.SeenAt = head, now
		}
		if p.BuiltSHA != head {
			queue(p, "")
		}
		put(p)
	}

	// Rows that are no longer preview branches.
	for _, r := range rows {
		if r.Name == src.Branch {
			continue
		}
		b := byName[r.Name]
		if _, ok := heads[r.Name]; ok && previewCandidate(src, r.Name) {
			continue
		}
		if b.PreviewSlug == "" || (b.Status != "" && b.Status != BranchGone) {
			if err := s.repo.DeleteBranch(ctx, s.db(), src.ID, b.Name); err != nil {
				s.log.Warn("deleting a branch failed", "source", src.ID, "branch", b.Name, "error", err)
			}
			delete(byName, b.Name)
			continue
		}
		s.cancelQueued(ctx, func(q Build) bool { return q.SourceID == src.ID && q.Branch == b.Name }, errBranchDeleted)
		if b.Status != BranchGone {
			b.Status = BranchGone
			put(b)
		}
		if !s.runningBranch(src.ID, b.Name) {
			drops = append(drops, *b)
		}
	}

	// Preview branches, in name order (slugs and the max are decided in this order).
	active := 0
	for _, b := range byName {
		if b.Name != src.Branch && b.PreviewSlug != "" && (b.Status == "" || b.Status == BranchGone) {
			active++
		}
	}
	names := make([]string, 0, len(heads))
	for name := range heads {
		if previewCandidate(src, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		head := heads[name]
		b := byName[name]
		if b == nil {
			if len(byName) >= MaxBranchesPerSource {
				continue
			}
			b = &Branch{SourceID: src.ID, Name: name, HeadSHA: head, Status: BranchSkippedLimit, SeenAt: now}
			byName[name] = b
		}
		before := *b
		if b.PreviewSlug == "" { // new, or the former production branch
			b.PreviewSlug = PreviewSlug(name, func(slug string) bool {
				for _, o := range byName {
					if o.PreviewSlug == slug {
						return true
					}
				}
				return false
			})
			b.Status, b.BuiltSHA = BranchSkippedLimit, ""
		}
		if b.HeadSHA != head {
			b.HeadSHA, b.SeenAt = head, now
		}
		switch b.Status {
		case BranchGone: // back again before its preview was deleted: build it again
			b.Status, b.BuiltSHA = "", ""
		case BranchSkippedLimit, BranchRemoved:
			if b.Status == BranchRemoved && b.BuiltSHA == head {
				break // deleted by hand or by the TTL: it comes back with the next new head
			}
			if active >= src.Previews.Max {
				b.Status = BranchSkippedLimit
				break
			}
			b.Status = ""
			active++
		}
		if b.Status == "" && b.BuiltSHA != head {
			queue(b, b.PreviewSlug)
		}
		if *b != before || b.UpdatedAt.IsZero() {
			put(b)
		}
	}
	return changed, drops
}

// runningBranch reports whether the running build is of this source and branch. Caller holds s.mu.
func (s *Service) runningBranch(sourceID, branch string) bool {
	return s.running != nil && s.running.b.SourceID == sourceID && s.running.b.Branch == branch
}

// ---- queue worker (Ruling 12) ----

func (s *Service) worker(ctx context.Context) {
	t := time.NewTicker(tickInterval)
	defer t.Stop()
	for {
		for s.runNext(ctx) {
		}
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-t.C:
		}
	}
}

// nextQueued returns the oldest queued production build, else the oldest queued preview build.
func (s *Service) nextQueued(ctx context.Context) (Build, bool) {
	queued, err := s.repo.BuildsByStatus(ctx, s.db(), StatusQueued)
	if err != nil || len(queued) == 0 {
		return Build{}, false
	}
	for _, b := range queued {
		if b.PreviewSlug == "" {
			return b, true
		}
	}
	return queued[0], true
}

// runNext runs the next queued build in the shared build slot and reports whether it ran one.
func (s *Service) runNext(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	peek, ok := s.nextQueued(ctx)
	if !ok {
		return false
	}
	release := func() {}
	if s.slot != nil {
		r, err := s.slot.Acquire(ctx, fmt.Sprintf("git build #%d", peek.Number))
		if err != nil {
			return false
		}
		release = r
	}
	defer release()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	b, ok := s.nextQueued(ctx) // a build may have been cancelled or queued while the slot was busy
	if !ok {
		s.mu.Unlock()
		return false
	}
	if s.isDeleting(b.SourceID) { // queued before the delete started (stopSource cancels these too)
		s.cancelQueued(ctx, func(q Build) bool { return q.ID == b.ID }, errSourceDeleted)
		s.mu.Unlock()
		return true
	}
	queuedSHA := b.Commit.SHA
	b.Status, b.Stage, b.StartedAt = StatusRunning, StageFetch, s.stamp()
	if err := s.repo.UpdateBuild(ctx, s.db(), b); err != nil {
		s.mu.Unlock()
		s.log.Warn("starting a git build failed", "build", b.ID, "error", err)
		return false
	}
	bctx, cancel := context.WithCancelCause(ctx)
	act := &active{b: b, cancel: cancel, done: make(chan struct{})}
	s.running = act
	s.mu.Unlock()
	s.refreshStats(ctx)
	s.changed()

	s.execute(bctx, act, queuedSHA)
	cancel(nil)
	s.mu.Lock()
	s.running = nil
	s.mu.Unlock()
	close(act.done)
	s.refreshStats(ctx)
	s.changed()
	return true
}

// execute runs one build and stores its outcome: status, branch bookkeeping, previews, events and metrics.
func (s *Service) execute(ctx context.Context, act *active, queuedSHA string) {
	b := act.b
	sctx := context.WithoutCancel(ctx)
	src, t, res := s.runBuild(ctx, b)
	shutdown := false
	if res.Status == StatusCancelled {
		switch cause := context.Cause(ctx); {
		case errors.Is(cause, errShutdown):
			res.Error, shutdown = cause.Error(), true
		case errors.Is(cause, apps.ErrMemoryGuard):
			res.Status, res.Error = StatusFailed, cause.Error()
		case cause != nil && !errors.Is(cause, context.Canceled):
			res.Error = cause.Error()
		}
	}
	b.Status, b.Stage, b.Error, b.VersionID, b.LogBytes, b.FinishedAt = res.Status, res.Stage, res.Error, res.VersionID, res.LogBytes, s.stamp()
	if res.Plan != nil {
		b.Plan = res.Plan
	}
	if res.Commit.SHA != "" {
		b.Commit = res.Commit
	}
	if err := s.repo.UpdateBuild(sctx, s.db(), b); err != nil {
		s.log.Error("storing a git build failed", "build", b.ID, "error", err)
	}
	s.buildMetric(b.TargetKind, b.Status, b.FinishedAt.Sub(b.StartedAt))

	// Branch bookkeeping: built_sha follows the commit the build really fetched; a preview whose branch vanished or
	// that was deleted while it built is removed now.
	s.mu.Lock()
	row, ok, err := s.branch(sctx, b.SourceID, b.Branch)
	drop := false
	if shutdown {
		s.retryLater(sctx, b, queuedSHA)
	} else if err == nil && ok {
		if row.BuiltSHA == queuedSHA && res.Commit.SHA != "" && res.Commit.SHA != queuedSHA {
			row.BuiltSHA = res.Commit.SHA
			if err := s.repo.PutBranch(sctx, s.db(), &row); err != nil {
				s.log.Warn("storing a branch failed", "source", b.SourceID, "branch", b.Branch, "error", err)
			}
		}
		drop = b.PreviewSlug != "" && row.PreviewSlug == b.PreviewSlug && (row.Status == BranchGone || row.Status == BranchRemoved)
	}
	s.mu.Unlock()
	if drop && src.ID != "" {
		_ = s.dropPreview(sctx, src, row, row.Status)
	}

	// Events (Ruling 24): production failures only, each once: a failure the target service published already
	// (apps: extract and switch failures) is not published again.
	if b.PreviewSlug == "" && b.Status == StatusFailed && !res.EventSent {
		s.publishFailed(sctx, b, t)
	}
}

// retryLater makes the next poll build the production head of b again: b ended without a result (restart or
// shutdown), and built_sha was set when it was queued. Previews and disabled sources are left alone. Caller holds s.mu.
func (s *Service) retryLater(ctx context.Context, b Build, queuedSHA string) {
	if b.PreviewSlug != "" {
		return
	}
	src, err := s.repo.GetSource(ctx, s.db(), b.SourceID)
	if err != nil || !src.Enabled || b.Branch != src.Branch {
		return
	}
	row, ok, err := s.branch(ctx, src.ID, b.Branch)
	if err != nil || !ok || row.BuiltSHA != queuedSHA {
		return // a newer head was queued meanwhile
	}
	row.BuiltSHA = ""
	if err := s.repo.PutBranch(ctx, s.db(), &row); err != nil {
		s.log.Warn("storing a branch failed", "source", src.ID, "branch", row.Name, "error", err)
		return
	}
	if err := s.requestPoll(ctx, src.ID, TriggerRestart); err != nil {
		s.log.Warn("requesting a poll failed", "source", src.ID, "error", err)
	}
}

// runBuild resolves the source, target and remote of b and runs the pipeline. A failure before the pipeline is a
// failed result with a log line.
func (s *Service) runBuild(ctx context.Context, b Build) (Source, Target, Result) {
	fail := func(src Source, t Target, err error) (Source, Target, Result) {
		res := Result{Status: StatusFailed, Stage: StageFetch, Error: errText(src, err)}
		if ctx.Err() != nil {
			res.Status = StatusCancelled
		}
		if s.logs != nil {
			l := s.logs.Open(b.ID, nil)
			l.Note(StageFetch, "build %s at stage %s: %s", res.Status, res.Stage, res.Error)
			res.LogBytes = l.Close(res.Status)
		}
		return src, t, res
	}
	src, err := s.repo.GetSource(ctx, s.db(), b.SourceID)
	if err != nil {
		return fail(Source{}, Target{ID: b.TargetID, Name: b.TargetID}, err)
	}
	t, err := s.target(ctx, src, b.PreviewSlug != "")
	if err != nil {
		return fail(src, Target{ID: b.TargetID, Name: b.TargetID}, err)
	}
	remote, err := s.remote(src)
	if err != nil {
		return fail(src, t, err)
	}
	if s.run == nil {
		return fail(src, t, errors.New("builds: no build pipeline"))
	}
	return src, t, s.run(ctx, src, t, b, remote)
}

// publishFailed sends site.deploy_failed or app.deploy_failed for a failed production build (key = target ID, so
// the next good deploy resolves it).
func (s *Service) publishFailed(ctx context.Context, b Build, t Target) {
	hostIDs, _, err := s.targets.HostsOf(ctx, b.TargetKind, b.TargetID)
	if err != nil {
		s.log.Warn("listing the hosts of a git target failed", "build", b.ID, "error", err)
	}
	name := t.Name
	if name == "" {
		name = b.TargetID
	}
	sha7 := b.Commit.SHA
	if len(sha7) > 7 {
		sha7 = sha7[:7]
	}
	fields := map[string]string{
		"stage": string(b.Stage), "error": b.Error, "build_id": b.ID, "build_number": fmt.Sprint(b.Number),
		"branch": b.Branch, "commit": b.Commit.SHA,
	}
	ev := events.Event{
		Key: b.TargetID, HostIDs: hostIDs, Fields: fields, Time: s.now(),
		Message: fmt.Sprintf("Git build #%d of %s@%s failed at stage %s: %s. The live version is unchanged.", b.Number, b.Branch, sha7, b.Stage, b.Error),
	}
	if b.TargetKind == TargetApp {
		ev.Type, ev.Title, ev.Path = events.AppDeployFailed, fmt.Sprintf("App deploy failed: %s (Git build #%d)", name, b.Number), "/apps/"+b.TargetID
		fields["app_id"], fields["app_name"], fields["version_id"], fields["version_number"] = b.TargetID, name, "", ""
	} else {
		ev.Type, ev.Title, ev.Path = events.SiteDeployFailed, fmt.Sprintf("Site deploy failed: %s (Git build #%d)", name, b.Number), "/sites/"+b.TargetID
		fields["site_id"], fields["site_name"], fields["source"], fields["source_ref"] = b.TargetID, name, "git", b.Commit.SHA
	}
	s.events.Publish(ev)
}
