package apps

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/events"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/hosts"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/lockfile"
)

type switchKind int

const (
	switchActivate switchKind = iota // a new version goes live (upload with activate, Activate)
	switchRollback                   // the previous version goes live
	switchRestart                    // the active version restarts
)

// Activate makes a ready version live (asynchronously: AppView.Deploy, WaitDeploy). While the app runs, a new
// instance starts on a second port, nginx switches once it is healthy and the old instance stops after a drain
// (Ruling 19); a failed start or health check leaves the live version untouched. A stopped app only gets the new
// active version. A preview version can be activated too (promoted, P14 Ruling 17): its files in <app>/versions were
// extracted as the app uid like every other version. Errors: ErrNotReady (409 version_not_ready), ErrBusy.
func (s *Service) Activate(ctx context.Context, actor Actor, ref, versionRef string, dryRun bool) (AppView, error) {
	return s.activate(ctx, actor, ref, versionRef, false, dryRun)
}

// Rollback activates the previous version (ErrNoPrevious when there is none), like Activate.
func (s *Service) Rollback(ctx context.Context, actor Actor, ref string, dryRun bool) (AppView, error) {
	return s.activate(ctx, actor, ref, "", true, dryRun)
}

func (s *Service) activate(ctx context.Context, actor Actor, ref, versionRef string, rollback, dryRun bool) (AppView, error) {
	if err := s.mutable(); err != nil {
		return AppView{}, err
	}
	a, err := s.Resolve(ctx, ref)
	if err != nil {
		return AppView{}, err
	}
	release, err := s.claim(a.ID, "activate")
	if err != nil {
		return AppView{}, err
	}
	handed := false
	defer func() {
		if !handed {
			release()
		}
	}()
	if a, err = s.repo.Get(ctx, s.st.DB, a.ID); err != nil {
		return AppView{}, err
	}
	if rollback {
		if a.PreviousVersionID == "" {
			return AppView{}, ErrNoPrevious
		}
		versionRef = a.PreviousVersionID
	}
	v, err := s.repo.Version(ctx, s.st.DB, a.ID, versionRef)
	if err != nil {
		return AppView{}, err
	}
	if v.Status != VersionReady {
		return AppView{}, ErrNotReady
	}
	if dryRun || v.ID == a.ActiveVersionID {
		return s.Get(ctx, a.ID)
	}
	kind := switchActivate
	if rollback {
		kind = switchRollback
	}
	if !s.goSwitch(a.ID, v.ID, kind, actor, release) {
		return AppView{}, ErrShuttingDown
	}
	handed = true
	s.auditLog(ctx, actor, "app.version_activated", a.ID, map[string]any{"version_id": v.ID, "number": v.Number, "rollback": rollback})
	return s.Get(ctx, a.ID)
}

// WaitDeploy waits until the deploy of versionID (any deploy when empty) of the app has finished and returns it. It
// returns at once when no such deploy runs.
func (s *Service) WaitDeploy(ctx context.Context, appID, versionID string) (Deploy, error) {
	for {
		s.mu.Lock()
		d, ch := s.deploys[appID], s.deployCh[appID]
		if d == nil || !d.FinishedAt.IsZero() || (versionID != "" && d.VersionID != versionID) {
			var out Deploy
			if d != nil {
				out = *d
			}
			s.mu.Unlock()
			return out, nil
		}
		if ch == nil {
			ch = make(chan struct{})
			s.deployCh[appID] = ch
		}
		s.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return Deploy{}, ctx.Err()
		}
	}
}

// maxPastDeploys is how many replaced deploys DeployOf remembers per app.
const maxPastDeploys = 10

// setDeploy replaces the deploy state of an app and wakes WaitDeploy. A finished deploy of another version is kept
// for DeployOf.
func (s *Service) setDeploy(appID string, d Deploy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.deploys[appID]; old != nil && !old.FinishedAt.IsZero() && old.VersionID != d.VersionID {
		past := slices.DeleteFunc(s.pastDeploys[appID], func(p Deploy) bool { return p.VersionID == old.VersionID })
		if past = append(past, *old); len(past) > maxPastDeploys {
			past = past[len(past)-maxPastDeploys:]
		}
		s.pastDeploys[appID] = past
	}
	s.deploys[appID] = &d
	s.wakeDeployLocked(appID)
}

// DeployOf returns the last deploy of version versionID of an app since npme started: the current one, or a finished
// one a newer deploy replaced (so a client that waited for it learns its real result). false: none known.
func (s *Service) DeployOf(appID, versionID string) (Deploy, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.deploys[appID]; d != nil && d.VersionID == versionID {
		return *d, true
	}
	for _, p := range slices.Backward(s.pastDeploys[appID]) {
		if p.VersionID == versionID {
			return p, true
		}
	}
	return Deploy{}, false
}

// updateDeploy changes the deploy of versionID (nothing when another deploy replaced it).
func (s *Service) updateDeploy(appID, versionID string, fn func(*Deploy)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.deploys[appID]; d != nil && d.VersionID == versionID {
		fn(d)
		s.wakeDeployLocked(appID)
	}
}

// finishDeploy ends the deploy of versionID: done, or failed with err. release (the app's claim held by the deploy)
// ends in the same s.mu section: whoever sees the deploy finished (WaitDeploy, AppView.Deploy) finds the app free, and
// no other operation can claim the app before the deploy is marked finished.
func (s *Service) finishDeploy(appID, versionID string, err error, release func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	release()
	if d := s.deploys[appID]; d != nil && d.VersionID == versionID {
		d.Stage, d.Error, d.FinishedAt, d.EventSent = DeployDone, "", s.stamp(), false
		if err != nil {
			d.Stage, d.Error, d.EventSent = DeployFailed, shortErr(err), EventSent(err)
		}
		s.wakeDeployLocked(appID)
	}
}

func (s *Service) wakeDeployLocked(appID string) {
	if ch := s.deployCh[appID]; ch != nil {
		close(ch)
		delete(s.deployCh, appID)
	}
}

// goSwitch runs a deploy (activation, rollback or restart) of version vid in the background. The app's claim passes
// to it (release runs at its end). false: npme is shutting down, nothing started (the caller still owns the claim).
func (s *Service) goSwitch(appID, vid string, kind switchKind, actor Actor, release func()) bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	s.wg.Add(1)
	s.mu.Unlock()
	if d := s.currentDeploy(appID); d == nil || d.VersionID != vid || !d.FinishedAt.IsZero() {
		s.setDeploy(appID, Deploy{VersionID: vid, Stage: DeployStarting, StartedAt: s.stamp()})
	} else {
		s.updateDeploy(appID, vid, func(d *Deploy) { d.Stage = DeployStarting })
	}
	go func() {
		defer s.wg.Done()
		defer release()
		err := s.doSwitch(appID, vid, kind, actor)
		s.finishDeploy(appID, vid, err, release)
		if err != nil {
			s.log.Warn("app deploy failed", "app_id", appID, "version", vid, "error", err)
		}
	}()
	return true
}

func (s *Service) currentDeploy(appID string) *Deploy {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.deploys[appID]; d != nil {
		c := *d
		return &c
	}
	return nil
}

// stageError is a deploy failure at a stage (start, health, switch); note says what serves traffic now.
type stageError struct {
	stage, note string
	err         error
}

const (
	noteLiveUnchanged   = "The live version did not change."
	noteActiveUnchanged = "The active version did not change."
)

func (e *stageError) Error() string { return e.err.Error() }
func (e *stageError) Unwrap() error { return e.err }

// sentError marks a failure for which app.deploy_failed was published already (EventSent).
type sentError struct{ err error }

func (e *sentError) Error() string { return e.err.Error() }
func (e *sentError) Unwrap() error { return e.err }

// MarkEventSent returns err marked as a failure whose app.deploy_failed was published (nil stays nil).
func MarkEventSent(err error) error {
	if err == nil || EventSent(err) {
		return err
	}
	return &sentError{err: err}
}

// EventSent reports whether app.deploy_failed was published for err (Upload/UploadFile errors, git builds), so a
// caller does not publish it a second time.
func EventSent(err error) bool {
	var e *sentError
	return errors.As(err, &e)
}

// doSwitch makes vid live: zero-downtime while an instance runs and is healthy enough to serve (running or
// unhealthy), else a stored switch and a (re)start through the supervisor.
func (s *Service) doSwitch(appID, vid string, kind switchKind, actor Actor) (err error) {
	ctx := s.opCtx
	a, err := s.repo.Get(ctx, s.st.DB, appID)
	if err != nil {
		return err
	}
	v, err := s.repo.Version(ctx, s.st.DB, appID, vid)
	if err != nil {
		return err
	}
	defer func() {
		var se *stageError
		if err != nil && errors.As(err, &se) && s.opCtx.Err() == nil {
			s.deployFailed(a, v, se.stage, se.err, se.note)
			err = MarkEventSent(err)
		}
	}()
	if v.Status != VersionReady {
		return fmt.Errorf("version %d is %s", v.Number, v.Status)
	}
	r := s.runOf(appID)
	snap := s.snapshot(appID)
	live := r != nil && a.DesiredState == DesiredRunning && snap.PID != 0 &&
		(snap.State == StateRunning || snap.State == StateUnhealthy)
	if live {
		err = s.switchLive(ctx, a, v, kind, r)
	} else {
		err = s.switchCold(ctx, a, v, kind, r)
	}
	if errors.Is(err, errDeployStopped) {
		// The version is stored as active and the owner stopped the app: the deploy is done (no failed build, no
		// event); the version did not go live, so no app.deployed either.
		s.log.Info("app stopped while its new version started", "app", a.Name, "version", v.Number)
		s.updateDeploy(a.ID, v.ID, func(d *Deploy) { d.Stopped = true })
		return nil
	}
	if err != nil {
		return err
	}
	if kind != switchRestart {
		s.publishDeployed(a, v)
	}
	s.resolveDeployFailed(a.ID)
	return nil
}

// store writes the switch to vid (not for a restart), the instance port (0: unchanged) and an empty stop reason in one
// ChangeApps (nginx follows). It never writes the desired state, so a Start or Stop stored meanwhile stays. A switch
// tells the lockfile hook also when ChangeApps failed: the row may be committed although nginx did not reload (P15
// preflight R12; the security worker compares the versions).
func (s *Service) store(ctx context.Context, a App, vid string, kind switchKind, port int) error {
	if kind != switchRestart {
		defer s.lockHook.TargetChanged(lockfile.KindApp, a.ID)
	}
	return s.hosts.ChangeApps(ctx, "app "+a.Name+" deploy", func(ctx context.Context, tx *sql.Tx, _ hosts.State) error {
		cur, err := s.repo.Get(ctx, tx, a.ID)
		if err != nil {
			return err
		}
		if kind != switchRestart && cur.ActiveVersionID != vid {
			if err := s.repo.SetActive(ctx, tx, a.ID, vid, cur.ActiveVersionID, s.stamp()); err != nil {
				return err
			}
			// A promoted preview version is a regular version from now on (keep-N counts it).
			if err := s.repo.ClearPreviewSlug(ctx, tx, vid); err != nil {
				return err
			}
		}
		return s.repo.SetPort(ctx, tx, a.ID, port, true)
	})
}

// switchLive is the zero-downtime path (Ruling 19): start B on a new port, wait until healthy, store the switch
// (nginx moves to B), hand B to the supervisor, drain, stop A, end what A left behind.
func (s *Service) switchLive(ctx context.Context, a App, v Version, kind switchKind, r *appRun) error {
	rt, err := s.runtimeDir(a)
	if err != nil {
		return &stageError{StageStart, noteLiveUnchanged, err}
	}
	select {
	case s.startSlots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	b, err := s.launch(ctx, a, v, rt, 0, false)
	<-s.startSlots
	if err != nil {
		s.npmeLine(a.ID, "start failed: "+err.Error())
		return &stageError{StageStart, noteLiveUnchanged, err}
	}
	stopB := func() {
		b.Stop(stopTimeoutOf(a))
		s.sweepOthers(a.ID, a.UID)
	}
	s.updateDeploy(a.ID, v.ID, func(d *Deploy) { d.Stage = DeployHealth })
	if err := s.awaitHealthy(ctx, a, b); err != nil {
		stopB()
		return &stageError{StageHealth, noteLiveUnchanged, err}
	}
	s.updateDeploy(a.ID, v.ID, func(d *Deploy) { d.Stage = DeploySwitching })
	reloadFailed := false
	if err := s.store(ctx, a, v.ID, kind, b.Port); err != nil {
		if !s.portStored(a.ID, b.Port) {
			stopB()
			return &stageError{StageSwitch, noteLiveUnchanged, err}
		}
		// Stored, but nginx did not reload (nginx.reload_failed is raised by the proxy service): nginx still routes
		// to A, so A keeps running next to B until the next successful nginx change of the app (endLinger).
		reloadFailed = true
		s.log.Error("app deploy stored but nginx was not reloaded; the old instance keeps running", "app", a.Name, "error", err)
		s.npmeLine(a.ID, "nginx was not reloaded after the switch; the old instance keeps serving until the next successful change")
	} else {
		s.endLinger(a.ID)
	}
	old, ok := r.sup.Adopt(b)
	if ok {
		s.clearRestartRequired(a.ID) // B, started with the current settings, serves now
	}
	if !ok {
		// The app stopped, crashed or is (re)starting meanwhile, and the switch is stored. A start that began before
		// the switch was stored runs the old version on a port nginx no longer routes to: restart cold, so the instance
		// that serves is started from the stored row (unless the app should not run, also after a memory guard stop).
		b.Stop(stopTimeoutOf(a))
		if cur, err := s.repo.Get(context.WithoutCancel(ctx), s.st.DB, a.ID); err == nil && cur.DesiredState == DesiredRunning &&
			cur.StopReason == "" && !s.isClosed() {
			select {
			case <-r.sup.Stop(0):
			case <-ctx.Done():
				return nil
			}
			r.sup.Start()
		}
		return nil
	}
	if reloadFailed {
		s.linger(a, old)
		return nil
	}
	select {
	case <-time.After(s.drain):
	case <-ctx.Done():
	}
	old.Stop(stopTimeoutOf(a))
	s.sweepOthers(a.ID, a.UID)
	return nil
}

// awaitHealthy polls the new instance until its health check passes, it exits or the start timeout ends.
func (s *Service) awaitHealthy(ctx context.Context, a App, b *Instance) error {
	chk := s.checker(a)
	timeout := s.startTimeoutOf(a)
	deadline := time.Now().Add(timeout)
	done := b.Done()
	for {
		cctx, cancel := context.WithTimeout(ctx, healthTimeout)
		err := chk.Check(cctx, b.Port)
		cancel()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the new instance did not become healthy within %s: %v", timeout, err)
		}
		select {
		case e := <-done:
			return fmt.Errorf("the new instance exited during its start (%s)", exitText(e))
		case <-time.After(s.poll):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func exitText(e Exit) string {
	if e.Signal != "" {
		return "signal " + e.Signal
	}
	return fmt.Sprintf("exit code %d", e.Code)
}

// switchCold stores the switch and (re)starts the app through its supervisor when it should run; it waits until the
// new instance runs or the start failed.
func (s *Service) switchCold(ctx context.Context, a App, v Version, kind switchKind, r *appRun) error {
	s.updateDeploy(a.ID, v.ID, func(d *Deploy) { d.Stage = DeploySwitching })
	if err := s.store(ctx, a, v.ID, kind, 0); err != nil {
		var se error = err
		if cur, gerr := s.repo.Get(context.WithoutCancel(ctx), s.st.DB, a.ID); gerr == nil && (kind == switchRestart || cur.ActiveVersionID == v.ID) {
			s.log.Error("app deploy stored but nginx was not reloaded", "app", a.Name, "error", err)
			se = nil
		}
		if se != nil {
			return &stageError{StageSwitch, noteActiveUnchanged, se}
		}
	} else {
		s.endLinger(a.ID)
	}
	if r == nil || a.DesiredState != DesiredRunning || s.isClosed() {
		return nil
	}
	s.updateDeploy(a.ID, v.ID, func(d *Deploy) { d.Stage = DeployStarting })
	if snap := r.sup.Snapshot(); snap.State != StateStopped || snap.PID != 0 {
		select {
		case <-r.sup.Stop(0):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	t0 := time.Now()
	r.sup.Start()
	limit := time.After(s.startTimeoutOf(a) + 30*time.Second)
	tick := time.NewTicker(max(s.poll/10, 10*time.Millisecond))
	defer tick.Stop()
	for {
		snap := r.sup.Snapshot()
		if !snap.Since.Before(t0) {
			switch snap.State {
			case StateRunning:
				return nil
			case StateStarting:
				s.updateDeploy(a.ID, v.ID, func(d *Deploy) { d.Stage = DeployHealth })
			case StateStopped:
				// Stopped by the owner (or the memory guard) while it started: no deploy failure, no event.
				if cur, err := s.repo.Get(context.WithoutCancel(ctx), s.st.DB, a.ID); err == nil &&
					(cur.DesiredState != DesiredRunning || cur.StopReason != "") {
					return errDeployStopped
				}
				fallthrough
			case StateBackoff, StateCrashed:
				msg := "the new instance did not start"
				if snap.LastExit != nil {
					msg += " (" + exitText(*snap.LastExit) + ")"
				}
				return &stageError{StageStart, coldNote(v), errors.New(msg)}
			}
		}
		select {
		case <-tick.C:
		case <-limit:
			return &stageError{StageHealth, coldNote(v), errors.New("the new instance did not become healthy in time")}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// errDeployStopped ends a deploy whose new instance was stopped while it started (a Stop of the owner): the version
// is stored as active, nothing failed. doSwitch turns it into a done deploy: no app.deploy_failed, no failed build.
var errDeployStopped = errors.New("the app was stopped while the new version started; start the app to run it")

// coldNote: a deploy of an app without a serving instance stored the new version before starting it.
func coldNote(v Version) string {
	return fmt.Sprintf("Version %d is the active version, but its instance did not start.", v.Number)
}

// publishDeployed raises app.deployed for a version that went live.
func (s *Service) publishDeployed(a App, v Version) {
	s.events.Publish(events.Event{
		Type: events.AppDeployed, Key: a.ID + ":" + v.ID, HostIDs: s.hostIDs(context.Background(), a.ID),
		Title:   fmt.Sprintf("App deployed: %s #%d", a.Name, v.Number),
		Message: fmt.Sprintf("Version %d of %s is live.", v.Number, a.Name),
		Fields: map[string]string{
			"app_id": a.ID, "app_name": a.Name, "version_id": v.ID, "version_number": fmt.Sprint(v.Number),
			"label": v.Label, "source": string(v.Source),
		},
		Path: "/apps/" + a.ID,
		Time: s.now(),
	})
}
